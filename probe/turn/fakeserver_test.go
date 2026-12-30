package turn

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// fakeServer is a scriptable STUN/TURN server for tests. Handlers are keyed by
// STUN message type; each received message is logged and passed to its
// handler, whose replies are written back to the sender in order. Messages
// with no handler are silently dropped. It serves either UDP or one-or-more TCP
// connections, and can push unsolicited bytes (e.g. Data indications) to the
// most recent client.
type fakeServer struct {
	t   *testing.T
	udp bool
	pc  net.PacketConn
	ln  net.Listener

	mu       sync.Mutex
	handlers map[uint16]fakeHandler
	log      []fakeRequest
	lastAddr net.Addr // UDP: last sender
	lastConn net.Conn // TCP: last accepted connection
	conns    []net.Conn
	wg       sync.WaitGroup
}

// fakeRequest is one message received by the fake server.
type fakeRequest struct {
	MsgType uint16
	TxID    [12]byte
	Attrs   map[uint16][]byte
	Raw     []byte
	N       int // 1-based count of messages of this type received so far
	At      time.Time
	From    net.Addr
	Write   func([]byte) // writes to the sender (stays valid after the handler returns)
}

// fakeReply is one write back to the client, after an optional delay.
// Data is written verbatim (a single write, so several messages may be
// concatenated to exercise stream framing).
type fakeReply struct {
	Delay time.Duration
	Data  []byte
}

// fakeHandler scripts the response to a request. Returning nil drops it.
type fakeHandler func(r fakeRequest) []fakeReply

func newFakeUDPServer(t *testing.T) *fakeServer {
	t.Helper()
	return newFakeUDPServerAt(t, "127.0.0.1:0")
}

// newFakeUDPServerAt is newFakeUDPServer listening on addr (e.g. "[::1]:0").
func newFakeUDPServerAt(t *testing.T, addr string) *fakeServer {
	t.Helper()
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeServer{t: t, udp: true, pc: pc, handlers: map[uint16]fakeHandler{}}
	s.wg.Add(1)
	go s.serveUDP()
	t.Cleanup(s.close)
	return s
}

func newFakeTCPServer(t *testing.T) *fakeServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeServer{t: t, ln: ln, handlers: map[uint16]fakeHandler{}}
	s.wg.Add(1)
	go s.acceptTCP()
	t.Cleanup(s.close)
	return s
}

// newFakeTLSServer is newFakeTCPServer behind TLS with cfg.
func newFakeTLSServer(t *testing.T, cfg *tls.Config) *fakeServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeServer{t: t, ln: tls.NewListener(ln, cfg), handlers: map[uint16]fakeHandler{}}
	s.wg.Add(1)
	go s.acceptTCP()
	t.Cleanup(s.close)
	return s
}

func (s *fakeServer) close() {
	if s.pc != nil {
		_ = s.pc.Close()
	}
	if s.ln != nil {
		_ = s.ln.Close()
	}
	s.mu.Lock()
	for _, c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// addr is the server's listen address ("127.0.0.1:port").
func (s *fakeServer) addr() string {
	if s.udp {
		return s.pc.LocalAddr().String()
	}
	return s.ln.Addr().String()
}

// handle installs (or replaces) the handler for a message type.
func (s *fakeServer) handle(msgType uint16, h fakeHandler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handlers[msgType] = h
}

// requests returns the logged requests of the given type.
func (s *fakeServer) requests(msgType uint16) []fakeRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []fakeRequest
	for _, r := range s.log {
		if r.MsgType == msgType {
			out = append(out, r)
		}
	}
	return out
}

// push writes unsolicited bytes to the most recent client.
func (s *fakeServer) push(data []byte) {
	s.mu.Lock()
	addr, conn := s.lastAddr, s.lastConn
	s.mu.Unlock()
	if s.udp && addr != nil {
		_, _ = s.pc.WriteTo(data, addr)
	} else if conn != nil {
		_, _ = conn.Write(data)
	}
}

func (s *fakeServer) dispatch(pkt []byte, from net.Addr, write func([]byte)) {
	if len(pkt) < 20 {
		return
	}
	raw := append([]byte(nil), pkt...)
	r := fakeRequest{MsgType: binary.BigEndian.Uint16(raw[0:2]), Raw: raw, At: time.Now(), From: from, Write: write}
	copy(r.TxID[:], raw[8:20])
	_, r.Attrs, _ = parseSTUNMessage(raw, r.TxID)

	s.mu.Lock()
	for _, prev := range s.log {
		if prev.MsgType == r.MsgType {
			r.N++
		}
	}
	r.N++
	s.log = append(s.log, r)
	h := s.handlers[r.MsgType]
	s.mu.Unlock()

	if h == nil {
		return
	}
	for _, rep := range h(r) {
		if rep.Delay > 0 {
			time.Sleep(rep.Delay)
		}
		write(rep.Data)
	}
}

func (s *fakeServer) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, 65536)
	for {
		n, from, err := s.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		s.mu.Lock()
		s.lastAddr = from
		s.mu.Unlock()
		s.dispatch(buf[:n], from, func(b []byte) { _, _ = s.pc.WriteTo(b, from) })
	}
}

func (s *fakeServer) acceptTCP() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.lastConn = c
		s.conns = append(s.conns, c)
		s.mu.Unlock()
		s.wg.Add(1)
		go s.serveTCP(c)
	}
}

func (s *fakeServer) serveTCP(c net.Conn) {
	defer s.wg.Done()
	defer c.Close()
	for {
		hdr := make([]byte, 20)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		body := make([]byte, int(binary.BigEndian.Uint16(hdr[2:4])))
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		s.dispatch(append(hdr, body...), c.RemoteAddr(), func(b []byte) { _, _ = c.Write(b) })
	}
}

// --- message builders for scripted replies ---

// stunMsg builds a STUN message with the given type, txID and attributes.
func stunMsg(msgType uint16, txID [12]byte, attrs ...stunAttr) []byte {
	return buildRequestTx(msgType, attrs, nil, txID)
}

func errorCodeAttr(code int, reason string) stunAttr {
	return stunAttr{typ: attrErrorCode, val: append([]byte{0, 0, byte(code / 100), byte(code % 100)}, reason...)}
}

func xorAddrAttr(typ uint16, ap netip.AddrPort, txID [12]byte) stunAttr {
	return stunAttr{typ: typ, val: encodeXORAddress(ap, txID)}
}

// reply is a handler that answers every request with one message of respType
// carrying attrs built per request.
func reply(respType uint16, attrs func(r fakeRequest) []stunAttr) fakeHandler {
	return func(r fakeRequest) []fakeReply {
		var as []stunAttr
		if attrs != nil {
			as = attrs(r)
		}
		return []fakeReply{{Data: stunMsg(respType, r.TxID, as...)}}
	}
}

// bindingOK answers Binding requests with XOR-MAPPED-ADDRESS = mapped.
func bindingOK(mapped netip.AddrPort) fakeHandler {
	return reply(stunMsgBindingResponse, func(r fakeRequest) []stunAttr {
		return []stunAttr{xorAddrAttr(attrXORMappedAddress, mapped, r.TxID)}
	})
}

// otherTxID returns a txID guaranteed to differ from id.
func otherTxID(id [12]byte) [12]byte {
	id[0] ^= 0xFF
	return id
}
