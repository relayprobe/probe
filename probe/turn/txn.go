package turn

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"time"
)

const (
	stunInitialRTO       = 500 * time.Millisecond // RFC 8489 §6.2.1; doubles per retransmission
	maxSTUNBody          = 8192                   // stream read bound for one STUN message body
	udpBufSize           = 64 * 1024
	maxQueuedIndications = 64        // Data indications held while a transaction is pending
	maxQueuedBytes       = 256 << 10 // and their attribute bytes
)

var (
	// errSTUNTimeout is returned when no matching message arrives before the deadline.
	errSTUNTimeout = fmt.Errorf("no STUN response before deadline: %w", os.ErrDeadlineExceeded)
	// errNoBudget is returned when the deadline passed before the request
	// could be sent at all: the server was never asked (still a timeout).
	errNoBudget = fmt.Errorf("no time left to send the request: %w", os.ErrDeadlineExceeded)
)

// stunMessage is a parsed STUN message whose attribute values own their memory.
type stunMessage struct {
	msgType uint16
	txID    [12]byte
	attrs   map[uint16][]byte
}

// txn runs STUN transactions over one client connection (UDP, TCP or TLS),
// all bounded by deadline. A literal with conn, udp and deadline set is ready
// to use; the remaining fields are optional or internal state.
type txn struct {
	conn     net.Conn
	udp      bool
	deadline time.Time

	// ctx, when set, also ends reads early once it is done (the relay test
	// sets it; nil means only deadline counts).
	ctx context.Context
	// collect queues Data indications read while do waits, for
	// nextIndication (the relay test sets it); otherwise they are dropped.
	collect bool

	indications []stunMessage // Data indications read while waiting in do
	queuedBytes int           // attribute bytes held in indications
	buf         []byte        // UDP datagram buffer
	stream      []byte        // stream bytes read but not yet framed
}

// do sends req and returns the first success/error response carrying txID
// for the request's method.
// Messages with other transaction IDs or an invalid header are discarded;
// Data indications are queued for nextIndication while collect is set. On UDP
// the request is retransmitted with RTO 500 ms doubling, never past the
// deadline. A deadline already passed returns errNoBudget without sending.
func (t *txn) do(req []byte, txID [12]byte) (msgType uint16, attrs map[uint16][]byte, err error) {
	if t.deadline.IsZero() {
		return 0, nil, errors.New("STUN transaction has no deadline")
	}
	if !time.Now().Before(t.deadline) {
		return 0, nil, errNoBudget
	}
	if err := t.ctxErr(); err != nil {
		return 0, nil, err
	}
	defer t.watchCtx()()
	if err := t.send(req); err != nil {
		return 0, nil, err
	}
	var reqMethod uint16
	if len(req) >= 2 {
		reqMethod = stunMethod(binary.BigEndian.Uint16(req[0:2]))
	}
	rto := stunInitialRTO
	nextSend := time.Now().Add(rto)

	for {
		until := t.deadline
		if t.udp && nextSend.Before(until) {
			until = nextSend
		}
		m, err := t.readMessage(until)
		if err == nil {
			switch {
			case m.msgType == stunMsgDataIndication:
				t.enqueue(m)
			case m.txID == txID && isSTUNResponse(m.msgType) && stunMethod(m.msgType) == reqMethod:
				return m.msgType, m.attrs, nil
			}
			continue
		}
		if err := t.ctxErr(); err != nil {
			return 0, nil, err
		}
		if !isTimeout(err) {
			return 0, nil, err
		}
		now := time.Now()
		if !now.Before(t.deadline) {
			return 0, nil, errSTUNTimeout
		}
		if t.udp && !now.Before(nextSend) {
			if err := t.send(req); err != nil {
				return 0, nil, err
			}
			rto *= 2
			nextSend = now.Add(rto)
		}
	}
}

// nextIndication returns a queued Data indication, or reads until one arrives,
// discarding anything else. It gives up at until (capped by the deadline).
func (t *txn) nextIndication(until time.Time) (stunMessage, error) {
	if len(t.indications) > 0 {
		m := t.indications[0]
		t.indications = t.indications[1:]
		t.queuedBytes -= attrBytes(m)
		return m, nil
	}
	if !t.deadline.IsZero() && t.deadline.Before(until) {
		until = t.deadline
	}
	if err := t.ctxErr(); err != nil {
		return stunMessage{}, err
	}
	defer t.watchCtx()()
	for {
		m, err := t.readMessage(until)
		if err != nil {
			if err := t.ctxErr(); err != nil {
				return stunMessage{}, err
			}
			if isTimeout(err) {
				return stunMessage{}, fmt.Errorf("no Data indication before deadline: %w", os.ErrDeadlineExceeded)
			}
			return stunMessage{}, err
		}
		if m.msgType == stunMsgDataIndication {
			return m, nil
		}
	}
}

// enqueue holds m for nextIndication while collecting, within the count and
// byte caps; otherwise m is dropped.
func (t *txn) enqueue(m stunMessage) {
	n := attrBytes(m)
	if t.collect && len(t.indications) < maxQueuedIndications && t.queuedBytes+n <= maxQueuedBytes {
		t.indications = append(t.indications, m)
		t.queuedBytes += n
	}
}

// dropIndications empties the queue.
func (t *txn) dropIndications() {
	t.indications, t.queuedBytes = nil, 0
}

func attrBytes(m stunMessage) int {
	n := 0
	for _, v := range m.attrs {
		n += len(v)
	}
	return n
}

// ctxErr is t.ctx's error, or nil when t.ctx is unset.
func (t *txn) ctxErr() error {
	if t.ctx == nil {
		return nil
	}
	return t.ctx.Err()
}

// watchCtx interrupts a blocked read once t.ctx is done; call the returned
// func to stop watching. Reads re-check ctxErr after setting their deadline,
// so a cancel racing with SetReadDeadline is not lost.
func (t *txn) watchCtx() (stop func()) {
	if t.ctx == nil {
		return func() {}
	}
	unwatch := context.AfterFunc(t.ctx, func() { _ = t.conn.SetReadDeadline(time.Now()) })
	return func() { unwatch() }
}

func (t *txn) send(req []byte) error {
	_ = t.conn.SetWriteDeadline(t.deadline)
	_, err := t.conn.Write(req)
	return err
}

// readMessage returns the next well-formed STUN message, silently skipping
// malformed datagrams / frames. It returns a timeout error at until, checked
// on every iteration so a flood cannot extend it.
func (t *txn) readMessage(until time.Time) (stunMessage, error) {
	for {
		if !time.Now().Before(until) {
			return stunMessage{}, os.ErrDeadlineExceeded
		}
		pkt, err := t.readPacket(until)
		if err != nil {
			return stunMessage{}, err
		}
		msgType, txID, attrs, err := parseSTUN(pkt)
		if err != nil {
			continue
		}
		return stunMessage{msgType: msgType, txID: txID, attrs: attrs}, nil
	}
}

// readPacket returns one datagram (UDP) or one length-framed STUN message
// (stream) in freshly allocated memory.
func (t *txn) readPacket(until time.Time) ([]byte, error) {
	if t.udp {
		if t.buf == nil {
			t.buf = make([]byte, udpBufSize)
		}
		_ = t.conn.SetReadDeadline(until)
		if err := t.ctxErr(); err != nil {
			return nil, err
		}
		for {
			n, err := t.conn.Read(t.buf)
			if err != nil {
				return nil, err
			}
			// Cheap header checks before allocating, so junk floods cost nothing.
			if n < 20 || t.buf[0]&0xC0 != 0 || binary.BigEndian.Uint32(t.buf[4:8]) != stunMagicCookie {
				continue
			}
			return append([]byte(nil), t.buf[:n]...), nil
		}
	}

	for {
		if len(t.stream) >= 20 {
			if t.stream[0]&0xC0 != 0 {
				return nil, errors.New("malformed STUN stream framing")
			}
			bodyLen := int(binary.BigEndian.Uint16(t.stream[2:4]))
			if bodyLen > maxSTUNBody {
				return nil, fmt.Errorf("STUN body too large (%d bytes)", bodyLen)
			}
			if n := 20 + bodyLen; len(t.stream) >= n {
				pkt := append([]byte(nil), t.stream[:n]...)
				t.stream = append(t.stream[:0], t.stream[n:]...)
				return pkt, nil
			}
		}
		if !time.Now().Before(until) {
			return nil, os.ErrDeadlineExceeded
		}
		var chunk [4096]byte
		_ = t.conn.SetReadDeadline(until)
		if err := t.ctxErr(); err != nil {
			return nil, err
		}
		n, err := t.conn.Read(chunk[:])
		t.stream = append(t.stream, chunk[:n]...)
		if err != nil && n == 0 {
			return nil, err
		}
	}
}

// stunMethod strips the class bits (0x0110) from a message type.
func stunMethod(msgType uint16) uint16 {
	return msgType & 0xFEEF
}

// isSTUNResponse reports whether msgType is a success or error response class.
func isSTUNResponse(msgType uint16) bool {
	return msgType&0x0100 != 0
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}
