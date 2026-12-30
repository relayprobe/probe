package turn

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var testMapped = netip.MustParseAddrPort("203.0.113.42:54321")

func dialFake(t *testing.T, s *fakeServer) net.Conn {
	t.Helper()
	network := "tcp"
	if s.udp {
		network = "udp"
	}
	c, err := net.Dial(network, s.addr())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func newTestTxn(t *testing.T, s *fakeServer, timeout time.Duration) *txn {
	t.Helper()
	return &txn{conn: dialFake(t, s), udp: s.udp, deadline: time.Now().Add(timeout)}
}

func TestTxnDiscardsMismatchedTxID(t *testing.T) {
	s := newFakeUDPServer(t)
	s.handle(stunMsgBindingRequest, func(r fakeRequest) []fakeReply {
		wrong := otherTxID(r.TxID)
		return []fakeReply{
			{Data: stunMsg(stunMsgBindingResponse, wrong, xorAddrAttr(attrXORMappedAddress, netip.MustParseAddrPort("198.51.100.1:1"), wrong))},
			{Data: stunMsg(stunMsgBindingResponse, r.TxID, xorAddrAttr(attrXORMappedAddress, testMapped, r.TxID))},
		}
	})
	tx := newTestTxn(t, s, 2*time.Second)

	req, id := buildRequest(stunMsgBindingRequest, nil, nil)
	typ, attrs, err := tx.do(req, id)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	if typ != stunMsgBindingResponse {
		t.Fatalf("type = %#x, want Binding success", typ)
	}
	if got, _ := parseXORAddress(attrs[attrXORMappedAddress], id); got != testMapped.String() {
		t.Fatalf("mapped = %q, want %s (the matching response)", got, testMapped)
	}
}

func TestTxnRetransmitsUDP(t *testing.T) {
	s := newFakeUDPServer(t)
	ok := bindingOK(testMapped)
	s.handle(stunMsgBindingRequest, func(r fakeRequest) []fakeReply {
		if r.N <= 2 {
			return nil // drop
		}
		return ok(r)
	})
	tx := newTestTxn(t, s, 3*time.Second)

	req, id := buildRequest(stunMsgBindingRequest, nil, nil)
	if _, _, err := tx.do(req, id); err != nil {
		t.Fatalf("do: %v", err)
	}
	got := s.requests(stunMsgBindingRequest)
	if len(got) != 3 {
		t.Fatalf("request count = %d, want 3", len(got))
	}
	if gap := got[1].At.Sub(got[0].At); gap < 450*time.Millisecond {
		t.Errorf("first retransmit after %v, want >= 450ms", gap)
	}
	if gap := got[2].At.Sub(got[1].At); gap < 900*time.Millisecond {
		t.Errorf("second retransmit after %v, want >= 900ms (RTO doubling)", gap)
	}
	for _, r := range got {
		if r.TxID != id {
			t.Errorf("retransmission changed txID")
		}
	}
}

func TestTxnRespectsDeadline(t *testing.T) {
	s := newFakeUDPServer(t) // no handlers: silent
	tx := newTestTxn(t, s, time.Second)

	start := time.Now()
	req, id := buildRequest(stunMsgBindingRequest, nil, nil)
	_, _, err := tx.do(req, id)
	if err == nil {
		t.Fatal("expected timeout error from silent server")
	}
	if el := time.Since(start); el > 1100*time.Millisecond {
		t.Fatalf("returned after %v, want <= 1.1s", el)
	}
}

func TestTxnStreamFramingAndBound(t *testing.T) {
	t.Run("two messages in one write", func(t *testing.T) {
		s := newFakeTCPServer(t)
		s.handle(stunMsgBindingRequest, func(r fakeRequest) []fakeReply {
			ind := stunMsg(stunMsgDataIndication, otherTxID(r.TxID), stunAttr{typ: attrData, val: []byte("first")})
			resp := stunMsg(stunMsgBindingResponse, r.TxID, xorAddrAttr(attrXORMappedAddress, testMapped, r.TxID))
			return []fakeReply{{Data: append(ind, resp...)}}
		})
		tx := newTestTxn(t, s, 2*time.Second)
		tx.collect = true

		req, id := buildRequest(stunMsgBindingRequest, nil, nil)
		typ, attrs, err := tx.do(req, id)
		if err != nil || typ != stunMsgBindingResponse {
			t.Fatalf("do = (%#x, %v), want Binding success", typ, err)
		}
		if got, _ := parseXORAddress(attrs[attrXORMappedAddress], id); got != testMapped.String() {
			t.Fatalf("mapped = %q", got)
		}
		m, err := tx.nextIndication(time.Now().Add(200 * time.Millisecond))
		if err != nil || m.msgType != stunMsgDataIndication || string(m.attrs[attrData]) != "first" {
			t.Fatalf("nextIndication = (%#x, %q, %v), want the first message of the write", m.msgType, m.attrs[attrData], err)
		}
	})

	t.Run("oversized body rejected", func(t *testing.T) {
		s := newFakeTCPServer(t)
		s.handle(stunMsgBindingRequest, func(r fakeRequest) []fakeReply {
			hdr := stunMsg(stunMsgBindingResponse, r.TxID)
			binary.BigEndian.PutUint16(hdr[2:4], 9000)
			return []fakeReply{{Data: hdr}}
		})
		tx := newTestTxn(t, s, 2*time.Second)

		start := time.Now()
		req, id := buildRequest(stunMsgBindingRequest, nil, nil)
		_, _, err := tx.do(req, id)
		if err == nil || !strings.Contains(err.Error(), "too large") {
			t.Fatalf("err = %v, want \"too large\"", err)
		}
		if el := time.Since(start); el > 500*time.Millisecond {
			t.Fatalf("took %v: oversized frame should fail immediately, not wait for the deadline", el)
		}
	})
}

// floodReplies returns n junk / mismatched / oversized datagrams, paced so the
// loopback receive buffer does not overflow and drop the real answer.
func floodReplies(r fakeRequest, n int) []fakeReply {
	wrong := otherTxID(r.TxID)
	badCookie := stunMsg(stunMsgBindingResponse, r.TxID)
	binary.BigEndian.PutUint32(badCookie[4:8], 0xDEADBEEF)
	kinds := [][]byte{
		stunMsg(stunMsgBindingResponse, wrong), // mismatched txID
		{0x01, 0x02, 0x03},                     // too short
		badCookie,                              // invalid cookie
		append(stunMsg(stunMsgBindingResponse, wrong), make([]byte, 4000)...), // oversized/garbage tail
	}
	out := make([]fakeReply, 0, n)
	for i := 0; i < n; i++ {
		rep := fakeReply{Data: kinds[i%len(kinds)]}
		if i%50 == 49 {
			rep.Delay = time.Millisecond
		}
		out = append(out, rep)
	}
	return out
}

func TestTxnFloodIsBounded(t *testing.T) {
	s := newFakeUDPServer(t)
	ok := bindingOK(testMapped)
	s.handle(stunMsgBindingRequest, func(r fakeRequest) []fakeReply {
		if r.N > 1 {
			return nil // answer the first transmission only
		}
		return append(floodReplies(r, 1000), ok(r)...)
	})
	tx := newTestTxn(t, s, 3*time.Second)

	req, id := buildRequest(stunMsgBindingRequest, nil, nil)
	typ, _, err := tx.do(req, id)
	if err != nil || typ != stunMsgBindingResponse {
		t.Fatalf("do = (%#x, %v), want Binding success after flood", typ, err)
	}
	if len(tx.indications) != 0 {
		t.Errorf("flood queued %d indications, want 0", len(tx.indications))
	}
}

func TestTxnEndlessFloodHitsDeadline(t *testing.T) {
	s := newFakeUDPServer(t)
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	s.handle(stunMsgBindingRequest, func(r fakeRequest) []fakeReply {
		if r.N == 1 {
			go func() {
				junk := stunMsg(stunMsgBindingResponse, otherTxID(r.TxID))
				for {
					select {
					case <-stop:
						return
					default:
					}
					s.push(junk)
					time.Sleep(50 * time.Microsecond)
				}
			}()
		}
		return nil
	})
	tx := newTestTxn(t, s, time.Second)

	start := time.Now()
	req, id := buildRequest(stunMsgBindingRequest, nil, nil)
	if _, _, err := tx.do(req, id); err == nil {
		t.Fatal("expected error when the answer never comes")
	}
	if el := time.Since(start); el > 1100*time.Millisecond {
		t.Fatalf("flooded do returned after %v, want <= 1.1s", el)
	}
}

func TestTxnQueuesDataIndications(t *testing.T) {
	s := newFakeUDPServer(t)
	peer := netip.MustParseAddrPort("198.51.100.9:40000")
	ok := bindingOK(testMapped)
	s.handle(stunMsgBindingRequest, func(r fakeRequest) []fakeReply {
		if r.N == 1 {
			ind := stunMsg(stunMsgDataIndication, otherTxID(r.TxID),
				xorAddrAttr(attrXORPeerAddress, peer, r.TxID),
				stunAttr{typ: attrData, val: []byte("token-0123456789")})
			return append([]fakeReply{{Data: ind}}, ok(r)...)
		}
		return ok(r)
	})
	tx := newTestTxn(t, s, 2*time.Second)
	tx.collect = true

	for i := 0; i < 2; i++ { // second do reuses the read buffer
		req, id := buildRequest(stunMsgBindingRequest, nil, nil)
		if typ, _, err := tx.do(req, id); err != nil || typ != stunMsgBindingResponse {
			t.Fatalf("do #%d = (%#x, %v)", i+1, typ, err)
		}
	}

	m, err := tx.nextIndication(time.Now().Add(200 * time.Millisecond))
	if err != nil || m.msgType != stunMsgDataIndication {
		t.Fatalf("nextIndication = (%#x, %v), want queued Data indication", m.msgType, err)
	}
	if string(m.attrs[attrData]) != "token-0123456789" {
		t.Fatalf("DATA = %q, corrupted by buffer reuse?", m.attrs[attrData])
	}
	if got, ok := parseXORAddrPort(m.attrs[attrXORPeerAddress], m.txID); !ok || got != peer {
		t.Fatalf("XOR-PEER-ADDRESS = %v (%v), want %s decoded with the indication's txID", got, ok, peer)
	}
	if tx.queuedBytes != 0 {
		t.Errorf("queuedBytes = %d after draining, want 0", tx.queuedBytes)
	}

	// Nothing more queued: a read until `until` times out promptly.
	start := time.Now()
	if _, err := tx.nextIndication(time.Now().Add(150 * time.Millisecond)); err == nil {
		t.Fatal("expected timeout with empty queue")
	}
	if el := time.Since(start); el > 400*time.Millisecond {
		t.Fatalf("nextIndication overran its bound: %v", el)
	}

	// Newly read (pushed) indication.
	s.push(stunMsg(stunMsgDataIndication, [12]byte{9}, stunAttr{typ: attrData, val: []byte("pushed")}))
	m, err = tx.nextIndication(time.Now().Add(time.Second))
	if err != nil || string(m.attrs[attrData]) != "pushed" {
		t.Fatalf("nextIndication (pushed) = (%q, %v)", m.attrs[attrData], err)
	}
}

// TestTxnDropsIndicationsWhenNotCollecting: outside a relay test, Data
// indications read during a transaction are not held.
func TestTxnDropsIndicationsWhenNotCollecting(t *testing.T) {
	s := newFakeUDPServer(t)
	ok := bindingOK(testMapped)
	s.handle(stunMsgBindingRequest, func(r fakeRequest) []fakeReply {
		ind := stunMsg(stunMsgDataIndication, otherTxID(r.TxID), stunAttr{typ: attrData, val: []byte("x")})
		return append([]fakeReply{{Data: ind}}, ok(r)...)
	})
	tx := newTestTxn(t, s, 2*time.Second)
	req, id := buildRequest(stunMsgBindingRequest, nil, nil)
	if _, _, err := tx.do(req, id); err != nil {
		t.Fatalf("do: %v", err)
	}
	if n := len(tx.indications); n != 0 {
		t.Fatalf("queued %d indications while not collecting, want 0", n)
	}
}

// TestTxnIndicationQueueByteCap: large indications stop being queued once
// maxQueuedBytes is reached, well before the count cap.
func TestTxnIndicationQueueByteCap(t *testing.T) {
	s := newFakeUDPServer(t)
	ok := bindingOK(testMapped)
	big := bytes.Repeat([]byte{0x5A}, 60000)
	s.handle(stunMsgBindingRequest, func(r fakeRequest) []fakeReply {
		ind := stunMsg(stunMsgDataIndication, otherTxID(r.TxID), stunAttr{typ: attrData, val: big})
		var out []fakeReply
		for i := 0; i < 10; i++ {
			out = append(out, fakeReply{Data: ind})
		}
		return append(out, ok(r)...)
	})
	tx := newTestTxn(t, s, 2*time.Second)
	tx.collect = true
	req, id := buildRequest(stunMsgBindingRequest, nil, nil)
	if _, _, err := tx.do(req, id); err != nil {
		t.Fatalf("do: %v", err)
	}
	if n := len(tx.indications); n == 0 || n*len(big) > maxQueuedBytes {
		t.Fatalf("queued %d × %d bytes, want 1..%d bytes", n, len(big), maxQueuedBytes)
	}
	if tx.queuedBytes > maxQueuedBytes {
		t.Fatalf("queuedBytes = %d > %d", tx.queuedBytes, maxQueuedBytes)
	}
}

// TestTxnHonoursContext: with ctx set, a cancel ends a pending transaction
// and an indication wait at once; without it only the deadline counts.
func TestTxnHonoursContext(t *testing.T) {
	s := newFakeUDPServer(t) // silent
	for _, wait := range []string{"do", "nextIndication"} {
		t.Run(wait, func(t *testing.T) {
			tx := newTestTxn(t, s, 3*time.Second)
			ctx, cancel := context.WithCancel(context.Background())
			tx.ctx = ctx
			time.AfterFunc(100*time.Millisecond, cancel)
			start := time.Now()
			var err error
			if wait == "do" {
				req, id := buildRequest(stunMsgBindingRequest, nil, nil)
				_, _, err = tx.do(req, id)
			} else {
				_, err = tx.nextIndication(time.Now().Add(3 * time.Second))
			}
			if !errors.Is(err, context.Canceled) {
				t.Errorf("err = %v, want context.Canceled", err)
			}
			if el := time.Since(start); el > time.Second {
				t.Errorf("returned after %v, want soon after the cancel", el)
			}
		})
	}
}

func TestTxnNoBudgetIsDistinct(t *testing.T) {
	s := newFakeUDPServer(t)
	s.handle(stunMsgBindingRequest, bindingOK(testMapped))
	tx := newTestTxn(t, s, 0)
	req, id := buildRequest(stunMsgBindingRequest, nil, nil)
	if _, _, err := tx.do(req, id); !errors.Is(err, errNoBudget) || !isTimeout(err) {
		t.Fatalf("err = %v, want errNoBudget (a timeout)", err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := len(s.requests(stunMsgBindingRequest)); n != 0 {
		t.Errorf("server saw %d requests, want 0 (never sent)", n)
	}
}

func TestTxnIndicationQueueIsBounded(t *testing.T) {
	s := newFakeUDPServer(t)
	ok := bindingOK(testMapped)
	s.handle(stunMsgBindingRequest, func(r fakeRequest) []fakeReply {
		ind := stunMsg(stunMsgDataIndication, otherTxID(r.TxID), stunAttr{typ: attrData, val: []byte("x")})
		var out []fakeReply
		for i := 0; i < 500; i++ {
			rep := fakeReply{Data: ind}
			if i%50 == 49 {
				rep.Delay = time.Millisecond
			}
			out = append(out, rep)
		}
		return append(out, ok(r)...)
	})
	tx := newTestTxn(t, s, 3*time.Second)
	tx.collect = true

	req, id := buildRequest(stunMsgBindingRequest, nil, nil)
	if _, _, err := tx.do(req, id); err != nil {
		t.Fatalf("do: %v", err)
	}
	if n := len(tx.indications); n == 0 || n > maxQueuedIndications {
		t.Fatalf("queued %d indications, want 1..%d", n, maxQueuedIndications)
	}
}

func TestBuildRequestIntegrity(t *testing.T) {
	txID := [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	c := &creds{username: "user", password: "pass", realm: "example.org", nonce: "nonce-1"}
	pkt := buildRequestTx(stunMsgAllocateRequest, []stunAttr{{typ: attrRequestedTransport, val: []byte{17, 0, 0, 0}}}, c, txID)

	if got := int(binary.BigEndian.Uint16(pkt[2:4])); got != len(pkt)-20 {
		t.Fatalf("header length = %d, want %d (must include MESSAGE-INTEGRITY)", got, len(pkt)-20)
	}
	mi := pkt[len(pkt)-24:]
	if binary.BigEndian.Uint16(mi[0:2]) != attrMessageIntegrity || binary.BigEndian.Uint16(mi[2:4]) != 20 {
		t.Fatalf("last attribute is not a 20-byte MESSAGE-INTEGRITY: %x", mi[:4])
	}
	_, attrs, err := parseSTUNMessage(pkt, txID)
	if err != nil {
		t.Fatal(err)
	}
	if string(attrs[attrUsername]) != "user" || string(attrs[attrRealm]) != "example.org" || string(attrs[attrNonce]) != "nonce-1" {
		t.Fatalf("USERNAME/REALM/NONCE = %q/%q/%q", attrs[attrUsername], attrs[attrRealm], attrs[attrNonce])
	}

	// Independently computed (Python hmac/hashlib) over the header with
	// length adjusted to include MI, plus all attributes before MI.
	want, _ := hex.DecodeString("8f13da1a2e2cf4c9332eedd2dc7a67bed16b3762")
	if !bytes.Equal(mi[4:], want) {
		t.Fatalf("MESSAGE-INTEGRITY = %x, want %x", mi[4:], want)
	}
	key := md5.Sum([]byte("user:example.org:pass"))
	mac := hmac.New(sha1.New, key[:])
	mac.Write(pkt[:len(pkt)-24])
	if !bytes.Equal(mac.Sum(nil), mi[4:]) {
		t.Fatal("MESSAGE-INTEGRITY does not verify over the preceding bytes")
	}

	// Without creds: no auth attributes.
	plain, _ := buildRequest(stunMsgBindingRequest, nil, nil)
	if len(plain) != 20 {
		t.Fatalf("unauthenticated Binding = %d bytes, want 20", len(plain))
	}
}

func TestEncodeXORAddressRoundTrip(t *testing.T) {
	txID := [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	cases := []struct{ in, want string }{
		{"198.51.100.7:49152", "198.51.100.7:49152"},
		{"[2606:4700:4700::1111]:3478", "[2606:4700:4700::1111]:3478"},
		{"[::ffff:198.51.100.7]:5000", "198.51.100.7:5000"},
	}
	for _, tc := range cases {
		v := encodeXORAddress(netip.MustParseAddrPort(tc.in), txID)
		got, ok := parseXORAddress(v, txID)
		if !ok || got != tc.want {
			t.Errorf("round trip %s = (%q, %v), want %s", tc.in, got, ok, tc.want)
		}
	}
}

func TestTxnReturnsErrorResponse(t *testing.T) {
	s := newFakeTCPServer(t)
	s.handle(stunMsgAllocateRequest, reply(stunMsgAllocateError, func(fakeRequest) []stunAttr {
		return []stunAttr{errorCodeAttr(401, "Unauthorized"), {typ: attrRealm, val: []byte("example.org")}}
	}))
	tx := newTestTxn(t, s, 2*time.Second)

	req, id := buildRequest(stunMsgAllocateRequest, []stunAttr{{typ: attrRequestedTransport, val: []byte{17, 0, 0, 0}}}, nil)
	typ, attrs, err := tx.do(req, id)
	if err != nil || typ != stunMsgAllocateError {
		t.Fatalf("do = (%#x, %v), want Allocate error response", typ, err)
	}
	if code, reason := parseErrorCode(attrs[attrErrorCode]); code != 401 || reason != "Unauthorized" {
		t.Fatalf("ERROR-CODE = %d %q", code, reason)
	}
}

func TestTxnStreamReassemblesSplitFrames(t *testing.T) {
	s := newFakeTCPServer(t)
	s.handle(stunMsgBindingRequest, func(r fakeRequest) []fakeReply {
		m := stunMsg(stunMsgBindingResponse, r.TxID, xorAddrAttr(attrXORMappedAddress, testMapped, r.TxID))
		const gap = 20 * time.Millisecond
		return []fakeReply{
			{Data: m[:10]},
			{Delay: gap, Data: m[10:20]},
			{Delay: gap, Data: m[20:24]},
			{Delay: gap, Data: m[24:]},
		}
	})
	tx := newTestTxn(t, s, 2*time.Second)

	req, id := buildRequest(stunMsgBindingRequest, nil, nil)
	typ, attrs, err := tx.do(req, id)
	if err != nil || typ != stunMsgBindingResponse {
		t.Fatalf("do = (%#x, %v), want Binding success from split frame", typ, err)
	}
	if got, _ := parseXORAddress(attrs[attrXORMappedAddress], id); got != testMapped.String() {
		t.Fatalf("mapped = %q", got)
	}
}

func TestTxnStreamDeadlineMidFrameNoDesync(t *testing.T) {
	s := newFakeTCPServer(t)
	s.handle(stunMsgBindingRequest, func(r fakeRequest) []fakeReply {
		if r.N == 1 {
			// Half a Data indication, then the rest after the first deadline.
			ind := stunMsg(stunMsgDataIndication, otherTxID(r.TxID), stunAttr{typ: attrData, val: []byte("split-frame-data")})
			return []fakeReply{{Data: ind[:26]}, {Delay: 500 * time.Millisecond, Data: ind[26:]}}
		}
		return bindingOK(testMapped)(r)
	})
	c := dialFake(t, s)
	tx := &txn{conn: c, deadline: time.Now().Add(200 * time.Millisecond), collect: true}

	req1, id1 := buildRequest(stunMsgBindingRequest, nil, nil)
	if _, _, err := tx.do(req1, id1); err == nil {
		t.Fatal("first do: expected deadline error mid-frame")
	}

	tx.deadline = time.Now().Add(2 * time.Second)
	req2, id2 := buildRequest(stunMsgBindingRequest, nil, nil)
	typ, attrs, err := tx.do(req2, id2)
	if err != nil || typ != stunMsgBindingResponse {
		t.Fatalf("second do = (%#x, %v), want Binding success (stream desynced?)", typ, err)
	}
	if got, _ := parseXORAddress(attrs[attrXORMappedAddress], id2); got != testMapped.String() {
		t.Fatalf("mapped = %q", got)
	}
	m, err := tx.nextIndication(time.Now().Add(200 * time.Millisecond))
	if err != nil || string(m.attrs[attrData]) != "split-frame-data" {
		t.Fatalf("nextIndication = (%q, %v), want the frame completed after the deadline", m.attrs[attrData], err)
	}
}

func TestTxnDiscardsOtherMethodWithSameTxID(t *testing.T) {
	s := newFakeUDPServer(t)
	s.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply {
		return []fakeReply{
			{Data: stunMsg(stunMsgRefreshSuccess, r.TxID)},
			{Data: stunMsg(stunMsgBindingResponse, r.TxID)},
			{Data: stunMsg(stunMsgAllocateError, r.TxID, errorCodeAttr(401, "Unauthorized"))},
		}
	})
	tx := newTestTxn(t, s, 2*time.Second)

	req, id := buildRequest(stunMsgAllocateRequest, nil, nil)
	typ, _, err := tx.do(req, id)
	if err != nil || typ != stunMsgAllocateError {
		t.Fatalf("do = (%#x, %v), want the Allocate error response, other methods discarded", typ, err)
	}
}
