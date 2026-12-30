package turn

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/relayprobe/probe/probe"
)

// Final-fix tests: the relay test never goes red for a failure the probe
// itself caused (budget, cancellation), and its coverage cannot be forged.

func assertNotRedRelay(t *testing.T, res probe.CheckResult, why string) {
	t.Helper()
	if res.Status == probe.StatusDown {
		t.Fatalf("status = down, want not down (%s): %+v", why, res.Steps)
	}
	for _, st := range res.Steps {
		if (st.Name == stepRelayPermission || st.Name == stepRelayLoop) && st.Status == probe.StatusDown {
			t.Errorf("step %q down: %+v", st.Name, st)
		}
	}
	if !hasStep(res.Steps, stepRelayLoop, probe.StatusHealthy, why) {
		t.Errorf("missing inconclusive Relay Round-trip with %q: %+v", why, res.Steps)
	}
	if res.Coverage != probe.CoverageAllocation || res.RelayRTTMs != nil {
		t.Errorf("coverage %s rtt %v, want allocation / nil", res.Coverage, res.RelayRTTMs)
	}
}

// I1: a TCP target silent on UDP 3478 with ~900 ms left. B's Binding used to
// take all the time to the release reserve, so CreatePermission was never
// sent and graded down. Now the Binding takes a third, and the loop window
// left (< 300 ms) is too short to blame the relay even on a trusted network.
func TestRelayShortBudgetSilentUDPNotDown(t *testing.T) {
	silent := newFakeUDPServer(t)
	orig := peerBindingStreamPort
	peerBindingStreamPort = int(netip.MustParseAddrPort(silent.addr()).Port())
	t.Cleanup(func() { peerBindingStreamPort = orig })

	s := newFakeTCPServer(t)
	f := newFakeRelay(t, s, "127.0.0.1:0")
	f.set(func(f *fakeRelay) { f.dropSend = true })
	s.handle(stunMsgBindingRequest, func(r fakeRequest) []fakeReply {
		return []fakeReply{{Data: stunMsg(stunMsgBindingResponse, r.TxID, xorAddrAttr(attrXORMappedAddress, netip.MustParseAddrPort(r.From.String()), r.TxID))}}
	})
	opts := relayOpts(s)
	opts.URL = "turn:" + s.addr() + "?transport=tcp"
	opts.Timeout = 900 * time.Millisecond
	opts.TrustPeerNetwork = true
	begin := time.Now()
	res := Check(context.Background(), opts)
	if el := time.Since(begin); el > opts.Timeout+250*time.Millisecond {
		t.Errorf("Check took %v", el)
	}
	if len(silent.requests(stunMsgBindingRequest)) == 0 {
		t.Fatal("B's Binding never tried the UDP fallback port")
	}
	if st, ok := findStep(res.Steps, stepRelayPermission); !ok || st.Status != probe.StatusHealthy || st.Code != "OK" {
		t.Errorf("permission step = %+v (present %v), want created", st, ok)
	}
	assertNotRedRelay(t, res, reasonNoTimeText)
	if len(s.requests(stunMsgRefreshRequest)) != 1 {
		t.Error("allocation not released")
	}
}

// reasonNoTimeText is the inconclusive reason for a budget-limited test.
const reasonNoTimeText = "not enough time left to test media"

// I1: an unanswered CreatePermission with less than a fair window left is
// inconclusive, not down.
func TestRelayPermissionShortWindowNotDown(t *testing.T) {
	s := newFakeUDPServer(t)
	newFakeRelay(t, s, "127.0.0.1:0")
	s.handle(stunMsgCreatePermRequest, func(fakeRequest) []fakeReply { return nil })
	opts := relayOpts(s)
	opts.Timeout = 1200 * time.Millisecond // ~700 ms to the release reserve: < 1 s
	opts.TrustPeerNetwork = true
	res := Check(context.Background(), opts)
	if res.Status != probe.StatusHealthy {
		t.Fatalf("status = %s, want healthy: %+v", res.Status, res.Steps)
	}
	if !hasStep(res.Steps, stepRelayPermission, probe.StatusHealthy, "no CreatePermission response in the") {
		t.Errorf("permission step not inconclusive: %+v", res.Steps)
	}
	assertNotRedRelay(t, res, reasonNoTimeText)
}

// I1: trusted network, media broken, but the loop only had ~200 ms: a lost
// token is not the relay's fault yet.
func TestRelayTinyLoopWindowTrustedNotDown(t *testing.T) {
	s := newFakeUDPServer(t)
	f := newFakeRelay(t, s, "127.0.0.1:0")
	f.set(func(f *fakeRelay) { f.dropSend = true })
	opts := relayOpts(s)
	opts.Timeout = 700 * time.Millisecond
	opts.TrustPeerNetwork = true
	res := Check(context.Background(), opts)
	assertNotRedRelay(t, res, reasonNoTimeText)
	if len(s.requests(stunMsgSendIndication)) == 0 {
		t.Error("no Send indication: the loop never ran")
	}
}

// I2: the caller cancels during the loop: inconclusive "check cancelled",
// never down, and the allocation is still released.
func TestRelayCancelledMidLoopNotDown(t *testing.T) {
	s := newFakeUDPServer(t)
	f := newFakeRelay(t, s, "127.0.0.1:0")
	f.set(func(f *fakeRelay) { f.dropSend = true })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var once sync.Once
	s.handle(stunMsgSendIndication, func(r fakeRequest) []fakeReply {
		once.Do(cancel)
		return nil
	})
	opts := relayOpts(s)
	opts.Timeout = 3 * time.Second
	opts.TrustPeerNetwork = true
	begin := time.Now()
	res := Check(ctx, opts)
	if el := time.Since(begin); el > 2*time.Second {
		t.Errorf("Check took %v after a cancel, want prompt return", el)
	}
	assertNotRedRelay(t, res, "check cancelled")
	if refs := s.requests(stunMsgRefreshRequest); len(refs) != 1 || !refreshLifetimeZero(refs[0]) {
		t.Errorf("Refresh LIFETIME 0 requests = %d, want 1 (release attempted)", len(refs))
	}
}

// I3: a server that reflects each Send indication straight back as a Data
// indication (nothing relayed to the peer) must not earn coverage relay.
func TestRelayReflectingServerNotRelay(t *testing.T) {
	s := newFakeUDPServer(t)
	f := newFakeRelay(t, s, "127.0.0.1:0")
	f.set(func(f *fakeRelay) { f.dropSend, f.dropInbound = true, true })
	s.handle(stunMsgSendIndication, func(r fakeRequest) []fakeReply {
		peer, ok := parseXORAddrPort(r.Attrs[attrXORPeerAddress], r.TxID)
		if !ok {
			return nil
		}
		var txID [12]byte
		copy(txID[:], "reflected\x00\x00\x01")
		return []fakeReply{{Data: stunMsg(stunMsgDataIndication, txID,
			xorAddrAttr(attrXORPeerAddress, peer, txID),
			stunAttr{typ: attrData, val: r.Attrs[attrData]})}}
	})
	res := Check(context.Background(), relayOpts(s))
	if res.Status != probe.StatusHealthy || res.Coverage != probe.CoverageAllocation || res.RelayRTTMs != nil {
		t.Fatalf("got %s/%s rtt %v, want healthy/allocation/nil: %+v", res.Status, res.Coverage, res.RelayRTTMs, res.Steps)
	}
	if !hasStep(res.Steps, stepRelayLoop, probe.StatusHealthy, "relay test inconclusive from this network") {
		t.Errorf("steps %+v", res.Steps)
	}
}

// I3: B's reply arriving with a XOR-PEER-ADDRESS that is not B's IP does not
// count (only the peer the permission names can complete the loop).
func TestRelayWrongPeerAddressNotRelay(t *testing.T) {
	s := newFakeUDPServer(t)
	f := newFakeRelay(t, s, "127.0.0.1:0")
	f.set(func(f *fakeRelay) { f.fakePeer = netip.MustParseAddrPort("198.51.100.7:4000") })
	res := Check(context.Background(), relayOpts(s))
	if res.Coverage == probe.CoverageRelay || res.RelayRTTMs != nil {
		t.Fatalf("coverage %s rtt %v from a foreign peer address: %+v", res.Coverage, res.RelayRTTMs, res.Steps)
	}
}

// I3: B answers a token with a different, random reply — never the token.
func TestRelayPeerRepliesWithOwnToken(t *testing.T) {
	s := newFakeUDPServer(t)
	f := newFakeRelay(t, s, "127.0.0.1:0")
	peers := spyOnPeers(t)
	var mu sync.Mutex
	var sentTokens [][]byte
	s.handle(stunMsgSendIndication, func(r fakeRequest) []fakeReply {
		mu.Lock()
		sentTokens = append(sentTokens, append([]byte(nil), r.Attrs[attrData]...))
		mu.Unlock()
		return f.send(r)
	})
	res := Check(context.Background(), relayOpts(s))
	if res.Coverage != probe.CoverageRelay {
		t.Fatalf("coverage %s: %+v", res.Coverage, res.Steps)
	}
	ps := peers()
	if len(ps) != 1 {
		t.Fatalf("peer sockets = %d", len(ps))
	}
	mu.Lock()
	defer mu.Unlock()
	for _, p := range ps[0].payloads(f.relayed()) {
		for _, tok := range sentTokens {
			if string(p) == string(tok) {
				t.Errorf("B echoed the request token %x instead of a reply token", tok)
			}
		}
	}
	if len(ps[0].payloads(f.relayed())) < 2 {
		t.Errorf("B sent %d datagrams to R, want warm-up + reply", len(ps[0].payloads(f.relayed())))
	}
}

// M6: the server drops the control connection mid-loop: inconclusive, and the
// reason names the connection, not the time budget.
func TestRelayConnectionLostMidLoop(t *testing.T) {
	udp := newFakeUDPServer(t)
	udp.handle(stunMsgBindingRequest, bindingEcho)
	orig := peerBindingStreamPort
	peerBindingStreamPort = int(netip.MustParseAddrPort(udp.addr()).Port())
	t.Cleanup(func() { peerBindingStreamPort = orig })

	s := newFakeTCPServer(t)
	f := newFakeRelay(t, s, "127.0.0.1:0")
	f.set(func(f *fakeRelay) { f.dropSend = true })
	s.handle(stunMsgBindingRequest, func(r fakeRequest) []fakeReply {
		return []fakeReply{{Data: stunMsg(stunMsgBindingResponse, r.TxID, xorAddrAttr(attrXORMappedAddress, netip.MustParseAddrPort(r.From.String()), r.TxID))}}
	})
	s.handle(stunMsgSendIndication, func(fakeRequest) []fakeReply {
		s.mu.Lock()
		c := s.lastConn
		s.mu.Unlock()
		_ = c.Close()
		return nil
	})
	opts := relayOpts(s)
	opts.URL = "turn:" + s.addr() + "?transport=tcp"
	opts.TrustPeerNetwork = true
	res := Check(context.Background(), opts)
	assertNotRedRelay(t, res, "connection to the server failed during the round-trip")
	if hasStep(res.Steps, stepRelayLoop, probe.StatusHealthy, reasonNoTimeText) {
		t.Errorf("blamed the budget for a dropped connection: %+v", res.Steps)
	}
}
