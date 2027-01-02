package turn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/relayprobe/probe/probe"
)

// Server-supplied destinations (ALTERNATE-SERVER, XOR-RELAYED-ADDRESS, the
// alternate's peer-Binding address) pass the caller's policy
// (Options.AlternatePorts, Options.ServerSuppliedGuard) before anything is
// dialled or sent to them.

// acceptCounter is a TCP listener that records connection attempts.
type acceptCounter struct {
	ln net.Listener
	n  atomic.Int32
}

func newAcceptCounter(t *testing.T) *acceptCounter {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := &acceptCounter{ln: ln}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			a.n.Add(1)
			_ = c.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close(); <-done })
	return a
}

func (a *acceptCounter) addrPort() netip.AddrPort {
	return a.ln.Addr().(*net.TCPAddr).AddrPort()
}

// guardSpy is a ServerSuppliedGuard that records what it was asked and
// refuses the addresses in deny.
type guardSpy struct {
	mu   sync.Mutex
	seen []netip.AddrPort
	deny func(netip.AddrPort) bool
}

const guardSecret = "internal-blocklist-entry-42"

func (g *guardSpy) guard(ap netip.AddrPort) error {
	g.mu.Lock()
	g.seen = append(g.seen, ap)
	g.mu.Unlock()
	if g.deny != nil && g.deny(ap) {
		return errors.New(guardSecret)
	}
	return nil
}

func (g *guardSpy) asked() []netip.AddrPort {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]netip.AddrPort(nil), g.seen...)
}

// redirectingTCP is a TCP TURN server answering Binding and redirecting every
// Allocate to alt.
func redirectingTCP(t *testing.T, alt netip.AddrPort) *fakeServer {
	t.Helper()
	first := newFakeTCPServer(t)
	first.handle(stunMsgBindingRequest, bindingOK(netip.MustParseAddrPort("203.0.113.42:54321")))
	first.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply {
		return allocErrorFor(r, 300, "Try Alternate", alternateAttr(alt))
	})
	return first
}

func noLeak(t *testing.T, res probe.CheckResult) {
	t.Helper()
	if strings.Contains(res.Summary, guardSecret) {
		t.Errorf("summary leaks the guard's error: %q", res.Summary)
	}
	for _, st := range res.Steps {
		if strings.Contains(st.Message, guardSecret) {
			t.Errorf("step %q leaks the guard's error: %q", st.Name, st.Message)
		}
	}
}

func TestAlternatePortsRefuseRedirect(t *testing.T) {
	t.Run("tcp: no connection attempted", func(t *testing.T) {
		alt := newAcceptCounter(t)
		first := redirectingTCP(t, alt.addrPort())
		res := Check(context.Background(), Options{URL: "turn:" + first.addr() + "?transport=tcp",
			Timeout: 2 * time.Second, AllowPrivate: true, AlternatePorts: []uint16{3478, 5349}})
		if res.Status != probe.StatusDown {
			t.Errorf("status = %s: %+v", res.Status, res.Steps)
		}
		st, ok := findStep(res.Steps, stepAlternate)
		if !ok || st.Status != probe.StatusDown || st.Code != "BLOCKED" || !strings.Contains(st.Message, alt.addrPort().String()) ||
			!strings.Contains(st.Message, "not allowed by this probe's policy") {
			t.Errorf("want a BLOCKED %s step: %+v", stepAlternate, res.Steps)
		}
		time.Sleep(50 * time.Millisecond)
		if n := alt.n.Load(); n != 0 {
			t.Errorf("alternate saw %d connection attempts, want 0", n)
		}
	})

	t.Run("udp: nothing sent", func(t *testing.T) {
		alt := newFakeUDPServer(t)
		alt.handle(stunMsgAllocateRequest, allocSuccessFor)
		first := newFakeUDPServer(t)
		first.handle(stunMsgBindingRequest, bindingOK(netip.MustParseAddrPort("203.0.113.42:54321")))
		first.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply {
			return allocErrorFor(r, 300, "Try Alternate", alternateAttr(netip.MustParseAddrPort(alt.addr())))
		})
		res := Check(context.Background(), Options{URL: "turn:" + first.addr(),
			Timeout: 2 * time.Second, AllowPrivate: true, AlternatePorts: []uint16{3478}})
		if !hasStep(res.Steps, stepAlternate, probe.StatusDown, "not allowed by this probe's policy") {
			t.Errorf("want a BLOCKED %s step: %+v", stepAlternate, res.Steps)
		}
		if n := len(alt.requests(stunMsgAllocateRequest)); n != 0 {
			t.Errorf("alternate received %d Allocate requests, want 0", n)
		}
	})

	t.Run("listed port is followed", func(t *testing.T) {
		alt := newFakeUDPServer(t)
		alt.handle(stunMsgAllocateRequest, allocSuccessFor)
		alt.handle(stunMsgRefreshRequest, refreshOK)
		altAP := netip.MustParseAddrPort(alt.addr())
		first := newFakeUDPServer(t)
		first.handle(stunMsgBindingRequest, bindingOK(netip.MustParseAddrPort("203.0.113.42:54321")))
		first.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply {
			return allocErrorFor(r, 300, "Try Alternate", alternateAttr(altAP))
		})
		res := Check(context.Background(), Options{URL: "turn:" + first.addr(),
			Timeout: 2 * time.Second, AllowPrivate: true, AlternatePorts: []uint16{3478, altAP.Port()}})
		if res.Status != probe.StatusWarn || res.Coverage != probe.CoverageAllocation {
			t.Fatalf("got %s/%s: %+v", res.Status, res.Coverage, res.Steps)
		}
		if n := len(alt.requests(stunMsgAllocateRequest)); n != 1 {
			t.Errorf("alternate Allocate requests = %d, want 1", n)
		}
	})
}

func TestServerSuppliedGuardAlternate(t *testing.T) {
	t.Run("refused: BLOCKED, no connection, error text not echoed", func(t *testing.T) {
		alt := newAcceptCounter(t)
		g := &guardSpy{deny: func(netip.AddrPort) bool { return true }}
		first := redirectingTCP(t, alt.addrPort())
		res := Check(context.Background(), Options{URL: "turn:" + first.addr() + "?transport=tcp",
			Timeout: 2 * time.Second, AllowPrivate: true, ServerSuppliedGuard: g.guard})
		if res.Status != probe.StatusDown {
			t.Errorf("status = %s: %+v", res.Status, res.Steps)
		}
		st, ok := findStep(res.Steps, stepAlternate)
		if !ok || st.Code != "BLOCKED" || !strings.Contains(st.Message, alt.addrPort().String()) {
			t.Errorf("want a BLOCKED %s step: %+v", stepAlternate, res.Steps)
		}
		noLeak(t, res)
		if got := g.asked(); len(got) != 1 || got[0] != alt.addrPort() {
			t.Errorf("guard asked %v, want [%v]", got, alt.addrPort())
		}
		time.Sleep(50 * time.Millisecond)
		if n := alt.n.Load(); n != 0 {
			t.Errorf("alternate saw %d connection attempts, want 0", n)
		}
	})

	t.Run("allowed: followed as before", func(t *testing.T) {
		alt := newFakeUDPServer(t)
		alt.handle(stunMsgAllocateRequest, allocSuccessFor)
		alt.handle(stunMsgRefreshRequest, refreshOK)
		altAP := netip.MustParseAddrPort(alt.addr())
		first := newFakeUDPServer(t)
		first.handle(stunMsgBindingRequest, bindingOK(netip.MustParseAddrPort("203.0.113.42:54321")))
		first.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply {
			return allocErrorFor(r, 300, "Try Alternate", alternateAttr(altAP))
		})
		g := &guardSpy{}
		res := Check(context.Background(), Options{URL: "turn:" + first.addr(),
			Timeout: 2 * time.Second, AllowPrivate: true, ServerSuppliedGuard: g.guard})
		if res.Status != probe.StatusWarn || res.Coverage != probe.CoverageAllocation {
			t.Fatalf("got %s/%s: %+v", res.Status, res.Coverage, res.Steps)
		}
		if !slices.Contains(g.asked(), altAP) {
			t.Errorf("guard asked %v, want %v among them", g.asked(), altAP)
		}
	})

	t.Run("a permissive guard never overrides netguard", func(t *testing.T) {
		parsed := ParsedURL{Scheme: "turn", Host: "turn.example.com", Port: 3478, Transport: "udp"}
		allowAll := func(netip.AddrPort) error { return nil }
		for _, tc := range []struct {
			original netip.Addr
			alt      string
		}{
			{netip.MustParseAddr("127.0.0.1"), "169.254.169.254:80"},
			{netip.MustParseAddr("8.8.8.8"), "10.0.0.1:3478"},
		} {
			tx, steps := dialAlternate(context.Background(), parsed, tc.original, netip.MustParseAddrPort(tc.alt),
				Options{AllowPrivate: true, Timeout: time.Second, ServerSuppliedGuard: allowAll})
			if tx != nil {
				t.Errorf("%s: dialled", tc.alt)
				tx.conn.Close()
			}
			if len(steps) != 1 || steps[0].Code != "BLOCKED" || !strings.Contains(steps[0].Message, "private or reserved range") {
				t.Errorf("%s: steps %+v", tc.alt, steps)
			}
		}
	})

	t.Run("transition addresses: guard sees the embedded IPv4", func(t *testing.T) {
		// With AllowPrivate and a private target netguard lets 6to4, NAT64
		// and IPv4-compatible addresses through; a guard written for IPv4
		// must still catch the IPv4 they embed.
		parsed := ParsedURL{Scheme: "turn", Host: "turn.example.com", Port: 3478, Transport: "udp"}
		embedded := netip.MustParseAddrPort("8.8.8.8:3478")
		for _, alt := range []string{"[2002:808:808::1]:3478", "[64:ff9b::808:808]:3478", "[::808:808]:3478"} {
			g := &guardSpy{deny: func(ap netip.AddrPort) bool { return ap == embedded }}
			tx, steps := dialAlternate(context.Background(), parsed, netip.MustParseAddr("10.0.0.5"),
				netip.MustParseAddrPort(alt), Options{AllowPrivate: true, Timeout: time.Second, ServerSuppliedGuard: g.guard})
			if tx != nil {
				t.Errorf("%s: dialled", alt)
				tx.conn.Close()
			}
			if len(steps) != 1 || steps[0].Code != "BLOCKED" || !strings.Contains(steps[0].Message, "by this probe's policy") ||
				strings.Contains(steps[0].Message, guardSecret) {
				t.Errorf("%s: steps %+v", alt, steps)
			}
			if got := g.asked(); !slices.Contains(got, embedded) || !slices.Contains(got, netip.MustParseAddrPort(alt)) {
				t.Errorf("%s: guard asked %v, want both the raw address and %v", alt, got, embedded)
			}
		}
	})

	t.Run("transition addresses to a public target: refused before the guard", func(t *testing.T) {
		parsed := ParsedURL{Scheme: "turn", Host: "turn.example.com", Port: 3478, Transport: "udp"}
		for _, alt := range []string{"[2002:808:808::1]:3478", "[64:ff9b::808:808]:3478", "[::808:808]:3478"} {
			g := &guardSpy{}
			tx, steps := dialAlternate(context.Background(), parsed, netip.MustParseAddr("1.1.1.1"),
				netip.MustParseAddrPort(alt), Options{AllowPrivate: true, Timeout: time.Second, ServerSuppliedGuard: g.guard})
			if tx != nil {
				t.Errorf("%s: dialled", alt)
				tx.conn.Close()
			}
			if len(steps) != 1 || !strings.Contains(steps[0].Message, "private or reserved range") {
				t.Errorf("%s: steps %+v", alt, steps)
			}
			if got := g.asked(); len(got) != 0 {
				t.Errorf("%s: guard asked %v before netguard refused", alt, got)
			}
		}
	})

	t.Run("IPv4-mapped alternate: guard sees plain IPv4", func(t *testing.T) {
		parsed := ParsedURL{Scheme: "turn", Host: "turn.example.com", Port: 3478, Transport: "udp"}
		g := &guardSpy{deny: func(netip.AddrPort) bool { return true }}
		mappedAlt := netip.MustParseAddrPort("[::ffff:8.8.4.4]:3478")
		tx, steps := dialAlternate(context.Background(), parsed, netip.MustParseAddr("1.1.1.1"), mappedAlt,
			Options{Timeout: time.Second, ServerSuppliedGuard: g.guard})
		if tx != nil {
			t.Error("dialled")
			tx.conn.Close()
		}
		if len(steps) != 1 || steps[0].Code != "BLOCKED" {
			t.Errorf("steps %+v", steps)
		}
		if got := g.asked(); len(got) != 1 || got[0] != netip.MustParseAddrPort("8.8.4.4:3478") {
			t.Errorf("guard asked %v, want [8.8.4.4:3478]", got)
		}
	})
}

func TestServerSuppliedGuardRelayed(t *testing.T) {
	t.Run("refused relayed address: BLOCKED, nothing sent, released", func(t *testing.T) {
		s := newFakeUDPServer(t)
		f := newFakeRelay(t, s, "127.0.0.1:0")
		peers := spyOnPeers(t)
		g := &guardSpy{deny: func(ap netip.AddrPort) bool { return ap == f.relayed() }}
		opts := relayOpts(s)
		opts.ServerSuppliedGuard = g.guard
		res := Check(context.Background(), opts)
		if res.Status != probe.StatusDown {
			t.Fatalf("status = %s: %+v", res.Status, res.Steps)
		}
		st, ok := findStep(res.Steps, "Relay Round-trip")
		if !ok || st.Code != "BLOCKED" || !strings.Contains(st.Message, f.relayed().String()) ||
			!strings.Contains(st.Message, "not allowed by this probe's policy") {
			t.Errorf("want a BLOCKED relay step: %+v", res.Steps)
		}
		noLeak(t, res)
		if n := len(peers()); n != 0 {
			t.Errorf("peer sockets opened = %d", n)
		}
		if n := len(s.requests(stunMsgCreatePermRequest)) + len(s.requests(stunMsgSendIndication)); n != 0 {
			t.Errorf("server saw %d permission/send messages", n)
		}
		if n := f.inboundCount(); n != 0 {
			t.Errorf("relayed address received %d datagrams", n)
		}
		if refs := s.requests(stunMsgRefreshRequest); len(refs) != 1 || !refreshLifetimeZero(refs[0]) {
			t.Errorf("Refresh LIFETIME 0 = %d, want 1", len(refs))
		}
	})

	t.Run("AlternatePorts does not restrict the relayed port", func(t *testing.T) {
		// Regression: relay ports are ephemeral; a redirect to a listed port
		// must still reach relay coverage.
		second := newFakeUDPServer(t)
		f := newFakeRelay(t, second, "127.0.0.1:0")
		secondAP := netip.MustParseAddrPort(second.addr())
		first := newFakeUDPServer(t)
		first.handle(stunMsgBindingRequest, bindingEcho)
		first.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply {
			return allocErrorFor(r, 300, "Try Alternate", alternateAttr(secondAP))
		})
		g := &guardSpy{}
		opts := relayOpts(first)
		opts.AlternatePorts = []uint16{secondAP.Port()}
		opts.ServerSuppliedGuard = g.guard
		res := Check(context.Background(), opts)
		if res.Status != probe.StatusHealthy || res.Coverage != probe.CoverageRelay {
			t.Fatalf("got %s/%s: %+v", res.Status, res.Coverage, res.Steps)
		}
		asked := g.asked()
		if !slices.Contains(asked, secondAP) || !slices.Contains(asked, f.relayed()) {
			t.Errorf("guard asked %v, want the alternate %v and the relayed %v", asked, secondAP, f.relayed())
		}
	})
}

func TestServerSuppliedGuardPeerBindingAfterRedirect(t *testing.T) {
	// TCP redirect: B's Binding would go to the alternate's IP on the UDP
	// stream-fallback port — a destination the server chose. A refusal skips
	// that Binding; the relay test still runs on the fallback peer address.
	udp := newFakeUDPServer(t)
	udp.handle(stunMsgBindingRequest, bindingEcho)
	udpAP := netip.MustParseAddrPort(udp.addr())
	orig := peerBindingStreamPort
	peerBindingStreamPort = int(udpAP.Port())
	t.Cleanup(func() { peerBindingStreamPort = orig })

	second := newFakeTCPServer(t)
	newFakeRelay(t, second, "127.0.0.1:0")
	second.handle(stunMsgBindingRequest, func(r fakeRequest) []fakeReply {
		return []fakeReply{{Data: stunMsg(stunMsgBindingResponse, r.TxID, xorAddrAttr(attrXORMappedAddress, netip.MustParseAddrPort(r.From.String()), r.TxID))}}
	})
	first := newFakeTCPServer(t)
	first.handle(stunMsgBindingRequest, func(r fakeRequest) []fakeReply {
		return []fakeReply{{Data: stunMsg(stunMsgBindingResponse, r.TxID, xorAddrAttr(attrXORMappedAddress, netip.MustParseAddrPort(r.From.String()), r.TxID))}}
	})
	first.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply {
		return allocErrorFor(r, 300, "Try Alternate", alternateAttr(netip.MustParseAddrPort(second.addr())))
	})
	g := &guardSpy{deny: func(ap netip.AddrPort) bool { return ap == udpAP }}
	opts := relayOpts(first)
	opts.URL = "turn:" + first.addr() + "?transport=tcp"
	opts.ServerSuppliedGuard = g.guard
	res := Check(context.Background(), opts)
	if !slices.Contains(g.asked(), udpAP) {
		t.Errorf("guard asked %v, want the peer-Binding address %v", g.asked(), udpAP)
	}
	if n := len(udp.requests(stunMsgBindingRequest)); n != 0 {
		t.Errorf("refused peer-Binding address got %d Bindings", n)
	}
	if _, ok := findStep(res.Steps, "Relay Round-trip"); !ok {
		t.Errorf("relay test did not run: %+v", res.Steps)
	}
	noLeak(t, res)
}
