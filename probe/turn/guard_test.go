package turn

import (
	"context"
	"errors"
	"fmt"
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
	// noDeadline counts calls whose ctx had no deadline (the check's
	// context always has one).
	noDeadline int
}

const guardSecret = "internal-blocklist-entry-42"

func (g *guardSpy) guard(ctx context.Context, ap netip.AddrPort) error {
	g.mu.Lock()
	g.seen = append(g.seen, ap)
	if _, ok := ctx.Deadline(); !ok {
		g.noDeadline++
	}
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

// policyInconclusive asserts a policy refusal graded as the probe's own
// limit: step INCONCLUSIVE/healthy, never down, guard text not shown.
func policyInconclusive(t *testing.T, res probe.CheckResult, step, msg string) {
	t.Helper()
	if res.Status == probe.StatusDown {
		t.Errorf("a policy refusal graded the check down: %q %+v", res.Summary, res.Steps)
	}
	st, ok := findStep(res.Steps, step)
	if !ok || st.Status != probe.StatusHealthy || st.Code != "INCONCLUSIVE" || !strings.Contains(st.Message, msg) {
		t.Errorf("want an INCONCLUSIVE %s step containing %q: %+v", step, msg, res.Steps)
	}
	noLeak(t, res)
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
		policyInconclusive(t, res, stepAlternate,
			fmt.Sprintf("this probe's policy does not allow port %d (alternate server %s)", alt.addrPort().Port(), alt.addrPort()))
		if res.Status != probe.StatusHealthy || res.Coverage != probe.CoverageReachability {
			t.Errorf("got %s/%s, want healthy/reachability", res.Status, res.Coverage)
		}
		if !strings.Contains(res.Summary, "not followed (this probe's policy)") {
			t.Errorf("summary %q lacks the policy note", res.Summary)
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
		policyInconclusive(t, res, stepAlternate, "this probe's policy does not allow port")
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
	t.Run("refused: inconclusive, no connection, error text not echoed", func(t *testing.T) {
		alt := newAcceptCounter(t)
		g := &guardSpy{deny: func(netip.AddrPort) bool { return true }}
		first := redirectingTCP(t, alt.addrPort())
		res := Check(context.Background(), Options{URL: "turn:" + first.addr() + "?transport=tcp",
			Timeout: 2 * time.Second, AllowPrivate: true, ServerSuppliedGuard: g.guard})
		policyInconclusive(t, res, stepAlternate,
			"this probe's policy does not allow contacting alternate server "+alt.addrPort().String())
		if g.noDeadline != 0 {
			t.Errorf("guard got %d contexts without the check's deadline", g.noDeadline)
		}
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
		allowAll := func(context.Context, netip.AddrPort) error { return nil }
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
			if len(steps) != 1 || steps[0].Code != "INCONCLUSIVE" || !strings.Contains(steps[0].Message, "this probe's policy does not allow contacting") ||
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
		if len(steps) != 1 || steps[0].Code != "INCONCLUSIVE" {
			t.Errorf("steps %+v", steps)
		}
		if got := g.asked(); len(got) != 1 || got[0] != netip.MustParseAddrPort("8.8.4.4:3478") {
			t.Errorf("guard asked %v, want [8.8.4.4:3478]", got)
		}
	})
}

func TestServerSuppliedGuardRelayed(t *testing.T) {
	t.Run("refused relayed address: inconclusive, nothing sent, released", func(t *testing.T) {
		s := newFakeUDPServer(t)
		f := newFakeRelay(t, s, "127.0.0.1:0")
		peers := spyOnPeers(t)
		g := &guardSpy{deny: func(ap netip.AddrPort) bool { return ap == f.relayed() }}
		opts := relayOpts(s)
		opts.ServerSuppliedGuard = g.guard
		opts.TrustPeerNetwork = true // even trusted: our policy is never the relay's fault
		res := Check(context.Background(), opts)
		policyInconclusive(t, res, "Relay Round-trip",
			"relay test not run: this probe's policy does not allow contacting relay address "+f.relayed().String())
		if res.Status != probe.StatusHealthy || res.Coverage != probe.CoverageAllocation {
			t.Errorf("got %s/%s, want healthy/allocation", res.Status, res.Coverage)
		}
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

func TestServerSuppliedPolicyMore(t *testing.T) {
	t.Run("relayed: a permissive guard never overrides netguard", func(t *testing.T) {
		s := newFakeUDPServer(t)
		s.handle(stunMsgBindingRequest, bindingEcho)
		bad := netip.MustParseAddrPort("169.254.169.254:50000")
		s.handle(stunMsgAllocateRequest, authFlow(func(r fakeRequest, _ int) []fakeReply {
			return []fakeReply{{Data: stunMsg(stunMsgAllocateSuccess, r.TxID, xorAddrAttr(attrXORRelayedAddress, bad, r.TxID))}}
		}))
		s.handle(stunMsgRefreshRequest, refreshOK)
		peers := spyOnPeers(t)
		opts := relayOpts(s)
		opts.ServerSuppliedGuard = func(context.Context, netip.AddrPort) error { return nil }
		res := Check(context.Background(), opts)
		if res.Status != probe.StatusDown ||
			!hasStep(res.Steps, "Relay Round-trip", probe.StatusDown, "relay advertises private address 169.254.169.254") {
			t.Errorf("got %s: %+v", res.Status, res.Steps)
		}
		if n := len(peers()); n != 0 {
			t.Errorf("peer sockets opened = %d", n)
		}
	})

	t.Run("tls redirect refused: no connection attempted", func(t *testing.T) {
		pool, cert := testCert(t, "localhost")
		setTestRootCAs(t, pool)
		alt := newAcceptCounter(t)
		first := newFakeTLSServer(t, goodOrOther(cert))
		first.handle(stunMsgBindingRequest, bindingOK(netip.MustParseAddrPort("203.0.113.42:54321")))
		first.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply {
			return allocErrorFor(r, 300, "Try Alternate", alternateAttr(alt.addrPort()))
		})
		_, port, _ := net.SplitHostPort(first.addr())
		for _, opts := range []Options{
			{AlternatePorts: []uint16{5349}},
			{ServerSuppliedGuard: func(context.Context, netip.AddrPort) error { return errors.New(guardSecret) }},
		} {
			opts.URL, opts.Resolver, opts.Timeout, opts.AllowPrivate = "turns:localhost:"+port, addrs("127.0.0.1"), 2*time.Second, true
			res := Check(context.Background(), opts)
			policyInconclusive(t, res, stepAlternate, "this probe's policy does not allow")
		}
		time.Sleep(50 * time.Millisecond)
		if n := alt.n.Load(); n != 0 {
			t.Errorf("alternate saw %d connection attempts, want 0", n)
		}
	})

	t.Run("port and address refusals read differently", func(t *testing.T) {
		parsed := ParsedURL{Scheme: "turn", Host: "turn.example.com", Port: 3478, Transport: "udp"}
		alt := netip.MustParseAddrPort("8.8.4.4:3479")
		_, byPort := dialAlternate(context.Background(), parsed, netip.MustParseAddr("1.1.1.1"), alt,
			Options{Timeout: time.Second, AlternatePorts: []uint16{3478}})
		_, byGuard := dialAlternate(context.Background(), parsed, netip.MustParseAddr("1.1.1.1"), alt,
			Options{Timeout: time.Second, ServerSuppliedGuard: func(context.Context, netip.AddrPort) error { return errors.New(guardSecret) }})
		if len(byPort) != 1 || !strings.Contains(byPort[0].Message, "does not allow port 3479") {
			t.Errorf("port refusal: %+v", byPort)
		}
		if len(byGuard) != 1 || !strings.Contains(byGuard[0].Message, "does not allow contacting alternate server 8.8.4.4:3479") {
			t.Errorf("guard refusal: %+v", byGuard)
		}
	})

	t.Run("port 0 is malformed", func(t *testing.T) {
		parsed := ParsedURL{Scheme: "turn", Host: "turn.example.com", Port: 3478, Transport: "udp"}
		g := &guardSpy{}
		tx, steps := dialAlternate(context.Background(), parsed, netip.MustParseAddr("1.1.1.1"),
			netip.MustParseAddrPort("8.8.4.4:0"), Options{Timeout: time.Second, ServerSuppliedGuard: g.guard})
		if tx != nil {
			t.Error("dialled")
			tx.conn.Close()
		}
		if len(steps) != 1 || steps[0].Status != probe.StatusDown || steps[0].Code != "MALFORMED" || !strings.Contains(steps[0].Message, "invalid port 0") {
			t.Errorf("steps %+v", steps)
		}
		if n := len(g.asked()); n != 0 {
			t.Errorf("guard asked %d times about port 0", n)
		}
	})

	t.Run("relayed port 0 is malformed", func(t *testing.T) {
		s := newFakeUDPServer(t)
		s.handle(stunMsgBindingRequest, bindingEcho)
		bad := netip.MustParseAddrPort("127.0.0.1:0")
		s.handle(stunMsgAllocateRequest, authFlow(func(r fakeRequest, _ int) []fakeReply {
			return []fakeReply{{Data: stunMsg(stunMsgAllocateSuccess, r.TxID, xorAddrAttr(attrXORRelayedAddress, bad, r.TxID))}}
		}))
		s.handle(stunMsgRefreshRequest, refreshOK)
		peers := spyOnPeers(t)
		res := Check(context.Background(), relayOpts(s))
		if !hasStep(res.Steps, "Relay Round-trip", probe.StatusDown, "relay advertises invalid port 0") {
			t.Errorf("steps %+v", res.Steps)
		}
		if n := len(peers()); n != 0 {
			t.Errorf("peer sockets opened = %d", n)
		}
	})

	t.Run("udp redirect: peer Binding destination asked and used", func(t *testing.T) {
		second := newFakeUDPServer(t)
		newFakeRelay(t, second, "127.0.0.1:0")
		secondAP := netip.MustParseAddrPort(second.addr())
		first := newFakeUDPServer(t)
		first.handle(stunMsgBindingRequest, bindingEcho)
		first.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply {
			return allocErrorFor(r, 300, "Try Alternate", alternateAttr(secondAP))
		})
		g := &guardSpy{}
		opts := relayOpts(first)
		opts.ServerSuppliedGuard = g.guard
		res := Check(context.Background(), opts)
		if res.Status != probe.StatusHealthy || res.Coverage != probe.CoverageRelay {
			t.Fatalf("got %s/%s: %+v", res.Status, res.Coverage, res.Steps)
		}
		n := 0
		for _, ap := range g.asked() {
			if ap == secondAP {
				n++
			}
		}
		if n < 2 { // once as the alternate, once as B's Binding destination
			t.Errorf("guard asked about %v %d times, want ≥ 2 (asked %v)", secondAP, n, g.asked())
		}
		if k := len(second.requests(stunMsgBindingRequest)); k != 1 {
			t.Errorf("alternate Bindings = %d, want 1 (B's)", k)
		}
	})
}
