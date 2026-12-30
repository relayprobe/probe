package turn

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/relayprobe/probe/probe"
)

// --- relay-capable fake TURN server ---

// fakeRelay turns a fakeServer into a minimal loopback TURN relay: Binding
// reflects the sender's real address; Allocate (401 challenge, then
// authenticated success) relays through a real UDP socket R; CreatePermission
// records the peer IP; Send indications to permitted peers leave from R; peer
// datagrams arriving at R from permitted IPs are delivered to the client as
// Data indications.
type fakeRelay struct {
	s  *fakeServer
	pc net.PacketConn // the relayed transport address R

	mu          sync.Mutex
	client      func([]byte) // writes to the allocation's client
	perms       map[netip.Addr]bool
	dropSend    bool           // ignore Send indications (relay → peer broken)
	dropInbound bool           // ignore peer datagrams (peer → relay broken)
	openRelay   bool           // allocate without authentication
	fakePeer    netip.AddrPort // if set, Data indications claim this peer address
	inbound     []netip.AddrPort
	wg          sync.WaitGroup
}

// newFakeRelay serves a relay on s with R bound to relayAddr (e.g. "127.0.0.1:0").
func newFakeRelay(t *testing.T, s *fakeServer, relayAddr string) *fakeRelay {
	t.Helper()
	pc, err := net.ListenPacket("udp", relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRelay{s: s, pc: pc, perms: map[netip.Addr]bool{}}
	s.handle(stunMsgBindingRequest, bindingEcho)
	s.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply {
		f.mu.Lock()
		open := f.openRelay
		f.mu.Unlock()
		if !open && !isAuthenticated(r) {
			return challengeFor(r, "nonce-1")
		}
		return f.allocated(r)
	})
	s.handle(stunMsgCreatePermRequest, f.permit)
	s.handle(stunMsgSendIndication, f.send)
	s.handle(stunMsgRefreshRequest, refreshOK)
	f.wg.Add(1)
	go f.serveRelay()
	t.Cleanup(func() { _ = pc.Close(); f.wg.Wait() })
	return f
}

func (f *fakeRelay) relayed() netip.AddrPort {
	return f.pc.LocalAddr().(*net.UDPAddr).AddrPort()
}

// allocated answers an Allocate with success, R as XOR-RELAYED-ADDRESS.
func (f *fakeRelay) allocated(r fakeRequest) []fakeReply {
	f.mu.Lock()
	f.client = r.Write
	f.mu.Unlock()
	lt := make([]byte, 4)
	binary.BigEndian.PutUint32(lt, 600)
	return []fakeReply{{Data: stunMsg(stunMsgAllocateSuccess, r.TxID,
		xorAddrAttr(attrXORRelayedAddress, f.relayed(), r.TxID),
		stunAttr{typ: attrLifetime, val: lt})}}
}

// permit grants the CreatePermission r and answers success.
func (f *fakeRelay) permit(r fakeRequest) []fakeReply {
	peer, ok := parseXORAddrPort(r.Attrs[attrXORPeerAddress], r.TxID)
	if !ok {
		return []fakeReply{{Data: stunMsg(stunMsgCreatePermError, r.TxID, errorCodeAttr(400, "Bad Request"))}}
	}
	f.mu.Lock()
	f.perms[peer.Addr().Unmap()] = true
	f.mu.Unlock()
	return []fakeReply{{Data: stunMsg(stunMsgCreatePermSuccess, r.TxID)}}
}

func (f *fakeRelay) send(r fakeRequest) []fakeReply {
	peer, ok := parseXORAddrPort(r.Attrs[attrXORPeerAddress], r.TxID)
	f.mu.Lock()
	allowed := ok && !f.dropSend && f.perms[peer.Addr().Unmap()]
	f.mu.Unlock()
	if allowed {
		_, _ = f.pc.WriteTo(r.Attrs[attrData], net.UDPAddrFromAddrPort(peer))
	}
	return nil
}

func (f *fakeRelay) serveRelay() {
	defer f.wg.Done()
	buf := make([]byte, 65536)
	for {
		n, from, err := f.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		peer := from.(*net.UDPAddr).AddrPort()
		f.mu.Lock()
		f.inbound = append(f.inbound, peer)
		deliver := !f.dropInbound && f.perms[peer.Addr().Unmap()] && f.client != nil
		client := f.client
		if f.fakePeer.IsValid() {
			peer = f.fakePeer
		}
		f.mu.Unlock()
		if !deliver {
			continue
		}
		var txID [12]byte
		copy(txID[:], "data-indic\x00\x01")
		client(stunMsg(stunMsgDataIndication, txID,
			xorAddrAttr(attrXORPeerAddress, peer, txID),
			stunAttr{typ: attrData, val: append([]byte(nil), buf[:n]...)}))
	}
}

func (f *fakeRelay) set(fn func(f *fakeRelay)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *fakeRelay) inboundCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.inbound)
}

// bindingEcho answers Binding with the sender's real address.
func bindingEcho(r fakeRequest) []fakeReply {
	from := r.From.(*net.UDPAddr).AddrPort()
	return []fakeReply{{Data: stunMsg(stunMsgBindingResponse, r.TxID, xorAddrAttr(attrXORMappedAddress, from, r.TxID))}}
}

// --- peer socket spy ---

// spyPeer records every datagram the peer socket B sends.
type spyPeer struct {
	net.PacketConn
	mu    sync.Mutex
	sent  []netip.AddrPort
	data  [][]byte // payload of each sent datagram, parallel to sent
	local netip.AddrPort
}

func (p *spyPeer) WriteTo(b []byte, addr net.Addr) (int, error) {
	p.mu.Lock()
	if ua, ok := addr.(*net.UDPAddr); ok {
		p.sent = append(p.sent, ua.AddrPort())
		p.data = append(p.data, append([]byte(nil), b...))
	}
	p.mu.Unlock()
	return p.PacketConn.WriteTo(b, addr)
}

// payloads returns what B sent to ap.
func (p *spyPeer) payloads(ap netip.AddrPort) [][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out [][]byte
	for i, s := range p.sent {
		if s.Addr().Unmap() == ap.Addr().Unmap() && s.Port() == ap.Port() {
			out = append(out, p.data[i])
		}
	}
	return out
}

func (p *spyPeer) sentTo(ap netip.AddrPort) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, s := range p.sent {
		if s.Addr().Unmap() == ap.Addr().Unmap() && s.Port() == ap.Port() {
			n++
		}
	}
	return n
}

// spyOnPeers wraps every peer socket the probe opens; calls counts opens.
func spyOnPeers(t *testing.T) (peers func() []*spyPeer) {
	t.Helper()
	var mu sync.Mutex
	var all []*spyPeer
	orig := listenPeer
	listenPeer = func(network string) (net.PacketConn, error) {
		pc, err := orig(network)
		if err != nil {
			return nil, err
		}
		sp := &spyPeer{PacketConn: pc, local: pc.LocalAddr().(*net.UDPAddr).AddrPort()}
		mu.Lock()
		all = append(all, sp)
		mu.Unlock()
		return sp, nil
	}
	t.Cleanup(func() { listenPeer = orig })
	return func() []*spyPeer {
		mu.Lock()
		defer mu.Unlock()
		return append([]*spyPeer(nil), all...)
	}
}

func relayOpts(s *fakeServer) Options {
	return Options{URL: "turn:" + s.addr(), Username: testUser, Credential: testPassword, Timeout: 2 * time.Second, AllowPrivate: true}
}

func findStep(steps []probe.StepResult, name string) (probe.StepResult, bool) {
	for _, st := range steps {
		if st.Name == name {
			return st, true
		}
	}
	return probe.StepResult{}, false
}

// --- tests ---

func TestRelayLoopVerified(t *testing.T) {
	s := newFakeUDPServer(t)
	f := newFakeRelay(t, s, "127.0.0.1:0")
	peers := spyOnPeers(t)

	res := Check(context.Background(), relayOpts(s))
	if res.Status != probe.StatusHealthy || res.Coverage != probe.CoverageRelay {
		t.Fatalf("got %s/%s (%s): %+v", res.Status, res.Coverage, res.Summary, res.Steps)
	}
	if res.RelayRTTMs == nil {
		t.Error("RelayRTTMs not set")
	}
	for _, name := range []string{"Relay Permission", "Relay Round-trip"} {
		if st, ok := findStep(res.Steps, name); !ok || st.Status != probe.StatusHealthy {
			t.Errorf("step %q = %+v (present %v), want healthy", name, st, ok)
		}
	}
	if res.RelayIP != f.relayed().String() {
		t.Errorf("RelayIP = %q, want %s", res.RelayIP, f.relayed())
	}
	// CreatePermission is authenticated with the allocation's nonce.
	perms := s.requests(stunMsgCreatePermRequest)
	if len(perms) != 1 || !isAuthenticated(perms[0]) || string(perms[0].Attrs[attrNonce]) != "nonce-1" {
		t.Errorf("CreatePermission requests = %d, want 1 authenticated", len(perms))
	}
	// B is a single peer socket; it sent only to the server (Binding) and R.
	ps := peers()
	if len(ps) != 1 {
		t.Fatalf("peer sockets = %d, want 1", len(ps))
	}
	server := netip.MustParseAddrPort(s.addr())
	for _, dst := range ps[0].sent {
		if dst != server && dst != f.relayed() {
			t.Errorf("B sent to unexpected %s", dst)
		}
	}
	if ps[0].sentTo(server) == 0 {
		t.Error("B never sent its Binding to the server")
	}
	if refs := s.requests(stunMsgRefreshRequest); len(refs) != 1 || !refreshLifetimeZero(refs[0]) {
		t.Errorf("Refresh LIFETIME 0 requests = %d, want 1", len(refs))
	}
}

func TestRelayNoMediaTrusted(t *testing.T) {
	s := newFakeUDPServer(t)
	f := newFakeRelay(t, s, "127.0.0.1:0")
	f.set(func(f *fakeRelay) { f.dropSend, f.dropInbound = true, true })

	opts := relayOpts(s)
	opts.TrustPeerNetwork = true
	res := Check(context.Background(), opts)
	if res.Status != probe.StatusDown {
		t.Fatalf("status = %s, want down: %+v", res.Status, res.Steps)
	}
	if !hasStep(res.Steps, "Relay Round-trip", probe.StatusDown, "relay allocated but media does not flow") {
		t.Errorf("missing down Relay Round-trip step: %+v", res.Steps)
	}
	if res.Coverage != probe.CoverageAllocation || res.RelayRTTMs != nil {
		t.Errorf("coverage %s rtt %v, want allocation / nil", res.Coverage, res.RelayRTTMs)
	}
}

func TestRelayNoMediaUntrusted(t *testing.T) {
	s := newFakeUDPServer(t)
	f := newFakeRelay(t, s, "127.0.0.1:0")
	f.set(func(f *fakeRelay) { f.dropSend, f.dropInbound = true, true })

	res := Check(context.Background(), relayOpts(s))
	if res.Status != probe.StatusHealthy || res.Coverage != probe.CoverageAllocation {
		t.Fatalf("got %s/%s, want healthy/allocation: %+v", res.Status, res.Coverage, res.Steps)
	}
	if !hasStep(res.Steps, "Relay Round-trip", probe.StatusHealthy, "relay test inconclusive from this network") {
		t.Errorf("missing inconclusive step: %+v", res.Steps)
	}
	// B's address was learned and port-preserving; only the warm-up failed.
	if !hasStep(res.Steps, "Relay Round-trip", probe.StatusHealthy, "datagram to the relay did not arrive") {
		t.Errorf("inconclusive for the wrong reason: %+v", res.Steps)
	}
	if f.inboundCount() == 0 {
		t.Error("warm-up datagram never reached R")
	}
}

func TestRelayHeuristicTrusted(t *testing.T) {
	// Loopback: B's Binding learns (127.0.0.1, B's port) == A's mapped IP and
	// B's local port, and the warm-up arrives as a Data indication — so a
	// lost token means relay → peer is broken.
	s := newFakeUDPServer(t)
	f := newFakeRelay(t, s, "127.0.0.1:0")
	f.set(func(f *fakeRelay) { f.dropSend = true })

	res := Check(context.Background(), relayOpts(s))
	if res.Status != probe.StatusDown {
		t.Fatalf("status = %s, want down: %+v", res.Status, res.Steps)
	}
	if !hasStep(res.Steps, "Relay Round-trip", probe.StatusDown, "relay allocated but media does not flow") {
		t.Errorf("missing down step: %+v", res.Steps)
	}
}

func TestRelayPrivateAddressBlocked(t *testing.T) {
	cases := []struct {
		name         string
		relayed      string
		original     string
		allowPrivate bool
	}{
		{"metadata", "169.254.169.254:50000", "127.0.0.1", false},
		{"rfc1918", "10.1.2.3:50000", "127.0.0.1", false},
		{"own loopback", "127.0.0.1:50000", "127.0.0.1", false},
		// CLI default AllowPrivate=true: a public server still cannot point inward.
		{"rfc1918 from public target", "10.1.2.3:50000", "8.8.8.8", true},
		{"loopback from public target", "127.0.0.1:50000", "8.8.8.8", true},
		{"metadata from private target", "169.254.169.254:50000", "127.0.0.1", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newFakeUDPServer(t)
			s.handle(stunMsgBindingRequest, bindingEcho)
			peers := spyOnPeers(t)
			r := netip.MustParseAddrPort(tc.relayed)
			a := &allocation{relayed: r, lifetime: 600, creds: &creds{username: testUser, password: testPassword, realm: testRealm, nonce: "n"}}
			opts := Options{Username: testUser, Credential: testPassword, AllowPrivate: tc.allowPrivate, TrustPeerNetwork: true}

			steps, cov, rtt, status := relayRoundTrip(context.Background(), newTxn(t, s, 2*time.Second), a,
				netip.MustParseAddr(tc.original), netip.MustParseAddrPort(s.addr()), netip.MustParseAddr("127.0.0.1"), opts)
			if status != probe.StatusDown || cov != probe.CoverageAllocation || rtt != nil {
				t.Errorf("got %s/%s/%v, want down/allocation/nil", status, cov, rtt)
			}
			want := "relay advertises private address " + r.Addr().String() + " — check the server's external IP setting"
			if !hasStep(steps, "Relay Round-trip", probe.StatusDown, want) {
				t.Errorf("steps %+v, want %q", steps, want)
			}
			for _, p := range peers() {
				if n := len(p.sent); n != 0 {
					t.Errorf("peer socket sent %d datagrams", n)
				}
			}
			if n := len(peers()); n != 0 {
				t.Errorf("peer sockets opened = %d, want 0", n)
			}
			if n := len(s.requests(stunMsgCreatePermRequest)) + len(s.requests(stunMsgSendIndication)); n != 0 {
				t.Errorf("server saw %d permission/send messages", n)
			}
		})
	}
}

// TestRelayPermission403 covers 403 (warn) and the other permission errors (down).
func TestRelayPermission403(t *testing.T) {
	permErr := func(code int, reason string) fakeHandler {
		return func(r fakeRequest) []fakeReply {
			return []fakeReply{{Data: stunMsg(stunMsgCreatePermError, r.TxID, errorCodeAttr(code, reason))}}
		}
	}
	cases := []struct {
		name   string
		h      fakeHandler
		status probe.Status
		msg    string
	}{
		{"403", permErr(403, "Forbidden"), probe.StatusWarn, "server policy forbids peer address"},
		{"500", permErr(500, "Server Error \x1b[31m"), probe.StatusDown, "CreatePermission rejected (500 Server Error"},
		{"echoes password", permErr(508, "bad "+testPassword), probe.StatusDown, "CreatePermission rejected (508 bad [redacted])"},
		{"silent", nil, probe.StatusDown, "no CreatePermission response"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newFakeUDPServer(t)
			newFakeRelay(t, s, "127.0.0.1:0")
			if tc.h != nil {
				s.handle(stunMsgCreatePermRequest, tc.h)
			} else {
				s.handle(stunMsgCreatePermRequest, func(fakeRequest) []fakeReply { return nil })
			}
			res := Check(context.Background(), relayOpts(s))
			if res.Status != tc.status {
				t.Errorf("status = %s, want %s: %+v", res.Status, tc.status, res.Steps)
			}
			if !hasStep(res.Steps, "Relay Permission", tc.status, tc.msg) {
				t.Errorf("steps %+v, want Relay Permission %s %q", res.Steps, tc.status, tc.msg)
			}
			if _, ok := findStep(res.Steps, "Relay Round-trip"); ok {
				t.Error("round-trip ran after a failed permission")
			}
			if len(s.requests(stunMsgSendIndication)) != 0 {
				t.Error("Send indication after a failed permission")
			}
			for _, st := range res.Steps {
				if strings.Contains(st.Message, testPassword) || strings.Contains(st.Message, "\x1b") {
					t.Errorf("step %q message unsafe: %q", st.Name, st.Message)
				}
			}
			if res.Coverage != probe.CoverageAllocation {
				t.Errorf("coverage = %s, want allocation", res.Coverage)
			}
			if refs := s.requests(stunMsgRefreshRequest); len(refs) != 1 {
				t.Errorf("Refresh requests = %d, want 1", len(refs))
			}
		})
	}
}

func TestRelayPermissionStaleNonce(t *testing.T) {
	s := newFakeUDPServer(t)
	f := newFakeRelay(t, s, "127.0.0.1:0")
	s.handle(stunMsgCreatePermRequest, func(r fakeRequest) []fakeReply {
		if string(r.Attrs[attrNonce]) != "nonce-2" {
			return []fakeReply{{Data: stunMsg(stunMsgCreatePermError, r.TxID, errorCodeAttr(438, "Stale Nonce"), stunAttr{typ: attrNonce, val: []byte("nonce-2")})}}
		}
		return f.permit(r)
	})
	res := Check(context.Background(), relayOpts(s))
	if res.Status != probe.StatusHealthy || res.Coverage != probe.CoverageRelay {
		t.Fatalf("got %s/%s: %+v", res.Status, res.Coverage, res.Steps)
	}
	if n := len(s.requests(stunMsgCreatePermRequest)); n != 2 {
		t.Errorf("CreatePermission requests = %d, want 2", n)
	}
	// The release uses the refreshed nonce.
	if refs := s.requests(stunMsgRefreshRequest); len(refs) != 1 || string(refs[0].Attrs[attrNonce]) != "nonce-2" {
		t.Errorf("Refresh did not carry the refreshed nonce")
	}
}

func TestReleaseAfterRelayFailure(t *testing.T) {
	s := newFakeUDPServer(t)
	f := newFakeRelay(t, s, "127.0.0.1:0")
	f.set(func(f *fakeRelay) { f.dropSend = true })

	opts := relayOpts(s)
	begin := time.Now()
	res := Check(context.Background(), opts)
	elapsed := time.Since(begin)
	// Logged by the server before Check returned.
	refs := s.requests(stunMsgRefreshRequest)
	if len(refs) != 1 || !refreshLifetimeZero(refs[0]) || !isAuthenticated(refs[0]) {
		t.Fatalf("Refresh LIFETIME 0 requests = %d, want 1 authenticated", len(refs))
	}
	if st, ok := findStep(res.Steps, "Release Allocation"); !ok || st.Status != probe.StatusHealthy {
		t.Errorf("release step %+v", st)
	}
	if elapsed > opts.Timeout+250*time.Millisecond {
		t.Errorf("Check took %v, beyond Timeout + 250 ms", elapsed)
	}
	if len(s.requests(stunMsgSendIndication)) != 3 {
		t.Errorf("Send indications = %d, want 3 attempts", len(s.requests(stunMsgSendIndication)))
	}
}

func TestRelayReservesReleaseBudget(t *testing.T) {
	// The relay loop stops at deadline − 500 ms, so the release goes out well
	// before the deadline (≤ Timeout − 400 ms allows for scheduling slack).
	s := newFakeUDPServer(t)
	f := newFakeRelay(t, s, "127.0.0.1:0")
	f.set(func(f *fakeRelay) { f.dropSend = true })
	opts := relayOpts(s)
	begin := time.Now()
	res := Check(context.Background(), opts)
	refs := s.requests(stunMsgRefreshRequest)
	if len(refs) != 1 {
		t.Fatalf("Refresh requests = %d", len(refs))
	}
	if at := refs[0].At.Sub(begin); at > opts.Timeout-400*time.Millisecond {
		t.Errorf("release sent at %v, after deadline − 400 ms", at)
	}
	if res.Status != probe.StatusDown {
		t.Errorf("status = %s, want down (loopback heuristic)", res.Status)
	}
}

func TestRelayOverTCP(t *testing.T) {
	// TCP target: B's Binding goes to UDP port 3478 (here a seam pointing at a
	// UDP fake). The relay loop runs over the TCP control connection.
	udp := newFakeUDPServer(t)
	udp.handle(stunMsgBindingRequest, bindingEcho)
	orig := peerBindingStreamPort
	peerBindingStreamPort = int(netip.MustParseAddrPort(udp.addr()).Port())
	t.Cleanup(func() { peerBindingStreamPort = orig })

	s := newFakeTCPServer(t)
	newFakeRelay(t, s, "127.0.0.1:0")
	s.handle(stunMsgBindingRequest, func(r fakeRequest) []fakeReply {
		return []fakeReply{{Data: stunMsg(stunMsgBindingResponse, r.TxID, xorAddrAttr(attrXORMappedAddress, netip.MustParseAddrPort(r.From.String()), r.TxID))}}
	})
	opts := relayOpts(s)
	opts.URL = "turn:" + s.addr() + "?transport=tcp"
	res := Check(context.Background(), opts)
	if res.Status != probe.StatusHealthy || res.Coverage != probe.CoverageRelay {
		t.Fatalf("got %s/%s: %+v", res.Status, res.Coverage, res.Steps)
	}
	if len(udp.requests(stunMsgBindingRequest)) == 0 {
		t.Error("B's Binding did not go to the UDP stream-fallback port")
	}
}

func TestRelayIPv6Family(t *testing.T) {
	if pc, err := net.ListenPacket("udp", "[::1]:0"); err != nil {
		t.Skip("no IPv6 loopback:", err)
	} else {
		_ = pc.Close()
	}
	s := newFakeUDPServerAt(t, "[::1]:0")
	f := newFakeRelay(t, s, "[::1]:0")
	peers := spyOnPeers(t)

	res := Check(context.Background(), relayOpts(s))
	if res.Status != probe.StatusHealthy || res.Coverage != probe.CoverageRelay {
		t.Fatalf("got %s/%s: %+v", res.Status, res.Coverage, res.Steps)
	}
	for _, r := range s.requests(stunMsgAllocateRequest) {
		if v := r.Attrs[attrRequestedAddressFamily]; len(v) != 4 || v[0] != 0x02 {
			t.Errorf("Allocate REQUESTED-ADDRESS-FAMILY = %x, want 02", v)
		}
	}
	ps := peers()
	if len(ps) != 1 || !ps[0].local.Addr().Is6() || ps[0].local.Addr().Is4In6() {
		t.Fatalf("peer socket not IPv6: %+v", ps)
	}
	if ps[0].sentTo(f.relayed()) == 0 {
		t.Error("B never sent to the IPv6 relay")
	}
}

func TestRelayIPv6FallbackTo4(t *testing.T) {
	// 440 for the IPv6 family → IPv4 relay; B is then an IPv4 socket and cannot
	// learn its address from the IPv6 server, so its address is assumed.
	if pc, err := net.ListenPacket("udp", "[::1]:0"); err != nil {
		t.Skip("no IPv6 loopback:", err)
	} else {
		_ = pc.Close()
	}
	newServer := func(t *testing.T) (*fakeServer, *fakeRelay) {
		s := newFakeUDPServerAt(t, "[::1]:0")
		f := newFakeRelay(t, s, "127.0.0.1:0")
		s.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply {
			if !isAuthenticated(r) {
				return challengeFor(r, "nonce-1")
			}
			if _, v6 := r.Attrs[attrRequestedAddressFamily]; v6 {
				return allocErrorFor(r, 440, "Address Family not Supported")
			}
			return f.allocated(r)
		})
		return s, f
	}

	t.Run("loop works", func(t *testing.T) {
		s, f := newServer(t)
		peers := spyOnPeers(t)
		res := Check(context.Background(), relayOpts(s))
		if res.Status != probe.StatusHealthy || res.Coverage != probe.CoverageRelay {
			t.Fatalf("got %s/%s: %+v", res.Status, res.Coverage, res.Steps)
		}
		if n := len(s.requests(stunMsgAllocateRequest)); n != 3 {
			t.Errorf("Allocate requests = %d, want 3 (challenge, v6 → 440, v4)", n)
		}
		ps := peers()
		if len(ps) != 1 || !ps[0].local.Addr().Is4() {
			t.Fatalf("peer socket = %+v, want IPv4", ps)
		}
		if ps[0].sentTo(f.relayed()) == 0 {
			t.Error("B never sent to the IPv4 relay")
		}
	})

	for code, reason := range map[int]string{403: "Forbidden", 500: "Server Error"} {
		t.Run("permission refused for guessed address "+reason, func(t *testing.T) {
			s, _ := newServer(t)
			s.handle(stunMsgCreatePermRequest, func(r fakeRequest) []fakeReply {
				return []fakeReply{{Data: stunMsg(stunMsgCreatePermError, r.TxID, errorCodeAttr(code, reason))}}
			})
			opts := relayOpts(s)
			opts.TrustPeerNetwork = true
			res := Check(context.Background(), opts)
			if res.Status != probe.StatusHealthy || res.Coverage != probe.CoverageAllocation {
				t.Fatalf("got %s/%s: %+v", res.Status, res.Coverage, res.Steps)
			}
			if !hasStep(res.Steps, "Relay Round-trip", probe.StatusHealthy, "relay test inconclusive from this network") {
				t.Errorf("steps %+v", res.Steps)
			}
			// The permission step says what happened, without a red verdict's wording.
			perm, _ := findStep(res.Steps, stepRelayPermission)
			if perm.Status != probe.StatusHealthy || perm.Code != "INCONCLUSIVE" ||
				strings.Contains(perm.Message, "CreatePermission rejected") || strings.Contains(perm.Message, "forbids") ||
				!strings.Contains(perm.Message, "guessed peer address") || !strings.Contains(perm.Message, strconv.Itoa(code)) {
				t.Errorf("permission step = %+v", perm)
			}
		})
	}

	t.Run("never a false down", func(t *testing.T) {
		// B's public IPv4 address is unknown (assumed from its route), so even
		// a trusted network cannot make a lost token red.
		s, f := newServer(t)
		f.set(func(f *fakeRelay) { f.dropSend = true })
		opts := relayOpts(s)
		opts.TrustPeerNetwork = true
		res := Check(context.Background(), opts)
		if res.Status != probe.StatusHealthy || res.Coverage != probe.CoverageAllocation {
			t.Fatalf("got %s/%s: %+v", res.Status, res.Coverage, res.Steps)
		}
		if !hasStep(res.Steps, "Relay Round-trip", probe.StatusHealthy, "relay test inconclusive from this network") {
			t.Errorf("steps %+v", res.Steps)
		}
	})
}

func TestRelayOpenRelayWithCredentials(t *testing.T) {
	// R7: an unauthenticated success with credentials is kept (open relay,
	// warn) and the relay test runs on it unauthenticated.
	s := newFakeUDPServer(t)
	f := newFakeRelay(t, s, "127.0.0.1:0")
	f.set(func(f *fakeRelay) { f.openRelay = true })
	res := Check(context.Background(), relayOpts(s))
	if res.Status != probe.StatusWarn || res.Coverage != probe.CoverageRelay {
		t.Fatalf("got %s/%s: %+v", res.Status, res.Coverage, res.Steps)
	}
	if n := len(s.requests(stunMsgAllocateRequest)); n != 1 {
		t.Errorf("Allocate requests = %d, want 1", n)
	}
	if perms := s.requests(stunMsgCreatePermRequest); len(perms) != 1 || isAuthenticated(perms[0]) {
		t.Errorf("CreatePermission should be one unauthenticated request")
	}

	// Open relay whose media fails on a trusted network: worse of warn and down.
	s2 := newFakeUDPServer(t)
	f2 := newFakeRelay(t, s2, "127.0.0.1:0")
	f2.set(func(f *fakeRelay) { f.openRelay, f.dropSend = true, true })
	opts := relayOpts(s2)
	opts.TrustPeerNetwork = true
	if res := Check(context.Background(), opts); res.Status != probe.StatusDown {
		t.Errorf("open relay + no media: status = %s, want down", res.Status)
	}
}

func TestRelayNotRunWithoutCredentials(t *testing.T) {
	s := newFakeUDPServer(t)
	f := newFakeRelay(t, s, "127.0.0.1:0")
	f.set(func(f *fakeRelay) { f.openRelay = true })
	peers := spyOnPeers(t)
	opts := relayOpts(s)
	opts.Username, opts.Credential = "", ""
	res := Check(context.Background(), opts)
	if res.Coverage != probe.CoverageAllocation || len(peers()) != 0 || len(s.requests(stunMsgCreatePermRequest)) != 0 {
		t.Errorf("relay test ran without credentials: %s, peers %d", res.Coverage, len(peers()))
	}
}

func TestRelayIgnoresForeignDatagrams(t *testing.T) {
	// B echoes only datagrams from R that carry one of its tokens.
	s := newFakeUDPServer(t)
	f := newFakeRelay(t, s, "127.0.0.1:0")
	peers := spyOnPeers(t)
	stranger, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	// Flood B from a stranger as soon as B exists.
	done := make(chan struct{})
	go func() {
		defer close(done)
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			for _, p := range peers() {
				_, _ = stranger.WriteTo(bytes.Repeat([]byte{0xAB}, 16), net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), p.local.Port())))
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	res := Check(context.Background(), relayOpts(s))
	<-done
	if res.Coverage != probe.CoverageRelay {
		t.Fatalf("coverage %s: %+v", res.Coverage, res.Steps)
	}
	strangerAddr := stranger.LocalAddr().(*net.UDPAddr).AddrPort()
	for _, p := range peers() {
		if p.sentTo(strangerAddr) != 0 {
			t.Error("B answered a stranger")
		}
		for _, dst := range p.sent {
			if dst != netip.MustParseAddrPort(s.addr()) && dst != f.relayed() {
				t.Errorf("B sent to %s", dst)
			}
		}
	}
}

func TestRelayBehindNATInconclusive(t *testing.T) {
	// B's Binding reports a different port than B's local one (NAT): with the
	// flag off a lost token is inconclusive, not down.
	s := newFakeUDPServer(t)
	f := newFakeRelay(t, s, "127.0.0.1:0")
	f.set(func(f *fakeRelay) { f.dropSend = true })
	s.handle(stunMsgBindingRequest, func(r fakeRequest) []fakeReply {
		from := r.From.(*net.UDPAddr).AddrPort()
		if r.N > 1 { // B's Binding (A's came first)
			from = netip.AddrPortFrom(from.Addr(), from.Port()+1)
		}
		return []fakeReply{{Data: stunMsg(stunMsgBindingResponse, r.TxID, xorAddrAttr(attrXORMappedAddress, from, r.TxID))}}
	})
	res := Check(context.Background(), relayOpts(s))
	if res.Status != probe.StatusHealthy || res.Coverage != probe.CoverageAllocation {
		t.Fatalf("got %s/%s: %+v", res.Status, res.Coverage, res.Steps)
	}
	if !hasStep(res.Steps, "Relay Round-trip", probe.StatusHealthy, "behind NAT") {
		t.Errorf("steps %+v", res.Steps)
	}
}

func TestRelayUnlearnedPeerAddress(t *testing.T) {
	// TCP target whose UDP fallback port is silent: B's address is assumed
	// (mapped IP, local port). Only the flag can make a lost token red.
	silent := newFakeUDPServer(t)
	orig := peerBindingStreamPort
	peerBindingStreamPort = int(netip.MustParseAddrPort(silent.addr()).Port())
	t.Cleanup(func() { peerBindingStreamPort = orig })

	for _, trust := range []bool{false, true} {
		s := newFakeTCPServer(t)
		f := newFakeRelay(t, s, "127.0.0.1:0")
		f.set(func(f *fakeRelay) { f.dropSend = true })
		s.handle(stunMsgBindingRequest, func(r fakeRequest) []fakeReply {
			return []fakeReply{{Data: stunMsg(stunMsgBindingResponse, r.TxID, xorAddrAttr(attrXORMappedAddress, netip.MustParseAddrPort(r.From.String()), r.TxID))}}
		})
		opts := relayOpts(s)
		opts.URL = "turn:" + s.addr() + "?transport=tcp"
		opts.TrustPeerNetwork = trust
		res := Check(context.Background(), opts)
		if len(silent.requests(stunMsgBindingRequest)) == 0 {
			t.Fatal("B's Binding never tried the UDP fallback port")
		}
		if trust {
			if res.Status != probe.StatusDown {
				t.Errorf("trusted: status = %s, want down: %+v", res.Status, res.Steps)
			}
			continue
		}
		if res.Status != probe.StatusHealthy || !hasStep(res.Steps, "Relay Round-trip", probe.StatusHealthy, "could not be learned") {
			t.Errorf("untrusted: got %s: %+v", res.Status, res.Steps)
		}
	}
}

func TestRelayAfterRedirect(t *testing.T) {
	// 300 → the relay test and B's Binding go to the alternate server.
	second := newFakeUDPServer(t)
	newFakeRelay(t, second, "127.0.0.1:0")
	first := newFakeUDPServer(t)
	first.handle(stunMsgBindingRequest, bindingEcho)
	first.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply {
		return allocErrorFor(r, 300, "Try Alternate", alternateAttr(netip.MustParseAddrPort(second.addr())))
	})
	res := Check(context.Background(), relayOpts(first))
	if res.Status != probe.StatusHealthy || res.Coverage != probe.CoverageRelay {
		t.Fatalf("got %s/%s: %+v", res.Status, res.Coverage, res.Steps)
	}
	if n := len(first.requests(stunMsgBindingRequest)); n != 1 {
		t.Errorf("first server Bindings = %d, want 1 (A's only)", n)
	}
	if n := len(first.requests(stunMsgCreatePermRequest)) + len(first.requests(stunMsgRefreshRequest)); n != 0 {
		t.Errorf("first server saw %d permission/refresh requests", n)
	}
	if n := len(second.requests(stunMsgBindingRequest)); n != 1 {
		t.Errorf("alternate Bindings = %d, want 1 (B's)", n)
	}
	if n := len(second.requests(stunMsgCreatePermRequest)); n != 1 {
		t.Errorf("alternate CreatePermissions = %d, want 1", n)
	}
	if refs := second.requests(stunMsgRefreshRequest); len(refs) != 1 || !refreshLifetimeZero(refs[0]) {
		t.Errorf("alternate Refresh LIFETIME 0 = %d, want 1", len(refs))
	}
}

func TestRelayBlockedAtCheckLevel(t *testing.T) {
	// CLI default AllowPrivate=true, loopback target: a metadata R is still
	// refused, nothing is sent to it, and the allocation is released.
	s := newFakeUDPServer(t)
	s.handle(stunMsgBindingRequest, bindingEcho)
	bad := netip.MustParseAddrPort("169.254.169.254:50000")
	s.handle(stunMsgAllocateRequest, authFlow(func(r fakeRequest, _ int) []fakeReply {
		return []fakeReply{{Data: stunMsg(stunMsgAllocateSuccess, r.TxID, xorAddrAttr(attrXORRelayedAddress, bad, r.TxID))}}
	}))
	s.handle(stunMsgRefreshRequest, refreshOK)
	peers := spyOnPeers(t)
	res := Check(context.Background(), relayOpts(s))
	if res.Status != probe.StatusDown {
		t.Fatalf("status = %s: %+v", res.Status, res.Steps)
	}
	if !hasStep(res.Steps, "Relay Round-trip", probe.StatusDown, "relay advertises private address 169.254.169.254 — check the server's external IP setting") {
		t.Errorf("steps %+v", res.Steps)
	}
	if n := len(peers()); n != 0 {
		t.Errorf("peer sockets opened = %d", n)
	}
	if n := len(s.requests(stunMsgCreatePermRequest)) + len(s.requests(stunMsgSendIndication)); n != 0 {
		t.Errorf("server saw %d permission/send messages", n)
	}
	if refs := s.requests(stunMsgRefreshRequest); len(refs) != 1 || !refreshLifetimeZero(refs[0]) {
		t.Errorf("Refresh LIFETIME 0 = %d, want 1", len(refs))
	}
}
