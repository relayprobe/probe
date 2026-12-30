package turn

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/relayprobe/probe/probe"
	"github.com/relayprobe/probe/probe/netguard"
)

const (
	stepRelayPermission = "Relay Permission"
	stepRelayLoop       = "Relay Round-trip"

	// relayReleaseReserve is kept free at the end of the check budget so the
	// allocation can still be released after a relay test that runs long.
	relayReleaseReserve = 500 * time.Millisecond
	// peerBindingWait caps B's Binding: a TCP/TLS-only target that is silent
	// on UDP must not eat the round-trip's time (sends at 0 and 500 ms).
	peerBindingWait = time.Second
	relayAttempts   = 3
	relayTokenLen   = 16
)

// listenPeer opens the peer socket B ("udp4" or "udp6"). Tests wrap it.
var listenPeer = func(network string) (net.PacketConn, error) { return net.ListenPacket(network, ":0") }

// peerBindingStreamPort is the UDP port B's Binding uses when the target is
// TCP/TLS (the STUN default). Tests point it at a fake.
var peerBindingStreamPort = 3478

// peerAddrSource says how B's public address was obtained.
type peerAddrSource int

const (
	peerAddrLearned peerAddrSource = iota // B's own Binding answered
	peerAddrMapped                        // assumed: (A's mapped IP, B's local port)
	peerAddrRoute                         // assumed: B's local route IP (no same-family mapping)
)

// relayRoundTrip proves media flows through allocation a both ways, with the
// probe as its own peer (spec "Relay round-trip"). t is the TURN client
// connection holding a. original is the check's vetted target IP (R is
// checked against it); server is where B's Binding goes (the server t talks
// to, on UDP); mapped is A's mapped IP from the check's Binding (invalid if
// unknown). It never releases a — the caller does — and its steps stop
// relayReleaseReserve before t's deadline so the release has time to run.
func relayRoundTrip(ctx context.Context, t *txn, a *allocation, original netip.Addr, server netip.AddrPort, mapped netip.Addr, opts Options) (steps []probe.StepResult, cov probe.Coverage, rtt *int64, status probe.Status) {
	start := time.Now()
	cov = probe.CoverageAllocation
	r := netip.AddrPortFrom(a.relayed.Addr().WithZone("").Unmap(), a.relayed.Port())
	loop := func(st probe.Status, code, msg string) ([]probe.StepResult, probe.Coverage, *int64, probe.Status) {
		steps = append(steps, probe.StepResult{Name: stepRelayLoop, Status: st, Code: code, Message: msg, RTTMs: time.Since(start).Milliseconds()})
		return steps, cov, nil, probe.WorstStatus(stepStatuses(steps)...)
	}
	inconclusive := func(why string) ([]probe.StepResult, probe.Coverage, *int64, probe.Status) {
		return loop(probe.StatusHealthy, "INCONCLUSIVE", "relay test inconclusive from this network ("+why+")")
	}

	// R is server-supplied: vet it before anything is sent to it.
	if err := netguard.AllowServerSupplied(r.Addr(), original, opts.AllowPrivate); err != nil {
		return loop(probe.StatusDown, "BLOCKED", fmt.Sprintf("relay advertises private address %s — check the server's external IP setting", r.Addr()))
	}

	saved := t.deadline
	stop := saved.Add(-relayReleaseReserve)
	if !time.Now().Before(stop) {
		return inconclusive("no time left for the relay test")
	}
	t.deadline = stop
	defer func() { t.deadline = saved }()

	network := "udp4"
	if r.Addr().Is6() {
		network = "udp6"
	}
	b, err := listenPeer(network)
	if err != nil {
		return inconclusive("cannot open a local " + network + " peer socket")
	}
	defer func() { _ = b.Close() }()
	stopOnCancel := context.AfterFunc(ctx, func() { _ = b.Close() })
	defer stopOnCancel()
	localPort := addrPortOf(b.LocalAddr()).Port()

	// 1. B's public address.
	var pub netip.AddrPort
	source := peerAddrRoute
	srv := netip.AddrPortFrom(server.Addr().WithZone("").Unmap(), server.Port())
	if srv.Addr().Is6() == r.Addr().Is6() {
		if ap, ok := peerBinding(b, srv, stop); ok {
			pub, source = ap, peerAddrLearned
		}
	}
	m := mapped.WithZone("").Unmap()
	if source != peerAddrLearned {
		if m.IsValid() && m.Is6() == r.Addr().Is6() {
			pub, source = netip.AddrPortFrom(m, localPort), peerAddrMapped
		} else if ip := routeIP(network, r); ip.IsValid() {
			pub = netip.AddrPortFrom(ip, localPort)
		} else {
			return inconclusive("cannot determine this host's " + network[3:] + " address")
		}
	}

	// 2. Permission for B's IP.
	var password string
	if a.creds != nil {
		password = a.creds.password
	}
	perm := createPermission(t, a, pub, password)
	if perm.Status != probe.StatusHealthy && source == peerAddrRoute {
		// The peer IP was a guess (e.g. a private route IP behind NAT): a
		// refusal may be about our guess, not the server.
		perm.Status = probe.StatusHealthy
		steps = append(steps, perm)
		return inconclusive("permission for a guessed peer address failed; this host's public " + network[3:] + " address is unknown")
	}
	steps = append(steps, perm)
	if perm.Status != probe.StatusHealthy {
		return steps, cov, nil, perm.Status
	}

	// 3–4. B echoes tokens arriving from R; open B's path to R; loop.
	tokens := make([][]byte, relayAttempts)
	for i := range tokens {
		tokens[i] = randomBytes(relayTokenLen)
	}
	warm := randomBytes(relayTokenLen)
	echoDone := make(chan struct{})
	go func() { defer close(echoDone); echoTokens(b, r, tokens, stop) }()
	defer func() { _ = b.Close(); <-echoDone }()

	_, _ = b.WriteTo(warm, net.UDPAddrFromAddrPort(r))
	warmArrived := false
	var sentAt []time.Time
	var looped time.Duration
	got := false
attempts:
	for i := 0; i < relayAttempts; i++ {
		now := time.Now()
		if !now.Before(stop) {
			break
		}
		if err := t.send(sendIndication(pub, tokens[i])); err != nil {
			break
		}
		sentAt = append(sentAt, now)
		until := now.Add(stop.Sub(now) / time.Duration(relayAttempts-i))
		for {
			_, attrs, err := t.nextIndication(until)
			if err != nil {
				if isTimeout(err) {
					continue attempts
				}
				break attempts
			}
			data := attrs[attrData]
			if bytes.Equal(data, warm) {
				warmArrived = true
				continue
			}
			for j := range sentAt {
				if bytes.Equal(data, tokens[j]) {
					looped, got = time.Since(sentAt[j]), true
					break attempts
				}
			}
		}
	}

	if got {
		ms := max(looped.Milliseconds(), 1) // a measured loop is never reported as 0
		cov = probe.CoverageRelay
		steps = append(steps, probe.StepResult{Name: stepRelayLoop, Status: probe.StatusHealthy, Code: "OK",
			Message: fmt.Sprintf("media relayed both ways via %s", r), RTTMs: ms})
		return steps, cov, &ms, probe.WorstStatus(stepStatuses(steps)...)
	}
	if len(sentAt) == 0 {
		return inconclusive("no time left for the round-trip")
	}
	lost := fmt.Sprintf("no data came back through %s in %d attempts", r, len(sentAt))

	// A lost token is the relay's fault only once our side is ruled out.
	switch {
	case source == peerAddrRoute:
		// B's public address in R's family is unknown, so the permission may
		// name the wrong IP: never red, even on a trusted network.
		return inconclusive(lost + "; this host's public " + network[3:] + " address is unknown")
	case opts.TrustPeerNetwork:
	case source != peerAddrLearned:
		return inconclusive(lost + "; the peer socket's public address could not be learned")
	case pub.Addr() != m || pub.Port() != localPort:
		return inconclusive(lost + "; the peer socket is behind NAT (" + pub.String() + ")")
	case !warmArrived:
		return inconclusive(lost + "; the peer's datagram to the relay did not arrive")
	}
	return loop(probe.StatusDown, "NO MEDIA", "relay allocated but media does not flow ("+lost+")")
}

// peerBinding sends a STUN Binding from b to server and returns b's mapped
// address, retransmitting on RTO 500 ms doubling, for at most peerBindingWait
// and never past until.
func peerBinding(b net.PacketConn, server netip.AddrPort, until time.Time) (netip.AddrPort, bool) {
	defer func() { _ = b.SetReadDeadline(time.Time{}) }()
	req, txID := buildRequest(stunMsgBindingRequest, nil, nil)
	dst := net.UDPAddrFromAddrPort(server)
	if end := time.Now().Add(peerBindingWait); end.Before(until) {
		until = end
	}
	buf := make([]byte, udpBufSize)
	rto := stunInitialRTO
	var next time.Time
	for {
		now := time.Now()
		if !now.Before(until) {
			return netip.AddrPort{}, false
		}
		if !now.Before(next) {
			if _, err := b.WriteTo(req, dst); err != nil {
				return netip.AddrPort{}, false
			}
			next, rto = now.Add(rto), rto*2
		}
		wait := next
		if until.Before(wait) {
			wait = until
		}
		_ = b.SetReadDeadline(wait)
		n, from, err := b.ReadFrom(buf)
		if err != nil {
			if isTimeout(err) {
				continue
			}
			return netip.AddrPort{}, false
		}
		if addrPortOf(from) != server {
			continue
		}
		msgType, attrs, err := parseSTUNMessage(buf[:n], txID)
		if err != nil || msgType != stunMsgBindingResponse {
			continue
		}
		ap, ok := parseXORAddrPort(attrs[attrXORMappedAddress], txID)
		if !ok {
			ap, ok = parseAddrPort(attrs[attrMappedAddress])
		}
		ip := ap.Addr().WithZone("").Unmap()
		if !ok || ip.Is6() != server.Addr().Is6() {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(ip, ap.Port()), true
	}
}

// echoTokens plays the remote peer: a datagram from r carrying one of tokens
// is sent back to r; anything else is ignored. It returns when b is closed,
// at until, or after a bounded number of echoes.
func echoTokens(b net.PacketConn, r netip.AddrPort, tokens [][]byte, until time.Time) {
	_ = b.SetReadDeadline(until)
	dst := net.UDPAddrFromAddrPort(r)
	buf := make([]byte, udpBufSize)
	for echoed := 0; echoed < 2*len(tokens); {
		n, from, err := b.ReadFrom(buf)
		if err != nil {
			return
		}
		if addrPortOf(from) != r {
			continue
		}
		for _, tok := range tokens {
			if bytes.Equal(buf[:n], tok) {
				_, _ = b.WriteTo(tok, dst)
				echoed++
				break
			}
		}
	}
}

// createPermission installs a permission for peer's IP on a (RFC 8656 §9),
// authenticated when a was, retried once on 438 Stale Nonce.
func createPermission(t *txn, a *allocation, peer netip.AddrPort, password string) probe.StepResult {
	start := time.Now()
	mk := func(status probe.Status, code, msg string) probe.StepResult {
		return probe.StepResult{Name: stepRelayPermission, Status: status, Code: code, Message: msg, RTTMs: time.Since(start).Milliseconds()}
	}
	for attempt := 0; ; attempt++ {
		txID := newTxID()
		attrs := []stunAttr{{typ: attrXORPeerAddress, val: encodeXORAddress(peer, txID)}}
		msgType, resp, err := t.do(buildRequestTx(stunMsgCreatePermRequest, attrs, a.creds, txID), txID)
		if err != nil {
			if isTimeout(err) {
				return mk(probe.StatusDown, "TIMEOUT", "no CreatePermission response before the deadline")
			}
			return mk(probe.StatusDown, "ERROR", fmt.Sprintf("CreatePermission failed (%s)", redact(err.Error(), password)))
		}
		if msgType == stunMsgCreatePermSuccess {
			return mk(probe.StatusHealthy, "OK", fmt.Sprintf("Permission created for peer %s", peer.Addr()))
		}
		code, reason := parseErrorCode(resp[attrErrorCode])
		reason = serverText(reason, password)
		if code == 438 && attempt == 0 && a.creds != nil {
			refreshChallenge(a.creds, resp)
			continue
		}
		if code == 403 {
			return mk(probe.StatusWarn, "403", fmt.Sprintf("server policy forbids peer address %s (403 %s)", peer.Addr(), reason))
		}
		return mk(probe.StatusDown, strconv.Itoa(code), fmt.Sprintf("CreatePermission rejected (%d %s)", code, reason))
	}
}

// sendIndication builds a Send indication carrying data to peer (RFC 8656 §10).
func sendIndication(peer netip.AddrPort, data []byte) []byte {
	txID := newTxID()
	return buildRequestTx(stunMsgSendIndication, []stunAttr{
		{typ: attrXORPeerAddress, val: encodeXORAddress(peer, txID)},
		{typ: attrData, val: data},
	}, nil, txID)
}

// routeIP is the local IP the kernel would send from toward r (connecting a
// UDP socket sends nothing); invalid on failure.
func routeIP(network string, r netip.AddrPort) netip.Addr {
	c, err := net.Dial(network, r.String())
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	return addrPortOf(c.LocalAddr()).Addr()
}

// addrPortOf returns a UDP address as an AddrPort, IPv4-mapped unmapped.
func addrPortOf(a net.Addr) netip.AddrPort {
	ua, ok := a.(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	ap := ua.AddrPort()
	return netip.AddrPortFrom(ap.Addr().WithZone("").Unmap(), ap.Port())
}

func stepStatuses(steps []probe.StepResult) []probe.Status {
	out := make([]probe.Status, len(steps))
	for i, s := range steps {
		out[i] = s.Status
	}
	return out
}

func newTxID() [12]byte {
	var id [12]byte
	_, _ = rand.Read(id[:])
	return id
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}
