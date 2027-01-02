package turn

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/relayprobe/probe/probe"
)

const (
	stepRelayPermission = "Relay Permission"
	stepRelayLoop       = "Relay Round-trip"

	// relayReleaseReserve is kept free at the end of the check budget so the
	// allocation can still be released after a relay test that runs long.
	relayReleaseReserve = 500 * time.Millisecond
	// peerBindingWait caps B's Binding (and so does a third of the time left):
	// a TCP/TLS-only target that is silent on UDP must not eat the round-trip's
	// time (sends at 0 and 500 ms).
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
//
// It never grades down for a failure the probe itself may have caused: a
// cancelled check, a budget too short for a fair test, or a peer address it
// could only guess are inconclusive (spec anti-goal "no new false alarms from
// our own network").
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
	if err := vetServerSupplied(ctx, r, original, opts, nil); err != nil {
		switch {
		case isPolicyRefusal(err):
			// Our policy, not the server's failure: never down.
			return loop(probe.StatusHealthy, "INCONCLUSIVE", fmt.Sprintf("relay test not run: this probe's policy does not allow contacting relay address %s", r))
		case errors.Is(err, errInvalidPort):
			return loop(probe.StatusDown, "MALFORMED", fmt.Sprintf("relay advertises invalid port 0 (%s)", r))
		}
		return loop(probe.StatusDown, "BLOCKED", fmt.Sprintf("relay advertises private address %s — check the server's external IP setting", r.Addr()))
	}

	saved := t.deadline
	stop := saved.Add(-relayReleaseReserve)
	if !time.Now().Before(stop) {
		return inconclusive(reasonNoTime)
	}
	t.deadline = stop
	// While the test runs, A's reads end on cancel and Data indications read
	// during CreatePermission are kept for the loop.
	t.ctx, t.collect = ctx, true
	defer func() { t.deadline, t.ctx, t.collect = saved, nil, false; t.dropIndications() }()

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

	// 1. B's public address. The Binding gets at most a third of what is
	// left, so a target silent on UDP leaves time for the permission and loop.
	var pub netip.AddrPort
	source := peerAddrRoute
	srv := netip.AddrPortFrom(server.Addr().WithZone("").Unmap(), server.Port())
	// After a redirect srv is the alternate's IP (on stream transports with
	// our fixed UDP port): server-supplied, so the caller's guard is asked.
	// Its IP already passed netguard (as the target, or in dialAlternate).
	// A refusal skips B's Binding; the fallbacks below pick the peer address.
	srvAllowed := !guardRefuses(ctx, srv, opts)
	if srvAllowed && srv.Addr().Is6() == r.Addr().Is6() {
		if ap, ok := peerBinding(b, srv, time.Now().Add(min(peerBindingWait, time.Until(stop)/3))); ok {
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
	permStart := time.Now()
	perm, what, permErr := createPermission(t, a, pub, password)
	if perm.Status != probe.StatusHealthy {
		notRed := func(msg, why string) ([]probe.StepResult, probe.Coverage, *int64, probe.Status) {
			perm.Status, perm.Code, perm.Message = probe.StatusHealthy, "INCONCLUSIVE", msg
			steps = append(steps, perm)
			return inconclusive(why)
		}
		switch {
		case ctx.Err() != nil:
			return notRed("permission request interrupted", ctxReason(ctx))
		case errors.Is(permErr, errNoBudget):
			return notRed("CreatePermission not sent: no time left", reasonNoTime)
		case isTimeout(permErr) && stop.Sub(permStart) < fairWindow(a, permMinWindow):
			return notRed(fmt.Sprintf("no CreatePermission response in the %d ms left", stop.Sub(permStart).Milliseconds()), reasonNoTime)
		case source == peerAddrRoute:
			// The peer IP was a guess (e.g. a private route IP behind NAT): a
			// refusal may be about our guess, not the server.
			return notRed(fmt.Sprintf("permission for the guessed peer address %s not granted (%s)", pub.Addr(), what),
				"this host's public "+network[3:]+" address is unknown")
		}
		steps = append(steps, perm)
		return steps, cov, nil, perm.Status
	}
	steps = append(steps, perm)

	// 3–4. B answers each token arriving from R with its own unpredictable
	// reply token, so only a datagram that really reached B can complete the
	// loop (a server reflecting Send → Data proves nothing). Open B's path to
	// R; loop.
	tokens := make([][]byte, relayAttempts)
	replies := make([][]byte, relayAttempts)
	for i := range tokens {
		tokens[i], replies[i] = randomBytes(relayTokenLen), randomBytes(relayTokenLen)
	}
	warm := randomBytes(relayTokenLen)
	echoDone := make(chan struct{})
	go func() { defer close(echoDone); answerTokens(b, r, tokens, replies, stop) }()
	defer func() { _ = b.Close(); <-echoDone }()

	_, _ = b.WriteTo(warm, net.UDPAddrFromAddrPort(r))
	warmArrived := false
	var sentAt []time.Time
	var looped time.Duration
	var connErr error // a non-timeout error on A's connection ended the loop
	got := false
attempts:
	for i := 0; i < relayAttempts; i++ {
		now := time.Now()
		if !now.Before(stop) {
			break
		}
		if err := t.send(sendIndication(pub, tokens[i])); err != nil {
			if !isTimeout(err) {
				connErr = err
			}
			break
		}
		sentAt = append(sentAt, now)
		until := now.Add(stop.Sub(now) / time.Duration(relayAttempts-i))
		for {
			ind, err := t.nextIndication(until)
			if err != nil {
				if isTimeout(err) && ctx.Err() == nil {
					continue attempts
				}
				if !isTimeout(err) {
					connErr = err
				}
				break attempts
			}
			// Only data from B's IP (the one the permission names) counts;
			// the port is not compared, as it is a guess unless learned.
			from, ok := parseXORAddrPort(ind.attrs[attrXORPeerAddress], ind.txID)
			if !ok || from.Addr().WithZone("").Unmap() != pub.Addr() {
				continue
			}
			data := ind.attrs[attrData]
			if bytes.Equal(data, warm) {
				warmArrived = true
				continue
			}
			for j := range sentAt {
				if bytes.Equal(data, replies[j]) {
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
	if ctx.Err() != nil {
		return inconclusive(ctxReason(ctx))
	}
	if connErr != nil {
		// Not graded on time waited: the loop ended early, not by the budget.
		return inconclusive("connection to the server failed during the round-trip: " + probe.CleanText(redact(connErr.Error(), password), maxTLSTextRunes))
	}
	if len(sentAt) == 0 {
		return inconclusive(reasonNoTime)
	}
	lost := fmt.Sprintf("no data came back through %s in %d attempts", r, len(sentAt))
	if waited := time.Since(sentAt[0]); waited < fairWindow(a, relayMinLoopWindow) {
		return inconclusive(fmt.Sprintf("%s; %s (waited %d ms)", lost, reasonNoTime, waited.Milliseconds()))
	}

	// A lost token is the relay's fault only once our side is ruled out.
	switch {
	case source == peerAddrRoute:
		// B's public address in R's family is unknown, so the permission may
		// name the wrong IP: never red, even on a trusted network.
		return inconclusive(lost + "; this host's public " + network[3:] + " address is unknown")
	case opts.TrustPeerNetwork:
		// The caller vouches for this host's UDP (public IP or 1:1 NAT, no
		// filtering): with B's address learned or mapped, a lost token is the
		// relay's fault.
	case source != peerAddrLearned:
		return inconclusive(lost + "; the peer socket's public address could not be learned")
	case pub.Addr() != m || pub.Port() != localPort:
		return inconclusive(lost + "; the peer socket is behind NAT (" + pub.String() + ")")
	case !warmArrived:
		return inconclusive(lost + "; the peer's datagram to the relay did not arrive")
	}
	return loop(probe.StatusDown, "NO MEDIA", "relay allocated but media does not flow ("+lost+")")
}

const (
	// reasonNoTime explains an inconclusive test cut short by the budget.
	reasonNoTime = "not enough time left to test media"
	// relayMinLoopWindow and permMinWindow are the least time a lost token or
	// an unanswered CreatePermission must have been given (and at least twice
	// the Allocate's round-trip) before it can count against the server. The
	// permission's floor allows one UDP retransmission (RTO 500 ms).
	relayMinLoopWindow = 300 * time.Millisecond
	permMinWindow      = 2 * stunInitialRTO
)

// fairWindow is the least wait that can fairly fail a request on a's server:
// floor, or twice the round-trip its Allocate took if longer.
func fairWindow(a *allocation, floor time.Duration) time.Duration {
	return max(floor, 2*a.rtt)
}

// ctxReason says why a done ctx ended the test.
func ctxReason(ctx context.Context) string {
	if errors.Is(ctx.Err(), context.Canceled) {
		return "check cancelled"
	}
	return reasonNoTime
}

// peerBinding sends a STUN Binding from b to server and returns b's mapped
// address, retransmitting on RTO 500 ms doubling, until until.
func peerBinding(b net.PacketConn, server netip.AddrPort, until time.Time) (netip.AddrPort, bool) {
	defer func() { _ = b.SetReadDeadline(time.Time{}) }()
	req, txID := buildRequest(stunMsgBindingRequest, nil, nil)
	dst := net.UDPAddrFromAddrPort(server)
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

// answerTokens plays the remote peer: a datagram from r carrying tokens[i] is
// answered with replies[i] to r; anything else is ignored. It returns when b
// is closed, at until, or after a bounded number of replies.
func answerTokens(b net.PacketConn, r netip.AddrPort, tokens, replies [][]byte, until time.Time) {
	_ = b.SetReadDeadline(until)
	dst := net.UDPAddrFromAddrPort(r)
	buf := make([]byte, udpBufSize)
	for answered := 0; answered < 2*len(tokens); {
		n, from, err := b.ReadFrom(buf)
		if err != nil {
			return
		}
		if addrPortOf(from) != r {
			continue
		}
		for i, tok := range tokens {
			if bytes.Equal(buf[:n], tok) {
				_, _ = b.WriteTo(replies[i], dst)
				answered++
				break
			}
		}
	}
}

// createPermission installs a permission for peer's IP on a (RFC 8656 §9),
// authenticated when a was, retried once on 438 Stale Nonce. what describes
// a failure without a verdict ("500 Server Error", "no response"); err is the
// transaction error when no response came.
func createPermission(t *txn, a *allocation, peer netip.AddrPort, password string) (step probe.StepResult, what string, err error) {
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
				return mk(probe.StatusDown, "TIMEOUT", "no CreatePermission response before the deadline"), "no response", err
			}
			text := redact(err.Error(), password)
			return mk(probe.StatusDown, "ERROR", fmt.Sprintf("CreatePermission failed (%s)", text)), text, err
		}
		if msgType == stunMsgCreatePermSuccess {
			return mk(probe.StatusHealthy, "OK", fmt.Sprintf("Permission created for peer %s", peer.Addr())), "", nil
		}
		code, reason := parseErrorCode(resp[attrErrorCode])
		reason = serverText(reason, password)
		if code == 438 && attempt == 0 && a.creds != nil {
			refreshChallenge(a.creds, resp)
			continue
		}
		what = fmt.Sprintf("%d %s", code, reason)
		if code == 403 {
			return mk(probe.StatusWarn, "403", fmt.Sprintf("server policy forbids peer address %s (403 %s)", peer.Addr(), reason)), what, nil
		}
		return mk(probe.StatusDown, strconv.Itoa(code), fmt.Sprintf("CreatePermission rejected (%d %s)", code, reason)), what, nil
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
