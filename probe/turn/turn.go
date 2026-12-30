package turn

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/relayprobe/probe/probe"
	"github.com/relayprobe/probe/probe/internal/tlsinfo"
	"github.com/relayprobe/probe/probe/netguard"
)

// Options configures a STUN/TURN diagnostic run.
type Options struct {
	URL          string
	Username     string
	Credential   string
	Timeout      time.Duration
	AllowPrivate bool
	Region       string
	ProbeIP      string
	// TrustPeerNetwork declares that the probe host has unrestricted UDP
	// (public IP or 1:1 NAT, no egress filtering): a relay round-trip that
	// fails is then the relay's fault (down), not inconclusive.
	TrustPeerNetwork bool
	// Resolver resolves the target host; nil uses net.DefaultResolver.
	Resolver netguard.Resolver
}

const (
	// maxProbedAddrs caps how many resolved addresses one check probes.
	maxProbedAddrs = 4
	// phase2MinBudget is the least time the primary needs for its
	// authenticated Allocate (or redirect) and relay test once it is known.
	phase2MinBudget = relayReleaseReserve + stunInitialRTO
)

// routeAvailable reports whether this host can send to an IPv6 address.
// Tests stub it.
var routeAvailable = hasRoute

// hasRoute connects a UDP socket to a (nothing is sent): false when the
// kernel has no route to it (network unreachable, no IPv6 stack or address).
func hasRoute(a netip.Addr) bool {
	network := "udp4"
	if a.Is6() {
		network = "udp6"
	}
	c, err := net.DialUDP(network, nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(a, 9)))
	if err == nil {
		_ = c.Close()
		return true
	}
	for _, noRoute := range []error{syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.EADDRNOTAVAIL, syscall.EAFNOSUPPORT} {
		if errors.Is(err, noRoute) {
			return false
		}
	}
	return true // another error: probe anyway and report it
}

// Check runs a live STUN Binding check and, for turn:/turns: URLs, a lightweight
// TURN Allocate probe (using zero stored credentials on public checks).
//
// Every resolved address (IPv4 first, at most maxProbedAddrs; IPv6 skipped
// without a route) is probed concurrently: Binding and an unauthenticated
// Allocate. The authenticated Allocate, relay test and redirect run only on
// the primary — the first address in order that passed — so a check makes at
// most one authenticated allocation (spec "Addresses").
func Check(ctx context.Context, opts Options) probe.CheckResult {
	start := time.Now()
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	res := probe.CheckResult{
		Kind:      "turn",
		Coverage:  probe.CoverageReachability,
		Target:    strings.TrimSpace(opts.URL),
		Region:    opts.Region,
		ProbeIP:   opts.ProbeIP,
		CheckedAt: start.UTC(),
	}

	parsed, err := ParseURL(opts.URL)
	if err != nil {
		res.Status = probe.StatusDown
		res.Summary = err.Error()
		res.Steps = []probe.StepResult{{Name: "Parse URL", Status: probe.StatusDown, Message: err.Error()}}
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}
	isTurn := parsed.Scheme == "turn" || parsed.Scheme == "turns"
	res.Kind = "stun"
	if isTurn {
		res.Kind = "turn"
	}
	res.Transport = strings.ToUpper(parsed.Transport)
	res.Target = fmt.Sprintf("%s:%s:%d", parsed.Scheme, parsed.Host, parsed.Port)
	if (parsed.Scheme == "turn" || parsed.Scheme == "stun") && parsed.Transport != "udp" {
		res.Target += "?transport=" + parsed.Transport
	}
	res.CLICommand = fmt.Sprintf("relayprobe turn %s:%s:%d?transport=%s", parsed.Scheme, parsed.Host, parsed.Port, parsed.Transport)

	// Step 1: DNS + SSRF guard
	dnsStart := time.Now()
	resolved, err := netguard.ResolvePublicIPs(ctx, parsed.Host, opts.Resolver, opts.AllowPrivate)
	dnsRTT := time.Since(dnsStart).Milliseconds()
	if err != nil {
		res.Status = probe.StatusDown
		res.Summary = err.Error()
		res.Steps = []probe.StepResult{{Name: "DNS & Safety", Status: probe.StatusDown, Message: err.Error(), RTTMs: dnsRTT}}
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}
	if len(resolved) > maxProbedAddrs {
		resolved = resolved[:maxProbedAddrs]
	}
	var probed, skipped []netip.Addr
	for _, a := range resolved {
		if a.Is6() && !routeAvailable(a) {
			skipped = append(skipped, a)
			continue
		}
		probed = append(probed, a)
	}
	dnsStep := probe.StepResult{Name: "DNS Resolution", Status: probe.StatusHealthy, Code: "OK",
		Message: "Resolved to " + joinAddrs(resolved), RTTMs: dnsRTT}
	var skipNote string
	if len(skipped) > 0 {
		skipNote = "IPv6 not tested: no IPv6 route from this probe (" + joinAddrs(skipped) + ")"
		dnsStep.Message += "; " + skipNote
	}
	if len(probed) == 0 {
		// AAAA-only target seen from an IPv4-only probe: nothing was tested,
		// which is neither the server's failure (down) nor a pass (healthy).
		dnsStep.Status = probe.StatusWarn
		res.ResolvedIP = resolved[0].String()
		res.Status = probe.StatusWarn
		res.Summary = fmt.Sprintf("%s: %s", res.Target, skipNote)
		res.Steps = []probe.StepResult{dnsStep}
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}

	probes, primary := probeAddrs(ctx, probed, parsed, opts, isTurn)
	defer func() {
		for _, p := range probes {
			if p.conn != nil {
				_ = p.conn.Close()
			}
		}
	}()

	top := primary
	if top < 0 {
		top = 0 // all failed: describe the first
	}
	tp := probes[top]
	res.ResolvedIP = tp.addr.String()
	res.Steps = append([]probe.StepResult{dnsStep}, tp.allSteps()...)
	res.TLSDays = tp.tlsDays
	res.MappedIP = tp.mapped
	res.TotalRTTMs = tp.bindRTT
	res.Coverage = tp.out.cov
	res.RelayIP = tp.out.relayIP
	res.RelayRTTMs = tp.out.relayRTT
	res.Status, res.Summary = tp.verdict(res.Target, res.Transport, time.Since(start))

	if len(probes) > 1 {
		var failing []string
		others := probe.StatusHealthy
		for i, p := range probes {
			st := p.status()
			res.Addresses = append(res.Addresses, probe.AddressResult{IP: p.addr.String(), Status: st, Message: p.addrMessage(i == primary)})
			if st == probe.StatusDown {
				failing = append(failing, p.addr.String()) // a primary downed in phase 2 counts too
			}
			if i == primary {
				continue
			}
			if st != probe.StatusHealthy {
				others = probe.StatusWarn
			}
		}
		switch {
		case primary < 0:
			res.Summary = fmt.Sprintf("all %d addresses failing — %s", len(probes), res.Summary)
		case len(failing) > 1 || (len(failing) == 1 && res.Status != probe.StatusDown):
			fail := fmt.Sprintf("%d of %d addresses failing: %s", len(failing), len(probes), strings.Join(failing, ", "))
			if res.Status == probe.StatusDown {
				res.Summary += "; " + fail
			} else {
				res.Summary = fmt.Sprintf("%s: %s", res.Target, fail)
			}
		case others != probe.StatusHealthy && res.Status == probe.StatusHealthy:
			res.Summary = fmt.Sprintf("%s reachable with warnings on other addresses — review addresses below", res.Target)
		}
		if primary >= 0 {
			res.Status = probe.WorstStatus(res.Status, others)
		}
	}
	if skipNote != "" {
		res.Summary += " (" + skipNote + ")"
	}
	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

func joinAddrs(as []netip.Addr) string {
	s := make([]string, len(as))
	for i, a := range as {
		s[i] = a.String()
	}
	return strings.Join(s, ", ")
}

// addrProbe is the run against one resolved address.
type addrProbe struct {
	addr     netip.Addr
	conn     net.Conn
	tx       *txn
	steps    []probe.StepResult // connect/TLS and Binding
	failure  string             // summary when the check failed before Allocate
	tlsDays  *int
	mapped   string
	bindRTT  int64
	open     openAllocation    // turn: the unauthenticated Allocate
	released bool              // open.alloc was released in phase 1
	out      allocationOutcome // Allocate onward (turn), coverage (all)
}

func (p *addrProbe) allSteps() []probe.StepResult {
	return append(append([]probe.StepResult(nil), p.steps...), p.out.steps...)
}

func (p *addrProbe) status() probe.Status { return overallStatus(p.allSteps()) }

// passed reports whether phase 1 succeeded on this address.
func (p *addrProbe) passed() bool { return p.failure == "" && p.status() != probe.StatusDown }

// probeAddrs runs phase 1 on every address concurrently, picks the primary
// (the first address in order that passed; -1 if none) as soon as every
// earlier address has finished, and runs phase 2 on it. Other addresses
// release any allocation they obtained. It returns once every address is done.
func probeAddrs(ctx context.Context, addrs []netip.Addr, parsed ParsedURL, opts Options, isTurn bool) ([]*addrProbe, int) {
	probes := make([]*addrProbe, len(addrs))
	done := make([]chan struct{}, len(addrs))
	decided := make(chan struct{})
	primary := -1
	var wg sync.WaitGroup
	for i, a := range addrs {
		done[i] = make(chan struct{})
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := probePhase1(ctx, a, parsed, opts, isTurn)
			if p.open.alloc != nil && opts.Username == "" && opts.Credential == "" {
				// Open relay and no credentials: no relay test will run on
				// it, primary or not, so release it now.
				p.releaseOpen()
			}
			probes[i] = p
			close(done[i])
			<-decided
			switch {
			case i == primary:
				p.out = probePhase2(ctx, p, parsed, opts, i > 0)
			case p.open.alloc != nil:
				// Open relay on a non-primary address: never tested, released now.
				p.releaseOpen()
				p.out.cov = probe.CoverageReachability
			case isTurn:
				p.out.cov = probe.CoverageReachability
			}
		}()
	}
	for i := range addrs {
		<-done[i]
		if probes[i].passed() {
			primary = i
			break
		}
	}
	close(decided)
	wg.Wait()
	return probes, primary
}

// probePhase1 connects to addr, runs the Binding and, for TURN, the
// unauthenticated Allocate. The connection stays open for phase 2.
func probePhase1(ctx context.Context, addr netip.Addr, parsed ParsedURL, opts Options, isTurn bool) *addrProbe {
	p := &addrProbe{addr: addr}
	p.out.cov = probe.CoverageReachability
	dialAddr := net.JoinHostPort(addr.String(), strconv.Itoa(parsed.Port))
	conn, tlsStep, tlsDays, err := dialTransport(ctx, parsed, dialAddr, opts.Timeout)
	if tlsStep != nil {
		p.steps = append(p.steps, *tlsStep)
		p.tlsDays = tlsDays
	}
	if err != nil {
		p.failure = fmt.Sprintf("%s %d unreachable — check certificate, firewall, or allowlist", strings.ToUpper(parsed.Transport), parsed.Port)
		if tlsStep == nil {
			p.steps = append(p.steps, probe.StepResult{Name: "Connect", Status: probe.StatusDown, Message: err.Error()})
		}
		return p
	}
	p.conn = conn
	deadline, hasDeadline := ctx.Deadline()
	if hasDeadline {
		_ = conn.SetDeadline(deadline)
	}

	// STUN Binding Request
	bindStart := time.Now()
	p.tx = &txn{conn: conn, udp: parsed.Transport == "udp", deadline: deadline}
	req, txID := buildRequest(stunMsgBindingRequest, nil, nil)
	msgType, attrs, err := p.tx.do(req, txID)
	bindRTT := time.Since(bindStart).Milliseconds()
	if err != nil {
		p.failure = fmt.Sprintf("STUN Binding failed over %s — check port %d", strings.ToUpper(parsed.Transport), parsed.Port)
		p.steps = append(p.steps, probe.StepResult{Name: "STUN Binding", Status: probe.StatusDown, Message: err.Error(), RTTMs: bindRTT})
		return p
	}
	if msgType != stunMsgBindingResponse {
		p.failure = "Invalid STUN response from target"
		p.steps = append(p.steps, probe.StepResult{Name: "STUN Binding", Status: probe.StatusDown, Message: "unexpected STUN response", RTTMs: bindRTT})
		return p
	}
	if mapped, ok := parseMappedIP(attrs, txID); ok {
		p.mapped = mapped
	}
	bindMsg := "Server responded to STUN Binding Request"
	if p.mapped != "" {
		bindMsg = fmt.Sprintf("Mapped probe address: %s", p.mapped)
	}
	p.bindRTT = bindRTT
	p.steps = append(p.steps, probe.StepResult{Name: "STUN Binding", Status: probe.StatusHealthy, Code: "200 OK", Message: bindMsg, RTTMs: bindRTT})

	if !isTurn {
		p.out.cov = probe.CoverageFull
		return p
	}
	p.open = allocateOpen(p.tx, addrFamily(addr), opts.Credential)
	p.out.steps = []probe.StepResult{p.open.step}
	p.out.cov = p.open.cov
	return p
}

// releaseOpen releases the open-relay allocation from phase 1.
func (p *addrProbe) releaseOpen() {
	if p.open.alloc.relayed.IsValid() {
		p.out.relayIP = p.open.alloc.relayed.String()
	}
	p.out.steps = append(p.out.steps, release(p.tx, p.open.alloc))
	p.open.alloc = nil
	p.released = true
}

// probePhase2 completes the primary: authenticated Allocate, redirect, relay
// test, release. waited says the primary was chosen after other addresses
// finished; if that left too little time, the follow-up is skipped with a
// note (and any open-relay allocation released) instead of failing.
func probePhase2(ctx context.Context, p *addrProbe, parsed ParsedURL, opts Options, waited bool) allocationOutcome {
	if p.tx == nil || p.open.step.Name == "" || p.released {
		return p.out // STUN, or an open relay already released: nothing more to do
	}
	hasCreds := opts.Username != "" || opts.Credential != ""
	followUp := p.open.alt != nil || (hasCreds && (p.open.challenged || p.open.alloc != nil))
	if waited && followUp && time.Until(p.tx.deadline) < phase2MinBudget {
		out := allocationOutcome{cov: p.open.cov}
		step := p.open.step
		step.Message += " — relay test skipped: no time left after waiting on other addresses"
		out.steps = append(out.steps, step)
		if p.open.alloc != nil {
			out.steps = append(out.steps, release(p.tx, p.open.alloc))
		}
		return out
	}
	var mapped netip.Addr
	if ap, err := netip.ParseAddrPort(p.mapped); err == nil {
		mapped = ap.Addr()
	}
	return runAllocation(ctx, p.tx, p.open, p.addr, mapped, parsed, opts)
}

// verdict grades this address alone: status and summary.
func (p *addrProbe) verdict(target, transport string, elapsed time.Duration) (probe.Status, string) {
	if p.failure != "" {
		return probe.StatusDown, p.failure
	}
	st := p.status()
	var summary string
	switch st {
	case probe.StatusHealthy:
		summary = fmt.Sprintf("%s reachable via %s (%d ms)", target, transport, elapsed.Milliseconds())
	case probe.StatusWarn:
		summary = fmt.Sprintf("%s reachable with warnings — review checks below", target)
	default:
		if d := firstDown(p.allSteps()); d != nil && !noResponse(*d) {
			summary = fmt.Sprintf("%s answered but failed: %s", target, d.Message)
		} else {
			summary = fmt.Sprintf("%s unreachable via %s", target, transport)
		}
	}
	if p.out.note != "" {
		summary += " (" + p.out.note + ")"
	}
	return st, summary
}

// addrMessage is the one-line outcome for CheckResult.Addresses.
func (p *addrProbe) addrMessage(primary bool) string {
	steps := p.allSteps()
	if d := firstDown(steps); d != nil {
		return d.Name + ": " + d.Message
	}
	for _, s := range steps {
		if s.Status == probe.StatusWarn && s.Name != stepRelease {
			return s.Name + ": " + s.Message
		}
	}
	msg := fmt.Sprintf("reachable (Binding %d ms)", p.bindRTT)
	if primary {
		msg += fmt.Sprintf("; primary address, coverage %s", p.out.cov)
	}
	return msg
}

// firstDown is the first down step that counts toward the verdict.
func firstDown(steps []probe.StepResult) *probe.StepResult {
	for i := range steps {
		if steps[i].Status == probe.StatusDown && steps[i].Name != stepRelease {
			return &steps[i]
		}
	}
	return nil
}

// noResponse reports a step that failed because nothing answered (connect,
// Binding, timeouts), as opposed to a server that answered with a failure.
func noResponse(s probe.StepResult) bool {
	switch s.Name {
	case "Connect", "STUN Binding", "DNS & Safety":
		return true
	case stepAlternate:
		return s.Code == "" // cannot connect to the alternate server
	}
	return s.Code == "TIMEOUT" || s.Code == "ERROR"
}

// tlsRootCAs overrides the system roots for TLS dials; nil (the default) uses
// the system pool. Tests set it.
var tlsRootCAs *x509.CertPool

func dialTransport(ctx context.Context, parsed ParsedURL, dialAddr string, timeout time.Duration) (net.Conn, *probe.StepResult, *int, error) {
	d := &net.Dialer{Timeout: timeout}
	if parsed.Transport == "tls" {
		tlsStart := time.Now()
		tc, info, err := tlsinfo.Dial(ctx, d, dialAddr, []string{parsed.Host}, tlsRootCAs)
		tlsRTT := time.Since(tlsStart).Milliseconds()
		if err != nil {
			if info.VerifyErr != nil {
				step := tlsinfo.Step(info, tlsRTT)
				return nil, &step, info.Days, err
			}
			step := &probe.StepResult{Name: "TLS Handshake", Status: probe.StatusDown, Message: probe.CleanText(err.Error(), maxTLSTextRunes), RTTMs: tlsRTT}
			return nil, step, nil, err
		}
		step := tlsinfo.Step(info, tlsRTT)
		return tc, &step, info.Days, nil
	}
	conn, err := d.DialContext(ctx, parsed.Transport, dialAddr)
	return conn, nil, nil, err
}

// allocationOutcome is what runAllocation adds to a check result.
type allocationOutcome struct {
	steps    []probe.StepResult
	cov      probe.Coverage
	relayIP  string
	relayRTT *int64 // set when the relay round-trip looped
	note     string // "redirected to X" when a redirect was followed
}

// runAllocation completes allocation o (the unauthenticated Allocate already
// sent on tx) with credentials, follows one 300 Try Alternate on a new
// connection, runs the relay round-trip when credentials were given, and
// releases any allocation obtained. target is the address's IP and mapped
// the probe's mapped IP from the Binding (invalid if unknown).
func runAllocation(ctx context.Context, tx *txn, o openAllocation, target, mapped netip.Addr, parsed ParsedURL, opts Options) allocationOutcome {
	var out allocationOutcome
	var c *creds
	if opts.Username != "" || opts.Credential != "" {
		c = &creds{username: opts.Username, password: opts.Credential}
	}
	server := netip.AddrPortFrom(target, uint16(parsed.Port))
	alloc, step, cov, alt := allocateAuth(tx, o, c)
	out.steps = append(out.steps, step)
	if alt != nil {
		out.note = "redirected to " + alt.String()
		altTx, altSteps := dialAlternate(ctx, parsed, target, *alt, opts)
		out.steps = append(out.steps, altSteps...)
		if altTx == nil {
			out.cov = probe.CoverageReachability
			return out
		}
		defer altTx.conn.Close()
		tx = altTx
		server = netip.AddrPortFrom(alt.Addr().WithZone("").Unmap(), alt.Port())
		var again *netip.AddrPort
		alloc, step, cov, again = allocate(tx, addrFamily(alt.Addr()), c)
		if again != nil {
			step.Status = probe.StatusDown
			step.Message = fmt.Sprintf("alternate server redirected again (to %s); only one redirect is followed", again)
		}
		out.steps = append(out.steps, step)
	}
	out.cov = cov
	if alloc == nil {
		return out
	}
	if alloc.relayed.IsValid() {
		out.relayIP = alloc.relayed.String()
	}
	// R7: with credentials, the relay test runs on whatever allocation was
	// obtained — an open relay's unauthenticated one included.
	if c != nil && alloc.relayed.IsValid() && step.Status != probe.StatusDown {
		if parsed.Transport != "udp" {
			server = netip.AddrPortFrom(server.Addr(), uint16(peerBindingStreamPort))
		}
		var relaySteps []probe.StepResult
		relaySteps, out.cov, out.relayRTT, _ = relayRoundTrip(ctx, tx, alloc, target, server, mapped, opts)
		out.steps = append(out.steps, relaySteps...)
	}
	out.steps = append(out.steps, release(tx, alloc))
	return out
}

// addrFamily is the REQUESTED-ADDRESS-FAMILY value for a.
func addrFamily(a netip.Addr) byte {
	if a.Unmap().Is4() {
		return 0x01
	}
	return 0x02
}

// overallStatus is the worst step status; the Release Allocation step is a
// note and never changes the verdict.
func overallStatus(steps []probe.StepResult) probe.Status {
	hasWarn := false
	for _, s := range steps {
		if s.Name == stepRelease {
			continue
		}
		if s.Status == probe.StatusDown {
			return probe.StatusDown
		}
		if s.Status == probe.StatusWarn {
			hasWarn = true
		}
	}
	if hasWarn {
		return probe.StatusWarn
	}
	return probe.StatusHealthy
}
