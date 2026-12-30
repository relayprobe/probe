package turn

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/relayprobe/probe/probe"
)

const (
	// maxProbedAddrs caps how many resolved addresses one check probes.
	maxProbedAddrs = 4
	// phase2MinBudget is the least time the primary needs for its
	// authenticated Allocate (or redirect) and relay test once it is known.
	phase2MinBudget = relayReleaseReserve + stunInitialRTO
)

const (
	skippedIPv6Message = "IPv6 not tested (no IPv6 route from this probe)"
	skippedNoTime      = "relay test skipped: no time left after waiting on other addresses"
)

// routeAvailable reports whether this host can send to an IPv6 address.
// Tests stub it.
var routeAvailable = hasRoute

// hasRoute connects a UDP socket to a (nothing is sent): false when the
// connect fails for any reason (no route, no IPv6 stack or address).
func hasRoute(a netip.Addr) bool {
	network := "udp4"
	if a.Is6() {
		network = "udp6"
	}
	c, err := net.DialUDP(network, nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(a, 9)))
	if err != nil {
		return false // any error (errno values differ per OS): treat as no route
	}
	_ = c.Close()
	return true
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
		step := &p.out.steps[0] // the open Allocate step
		if p.open.challenged && hasCreds {
			step.Message = "401 challenge received — auth active; " + skippedNoTime
		} else {
			step.Message += " — " + skippedNoTime
		}
		if p.open.alloc != nil {
			p.releaseOpen()
		}
		return p.out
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

// warnReason is the message of the first warn step that counts toward the
// verdict, or "".
func (p *addrProbe) warnReason() string {
	for _, s := range p.allSteps() {
		if s.Status == probe.StatusWarn && s.Name != stepRelease {
			return s.Message
		}
	}
	return ""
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
