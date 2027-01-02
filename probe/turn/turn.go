package turn

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/relayprobe/probe/probe"
	"github.com/relayprobe/probe/probe/internal/multiaddr"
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
	// AlternatePorts, when non-empty, lists the only ports a 300 Try
	// Alternate redirect may name; a redirect to any other port is not
	// followed. It does not apply to the relayed address, whose port the
	// server picks from its ephemeral range. Empty allows any port.
	AlternatePorts []uint16
	// ServerSuppliedGuard, when set, vets every address a server tells the
	// probe to contact — the ALTERNATE-SERVER of a redirect, the relayed
	// address (XOR-RELAYED-ADDRESS) of the relay round-trip, and the address
	// the relay test's peer socket sends its Binding to (the alternate's IP
	// after a redirect; otherwise the target's own IP) — before anything is
	// dialled or sent to it. ctx is the check's context (its deadline is the
	// check's). A non-nil error refuses the address and nothing is sent to
	// it. nil allows all.
	//
	// A refusal by AlternatePorts or the guard is this probe's choice, not
	// the server's failure, so it never grades the check down: the redirect
	// is not followed, or the relay test is not run, and the step is
	// INCONCLUSIVE (healthy) with a message naming only the address (or the
	// port) — the guard's error text is never shown. A refused Binding
	// address only skips that Binding. Both run after, never instead of, the
	// built-in private/reserved-range check (netguard.AllowServerSupplied),
	// whose refusals stay BLOCKED (down); port 0 is refused as MALFORMED.
	//
	// The guard sees the address unmapped and zone-free. For the IPv6
	// transition forms netguard decodes — 6to4 2002::/16, NAT64 well-known
	// prefix 64:ff9b::/96 and IPv4-compatible ::/96, which reach the guard
	// only for a private target with AllowPrivate — it is also asked about
	// the embedded IPv4 with the same port, and a refusal of either refuses
	// the address. Other translation forms, e.g. SIIT ::ffff:0:0/96 and NAT64
	// network-specific prefixes, are not decoded: the guard sees only their
	// IPv6 form. The guard may be called from several goroutines and more
	// than once per check.
	ServerSuppliedGuard func(ctx context.Context, addr netip.AddrPort) error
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
	resolved, probed, skipped := multiaddr.Split(resolved, routeAvailable)
	dnsStep := probe.StepResult{Name: "DNS Resolution", Status: probe.StatusHealthy, Code: "OK",
		Message: "Resolved to " + multiaddr.Join(resolved), RTTMs: dnsRTT}
	skipNote := multiaddr.SkipNote(skipped)
	if skipNote != "" {
		dnsStep.Message += "; " + skipNote
	}
	if len(probed) == 0 {
		// AAAA-only target seen from an IPv4-only probe: nothing was tested,
		// which is neither the server's failure (down) nor a pass (healthy).
		res.ResolvedIP = resolved[0].String()
		res.Status = probe.StatusUnknown
		res.Coverage = "" // nothing was tested: claim no coverage
		res.Summary = fmt.Sprintf("%s: %s", res.Target, skipNote)
		res.Steps = []probe.StepResult{dnsStep}
		res.Addresses = multiaddr.SkippedResults(skipped)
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
	st, summary := tp.verdict(res.Target, res.Transport, time.Since(start))
	outs := make([]multiaddr.Outcome, len(probes))
	for i, p := range probes {
		outs[i] = multiaddr.Outcome{IP: p.addr.String(), Status: p.status(), Message: p.addrMessage(i == primary)}
	}
	res.Status, res.Summary, res.Addresses = multiaddr.Aggregate(res.Target, outs, primary,
		multiaddr.Primary{Status: st, Summary: summary, WarnReason: tp.warnReason(), Note: tp.out.note}, skipped)
	res.DurationMs = time.Since(start).Milliseconds()
	return res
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
			if len(altSteps) == 1 && altSteps[0].Code == "INCONCLUSIVE" {
				out.note += ", not followed (this probe's policy)"
			}
			out.cov = probe.CoverageReachability
			return out
		}
		defer altTx.conn.Close()
		tx = altTx
		server = netip.AddrPortFrom(alt.Addr().WithZone("").Unmap(), alt.Port())
		var again *netip.AddrPort
		alloc, step, cov, again = allocate(tx, addrFamily(alt.Addr()), c)
		if again != nil {
			// Our one-redirect limit, not proof the service is broken: warn.
			step.Status = probe.StatusWarn
			step.Message = fmt.Sprintf("redirected twice; only one redirect is followed (the alternate pointed to %s)", again)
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
	if errors.Is(ctx.Err(), context.Canceled) {
		tx.deadline = time.Now() // cancelled: the release gets only its own grace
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
