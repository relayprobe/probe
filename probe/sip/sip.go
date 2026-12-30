package sip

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
	"time"

	"github.com/relayprobe/probe/probe"
	"github.com/relayprobe/probe/probe/internal/tlsinfo"
	"github.com/relayprobe/probe/probe/netguard"
)

// tlsRootCAs overrides the system roots for TLS dials; nil (the default) uses
// the system pool. Tests set it.
var tlsRootCAs *x509.CertPool

// maxTLSTextRunes caps TLS messages that quote server-supplied text.
const maxTLSTextRunes = 256

// maxProbedAddrs caps how many resolved addresses one check probes.
const maxProbedAddrs = 4

const skippedIPv6Message = "IPv6 not tested (no IPv6 route from this probe)"

// Options configures a lightweight RFC 3261 SIP OPTIONS probe.
type Options struct {
	Host         string // host or host:port; a port here wins over Port
	Port         int    // 0: SRV for hostnames, else the transport's default port
	Transport    string // udp | tcp | tls
	Timeout      time.Duration
	AllowPrivate bool
	Region       string
	ProbeIP      string
	// Resolver resolves hosts (and SRV, if it implements SRVResolver); nil
	// uses net.DefaultResolver.
	Resolver netguard.Resolver
}

// routeAvailable reports whether this host can send to an address. Tests
// stub it. (Same check as the turn package's.)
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
		return false
	}
	_ = c.Close()
	return true
}

// plan is what every probed address shares.
type plan struct {
	transport string
	port      int
	uri       string   // Request-URI
	toHost    string   // To header host
	tlsNames  []string // original domain, then SRV target
	display   string   // target as shown in summaries
}

// Check sends one SIP OPTIONS (spec "SIP behaviour") to every resolved
// address (IPv4 first, at most maxProbedAddrs; IPv6 skipped without a
// route), concurrently, and grades the matching final response.
func Check(ctx context.Context, opts Options) probe.CheckResult {
	start := time.Now()
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	transport := strings.ToLower(strings.TrimSpace(opts.Transport))
	if transport == "" {
		transport = "tls"
	}
	res := probe.CheckResult{
		Kind:      "sip",
		Target:    opts.Host,
		Transport: strings.ToUpper(transport),
		Coverage:  probe.CoverageReachability,
		Region:    opts.Region,
		ProbeIP:   opts.ProbeIP,
		CheckedAt: start.UTC(),
	}
	fail := func(summary string, steps ...probe.StepResult) probe.CheckResult {
		res.Status = probe.StatusDown
		res.Summary = summary
		res.Steps = append(res.Steps, steps...)
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}
	if transport != "udp" && transport != "tcp" && transport != "tls" {
		return fail("Unsupported SIP transport (use udp, tcp, or tls)")
	}

	host := strings.TrimSpace(opts.Host)
	port := opts.Port
	if h, p, err := net.SplitHostPort(host); err == nil {
		host = h
		pn, err := strconv.Atoi(p)
		if err != nil || pn < 1 || pn > 65535 {
			return fail(fmt.Sprintf("Invalid SIP port %q", p))
		}
		port = pn
	}
	host = strings.Trim(host, "[]")
	if port < 0 || port > 65535 {
		return fail(fmt.Sprintf("Invalid SIP port %d", port))
	}
	if host == "" || strings.ContainsAny(host, "\r\n \t@<>;?") {
		return fail("Invalid SIP hostname")
	}
	explicitPort := port > 0
	if !explicitPort {
		port = defaultPort(transport)
	}
	_, ipErr := netip.ParseAddr(host)
	isIP := ipErr == nil

	res.Target = net.JoinHostPort(host, strconv.Itoa(port))
	res.CLICommand = fmt.Sprintf("relayprobe sip %s --transport %s", res.Target, transport)
	p := plan{transport: transport, port: port, toHost: uriHost(host), tlsNames: []string{host}, display: res.Target}
	p.uri = "sip:" + uriHost(host)
	if explicitPort {
		p.uri = "sip:" + res.Target
	}

	// SRV (RFC 3263) only for a hostname without an explicit port.
	var srv *srvTarget
	if !explicitPort && !isIP {
		t, found, step, err := lookupSRV(ctx, opts.Resolver, host, transport)
		if step.Name != "" {
			res.Steps = append(res.Steps, step)
		}
		if err != nil {
			return fail(fmt.Sprintf("%s: %s", host, step.Message))
		}
		if found {
			srv = &t
			p.port = t.port
			p.display = fmt.Sprintf("%s (SRV %s)", host, net.JoinHostPort(probe.CleanText(t.host, maxNameRunes), strconv.Itoa(t.port)))
			if !strings.EqualFold(t.host, host) {
				p.tlsNames = append(p.tlsNames, t.host)
			}
			res.Target = host
			res.CLICommand = fmt.Sprintf("relayprobe sip %s --transport %s", host, transport)
		}
	}

	dnsStart := time.Now()
	var resolved []netip.Addr
	var err error
	if srv != nil {
		resolved, err = resolveSRVTarget(ctx, srv.host, opts.Resolver, opts.AllowPrivate)
	} else {
		resolved, err = netguard.ResolvePublicIPs(ctx, host, opts.Resolver, opts.AllowPrivate)
	}
	dnsRTT := time.Since(dnsStart).Milliseconds()
	if err != nil {
		return fail(err.Error(), probe.StepResult{Name: "DNS & Safety", Status: probe.StatusDown, Message: err.Error(), RTTMs: dnsRTT})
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
	dnsStep := probe.StepResult{Name: "DNS Resolution", Status: probe.StatusHealthy, Code: "OK", Message: "Resolved to " + joinAddrs(resolved), RTTMs: dnsRTT}
	if srv != nil {
		dnsStep.Message = fmt.Sprintf("Resolved %s to %s", probe.CleanText(srv.host, maxNameRunes), joinAddrs(resolved))
	}
	var skipNote string
	var skippedResults []probe.AddressResult
	if len(skipped) > 0 {
		skipNote = "IPv6 not tested: no IPv6 route from this probe (" + joinAddrs(skipped) + ")"
		dnsStep.Message += "; " + skipNote
		for _, a := range skipped {
			skippedResults = append(skippedResults, probe.AddressResult{IP: a.String(), Status: probe.StatusUnknown, Message: skippedIPv6Message})
		}
	}
	res.Steps = append(res.Steps, dnsStep)
	if len(probed) == 0 {
		res.ResolvedIP = resolved[0].String()
		res.Status = probe.StatusUnknown
		res.Coverage = "" // nothing was tested: claim no coverage
		res.Summary = fmt.Sprintf("%s: %s", res.Target, skipNote)
		res.Addresses = skippedResults
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}

	probes := make([]*addrProbe, len(probed))
	var wg sync.WaitGroup
	for i, a := range probed {
		wg.Add(1)
		go func() {
			defer wg.Done()
			probes[i] = probeAddr(ctx, a, p, opts.Timeout)
		}()
	}
	wg.Wait()

	primary := -1
	for i, pr := range probes {
		if pr.status != probe.StatusDown {
			primary = i
			break
		}
	}
	top := max(primary, 0)
	tp := probes[top]
	res.ResolvedIP = tp.addr.String()
	res.Steps = append(res.Steps, tp.steps...)
	res.TLSDays = tp.tlsDays
	res.TotalRTTMs = tp.rtt
	res.Coverage = tp.cov
	res.Status = tp.status
	res.Summary = tp.summary

	if len(probes) > 1 {
		var failing []string
		others := probe.StatusHealthy
		for i, pr := range probes {
			res.Addresses = append(res.Addresses, probe.AddressResult{IP: pr.addr.String(), Status: pr.status, Message: pr.message()})
			if pr.status == probe.StatusDown {
				failing = append(failing, pr.addr.String())
			}
			if i != primary && pr.status != probe.StatusHealthy {
				others = probe.StatusWarn
			}
		}
		switch {
		case primary < 0:
			res.Summary = fmt.Sprintf("all %d addresses failing — %s", len(probes), res.Summary)
		case len(failing) > 0:
			res.Summary = fmt.Sprintf("%s: %d of %d addresses failing: %s", res.Target, len(failing), len(probes), strings.Join(failing, ", "))
		case others != probe.StatusHealthy && res.Status == probe.StatusHealthy:
			res.Summary = fmt.Sprintf("%s reachable with warnings on other addresses — review addresses below", res.Target)
		}
		if primary >= 0 {
			res.Status = probe.WorstStatus(res.Status, others)
		}
	}
	if skipNote != "" {
		if len(probes) == 1 {
			res.Addresses = []probe.AddressResult{{IP: tp.addr.String(), Status: res.Status, Message: tp.message()}}
		}
		res.Addresses = append(res.Addresses, skippedResults...) // listed; never change a tested verdict
		res.Summary += " (" + skipNote + ")"
	}
	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

func defaultPort(transport string) int {
	if transport == "tls" {
		return 5061
	}
	return 5060
}

// uriHost brackets IPv6 literals for SIP URIs.
func uriHost(h string) string {
	if strings.Contains(h, ":") {
		return "[" + h + "]"
	}
	return h
}

func joinAddrs(as []netip.Addr) string {
	s := make([]string, len(as))
	for i, a := range as {
		s[i] = a.String()
	}
	return strings.Join(s, ", ")
}

// addrProbe is the outcome for one resolved address.
type addrProbe struct {
	addr    netip.Addr
	steps   []probe.StepResult
	status  probe.Status
	cov     probe.Coverage
	rtt     int64
	tlsDays *int
	summary string
}

// message is the one-line outcome for CheckResult.Addresses.
func (a *addrProbe) message() string {
	for _, want := range []probe.Status{probe.StatusDown, probe.StatusWarn} {
		for _, s := range a.steps {
			if s.Status == want {
				return s.Name + ": " + s.Message
			}
		}
	}
	return fmt.Sprintf("responded (OPTIONS %d ms)", a.rtt)
}

// probeAddr connects to addr, sends OPTIONS and grades the final response.
func probeAddr(ctx context.Context, addr netip.Addr, p plan, timeout time.Duration) *addrProbe {
	out := &addrProbe{addr: addr, status: probe.StatusDown, cov: probe.CoverageReachability}
	down := func(summary string, step probe.StepResult) *addrProbe {
		out.steps = append(out.steps, step)
		out.summary = summary
		return out
	}
	dialAddr := net.JoinHostPort(addr.String(), strconv.Itoa(p.port))
	tr := strings.ToUpper(p.transport)
	d := &net.Dialer{Timeout: timeout}
	var conn net.Conn
	if p.transport == "tls" {
		tlsStart := time.Now()
		tc, info, err := tlsinfo.Dial(ctx, d, dialAddr, p.tlsNames, tlsRootCAs)
		tlsRTT := time.Since(tlsStart).Milliseconds()
		if err != nil {
			summary := fmt.Sprintf("SIP TLS handshake failed — check certificate and port %d", p.port)
			if info.VerifyErr != nil {
				out.tlsDays = info.Days
				return down(summary, tlsinfo.Step(info, tlsRTT))
			}
			return down(summary, probe.StepResult{Name: "TLS Handshake", Status: probe.StatusDown, Message: probe.CleanText(err.Error(), maxTLSTextRunes), RTTMs: tlsRTT})
		}
		conn = tc
		out.tlsDays = info.Days
		out.steps = append(out.steps, tlsinfo.Step(info, tlsRTT))
	} else {
		c, err := d.DialContext(ctx, p.transport, dialAddr)
		if err != nil {
			return down(fmt.Sprintf("SIP %s unreachable — check firewall / allowlist", tr), probe.StepResult{Name: "Connect", Status: probe.StatusDown, Message: err.Error()})
		}
		conn = c
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()

	req := newRequest(p.uri, p.toHost, p.transport, conn.LocalAddr())
	optStart := time.Now()
	resp, err := transact(conn, p.transport == "udp", deadline, req)
	out.rtt = time.Since(optStart).Milliseconds()
	if err != nil {
		step := probe.StepResult{Name: "SIP OPTIONS", Status: probe.StatusDown, Message: probe.CleanText(err.Error(), maxTLSTextRunes), RTTMs: out.rtt}
		var nf *noFinalError
		switch {
		case errors.Is(err, errMalformed):
			step.Code = "MALFORMED"
			return down(fmt.Sprintf("%s sent a malformed SIP response", p.display), step)
		case errors.As(err, &nf):
			step.Code = "TIMEOUT"
		}
		return down(fmt.Sprintf("No SIP response on %s/%d (firewall may drop unknown IPs)", tr, p.port), step)
	}

	st, cov, note := grade(resp.code)
	msg := "SIP/2.0 " + resp.statusText()
	if resp.server != "" {
		msg += " · " + resp.server
	}
	msg += note
	out.steps = append(out.steps, probe.StepResult{Name: "SIP OPTIONS", Status: st, Code: strconv.Itoa(resp.code), Message: msg, RTTMs: out.rtt})
	out.cov = cov
	statuses := make([]probe.Status, len(out.steps))
	for i, s := range out.steps {
		statuses[i] = s.Status
	}
	out.status = probe.WorstStatus(statuses...)
	switch out.status {
	case probe.StatusDown:
		out.summary = fmt.Sprintf("%s answered %s (server error)", p.display, resp.statusText())
	case probe.StatusWarn:
		out.summary = fmt.Sprintf("%s responded %s (%d ms) with warnings — review checks below", p.display, resp.statusText(), out.rtt)
	default:
		out.summary = fmt.Sprintf("%s responded %s (%d ms)", p.display, resp.statusText(), out.rtt)
	}
	return out
}

// grade maps a final response code to status, coverage and a message note
// (spec "SIP behaviour" grading table).
func grade(code int) (probe.Status, probe.Coverage, string) {
	switch {
	case code >= 200 && code < 300:
		return probe.StatusHealthy, probe.CoverageFull, ""
	case code == 401 || code == 403 || code == 407:
		return probe.StatusHealthy, probe.CoverageReachability, " (host alive — auth/ACL active)"
	case code == 501 || (code >= 300 && code < 500) || code >= 600:
		return probe.StatusHealthy, probe.CoverageReachability, " (server alive and parsing SIP)"
	default:
		return probe.StatusDown, probe.CoverageReachability, " (server error)"
	}
}
