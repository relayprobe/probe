package turn

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/relayprobe/probe/probe"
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
}

// Check runs a live STUN Binding check and, for turn:/turns: URLs, a lightweight
// TURN Allocate probe (using zero stored credentials on public checks).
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
	res.Kind = "stun"
	if parsed.Scheme == "turn" || parsed.Scheme == "turns" {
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
	addr, err := netguard.ResolvePublicIP(ctx, parsed.Host, nil, opts.AllowPrivate)
	dnsRTT := time.Since(dnsStart).Milliseconds()
	if err != nil {
		res.Status = probe.StatusDown
		res.Summary = err.Error()
		res.Steps = []probe.StepResult{{Name: "DNS & Safety", Status: probe.StatusDown, Message: err.Error(), RTTMs: dnsRTT}}
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}
	res.ResolvedIP = addr.String()
	res.Steps = append(res.Steps, probe.StepResult{
		Name:    "DNS Resolution",
		Status:  probe.StatusHealthy,
		Code:    "OK",
		Message: fmt.Sprintf("Resolved to %s", addr.String()),
		RTTMs:   dnsRTT,
	})

	dialAddr := net.JoinHostPort(addr.String(), strconv.Itoa(parsed.Port))
	conn, tlsStep, tlsDays, err := dialTransport(ctx, parsed, dialAddr, opts.Timeout)
	if err != nil {
		res.Status = probe.StatusDown
		res.Summary = fmt.Sprintf("%s %d unreachable — check certificate, firewall, or allowlist", strings.ToUpper(parsed.Transport), parsed.Port)
		if tlsStep != nil {
			res.Steps = append(res.Steps, *tlsStep)
		} else {
			res.Steps = append(res.Steps, probe.StepResult{Name: "Connect", Status: probe.StatusDown, Message: err.Error()})
		}
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}
	defer conn.Close()
	if tlsStep != nil {
		res.Steps = append(res.Steps, *tlsStep)
		res.TLSDays = tlsDays
	}
	deadline, hasDeadline := ctx.Deadline()
	if hasDeadline {
		_ = conn.SetDeadline(deadline)
	}

	// Step 3: STUN Binding Request
	bindStart := time.Now()
	tx := &txn{conn: conn, udp: parsed.Transport == "udp", deadline: deadline}
	req, txID := buildRequest(stunMsgBindingRequest, nil, nil)
	msgType, attrs, err := tx.do(req, txID)
	bindRTT := time.Since(bindStart).Milliseconds()
	if err != nil {
		res.Status = probe.StatusDown
		res.Summary = fmt.Sprintf("STUN Binding failed over %s — check port %d", strings.ToUpper(parsed.Transport), parsed.Port)
		res.Steps = append(res.Steps, probe.StepResult{Name: "STUN Binding", Status: probe.StatusDown, Message: err.Error(), RTTMs: bindRTT})
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}
	if msgType != stunMsgBindingResponse {
		res.Status = probe.StatusDown
		res.Summary = "Invalid STUN response from target"
		res.Steps = append(res.Steps, probe.StepResult{Name: "STUN Binding", Status: probe.StatusDown, Message: "unexpected STUN response", RTTMs: bindRTT})
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}

	if mapped, ok := parseMappedIP(attrs, txID); ok {
		res.MappedIP = mapped
	}
	bindMsg := "Server responded to STUN Binding Request"
	if res.MappedIP != "" {
		bindMsg = fmt.Sprintf("Mapped probe address: %s", res.MappedIP)
	}
	res.TotalRTTMs = bindRTT
	res.Steps = append(res.Steps, probe.StepResult{Name: "STUN Binding", Status: probe.StatusHealthy, Code: "200 OK", Message: bindMsg, RTTMs: bindRTT})

	// Step 4: TURN Allocate (for turn:/turns: endpoints), then release.
	var redirect string
	if parsed.Scheme == "turn" || parsed.Scheme == "turns" {
		steps, cov, relay, note := runAllocation(ctx, tx, addr, parsed, opts)
		res.Steps = append(res.Steps, steps...)
		res.Coverage = cov
		res.RelayIP = relay
		redirect = note
	} else {
		res.Coverage = probe.CoverageFull
	}

	res.Status = overallStatus(res.Steps)
	switch res.Status {
	case probe.StatusHealthy:
		res.Summary = fmt.Sprintf("%s reachable via %s (%d ms)", res.Target, res.Transport, time.Since(start).Milliseconds())
	case probe.StatusWarn:
		res.Summary = fmt.Sprintf("%s reachable with warnings — review checks below", res.Target)
	default:
		res.Summary = fmt.Sprintf("%s unreachable via %s", res.Target, res.Transport)
	}
	if redirect != "" {
		res.Summary += " (" + redirect + ")"
	}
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
		tlsCfg := &tls.Config{ServerName: parsed.Host, MinVersion: tls.VersionTLS12, RootCAs: tlsRootCAs}
		tlsConn, err := (&tls.Dialer{NetDialer: d, Config: tlsCfg}).DialContext(ctx, "tcp", dialAddr)
		tlsRTT := time.Since(tlsStart).Milliseconds()
		if err != nil {
			step := &probe.StepResult{Name: "TLS Handshake", Status: probe.StatusDown, Message: probe.CleanText(err.Error(), maxTLSTextRunes), RTTMs: tlsRTT}
			return nil, step, nil, err
		}
		var step *probe.StepResult
		var daysPtr *int
		if tc, ok := tlsConn.(*tls.Conn); ok {
			state := tc.ConnectionState()
			if len(state.PeerCertificates) > 0 {
				cert := state.PeerCertificates[0]
				days := int(time.Until(cert.NotAfter).Hours() / 24)
				issuer := probe.CleanText(cert.Issuer.CommonName, 64)
				daysPtr = &days
				st := probe.StatusHealthy
				msg := fmt.Sprintf("Valid · expires in %d days (%s)", days, issuer)
				if days < 14 {
					st = probe.StatusWarn
					msg = fmt.Sprintf("Expiring soon · %d days left (%s)", days, issuer)
				}
				step = &probe.StepResult{Name: "TLS Certificate", Status: st, Code: "VALID", Message: msg, RTTMs: tlsRTT}
			}
		}
		return tlsConn, step, daysPtr, nil
	}
	conn, err := d.DialContext(ctx, parsed.Transport, dialAddr)
	return conn, nil, nil, err
}

// runAllocation runs allocate on tx, follows one 300 Try Alternate on a new
// connection, and releases any allocation obtained. note is "redirected to X"
// when a redirect was followed.
func runAllocation(ctx context.Context, tx *txn, target netip.Addr, parsed ParsedURL, opts Options) (steps []probe.StepResult, cov probe.Coverage, relayIP, note string) {
	var c *creds
	if opts.Username != "" || opts.Credential != "" {
		c = &creds{username: opts.Username, password: opts.Credential}
	}
	alloc, step, cov, alt := allocate(tx, addrFamily(target), c)
	steps = append(steps, step)
	if alt != nil {
		note = "redirected to " + alt.String()
		altTx, altSteps := dialAlternate(ctx, parsed, target, *alt, opts)
		steps = append(steps, altSteps...)
		if altTx == nil {
			return steps, probe.CoverageReachability, "", note
		}
		defer altTx.conn.Close()
		tx = altTx
		var again *netip.AddrPort
		alloc, step, cov, again = allocate(tx, addrFamily(alt.Addr()), c)
		if again != nil {
			step.Status = probe.StatusDown
			step.Message = fmt.Sprintf("alternate server redirected again (to %s); only one redirect is followed", again)
		}
		steps = append(steps, step)
	}
	// TODO(v0.4.0 Task 4): run the relay round-trip on alloc before releasing.
	if alloc != nil {
		if alloc.relayed.IsValid() {
			relayIP = alloc.relayed.String()
		}
		steps = append(steps, release(tx, alloc))
	}
	return steps, cov, relayIP, note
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
