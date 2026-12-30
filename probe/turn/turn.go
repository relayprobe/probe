package turn

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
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
	req, txID := buildSTUNRequest(stunMsgBindingRequest, nil)
	resp, err := roundTrip(conn, parsed.Transport == "udp", req, deadline)
	bindRTT := time.Since(bindStart).Milliseconds()
	if err != nil {
		res.Status = probe.StatusDown
		res.Summary = fmt.Sprintf("STUN Binding failed over %s — check port %d", strings.ToUpper(parsed.Transport), parsed.Port)
		res.Steps = append(res.Steps, probe.StepResult{Name: "STUN Binding", Status: probe.StatusDown, Message: err.Error(), RTTMs: bindRTT})
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}
	msgType, attrs, err := parseSTUNMessage(resp, txID)
	if err != nil || msgType != stunMsgBindingResponse {
		detail := "unexpected STUN response"
		if err != nil {
			detail = err.Error()
		}
		res.Status = probe.StatusDown
		res.Summary = "Invalid STUN response from target"
		res.Steps = append(res.Steps, probe.StepResult{Name: "STUN Binding", Status: probe.StatusDown, Message: detail, RTTMs: bindRTT})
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

	// Step 4: TURN Allocate probe (for turn:/turns: endpoints)
	if parsed.Scheme == "turn" || parsed.Scheme == "turns" {
		step, relay := probeTURNAllocate(conn, parsed.Transport == "udp", opts.Username, opts.Credential, deadline)
		if relay != "" {
			res.RelayIP = relay
		}
		res.Steps = append(res.Steps, step)
		if relay != "" {
			res.Coverage = probe.CoverageAllocation
		}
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
	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

func dialTransport(ctx context.Context, parsed ParsedURL, dialAddr string, timeout time.Duration) (net.Conn, *probe.StepResult, *int, error) {
	d := &net.Dialer{Timeout: timeout}
	if parsed.Transport == "tls" {
		tlsStart := time.Now()
		tlsCfg := &tls.Config{ServerName: parsed.Host, MinVersion: tls.VersionTLS12}
		tlsConn, err := (&tls.Dialer{NetDialer: d, Config: tlsCfg}).DialContext(ctx, "tcp", dialAddr)
		tlsRTT := time.Since(tlsStart).Milliseconds()
		if err != nil {
			step := &probe.StepResult{Name: "TLS Handshake", Status: probe.StatusDown, Message: err.Error(), RTTMs: tlsRTT}
			return nil, step, nil, err
		}
		var step *probe.StepResult
		var daysPtr *int
		if tc, ok := tlsConn.(*tls.Conn); ok {
			state := tc.ConnectionState()
			if len(state.PeerCertificates) > 0 {
				cert := state.PeerCertificates[0]
				days := int(time.Until(cert.NotAfter).Hours() / 24)
				daysPtr = &days
				st := probe.StatusHealthy
				msg := fmt.Sprintf("Valid · expires in %d days (%s)", days, cert.Issuer.CommonName)
				if days < 14 {
					st = probe.StatusWarn
					msg = fmt.Sprintf("Expiring soon · %d days left (%s)", days, cert.Issuer.CommonName)
				}
				step = &probe.StepResult{Name: "TLS Certificate", Status: st, Code: "VALID", Message: msg, RTTMs: tlsRTT}
			}
		}
		return tlsConn, step, daysPtr, nil
	}
	conn, err := d.DialContext(ctx, parsed.Transport, dialAddr)
	return conn, nil, nil, err
}

func probeTURNAllocate(conn net.Conn, isUDP bool, username, credential string, deadline time.Time) (probe.StepResult, string) {
	allocStart := time.Now()
	allocReq, allocTxID := buildSTUNRequest(stunMsgAllocateRequest, []stunAttr{
		{typ: attrRequestedTransport, val: []byte{17, 0, 0, 0}},
	})
	allocResp, err := roundTrip(conn, isUDP, allocReq, deadline)
	allocRTT := time.Since(allocStart).Milliseconds()
	if err != nil {
		return probe.StepResult{Name: "TURN Allocate", Status: probe.StatusWarn, Message: err.Error(), RTTMs: allocRTT}, ""
	}
	aType, aAttrs, pErr := parseSTUNMessage(allocResp, allocTxID)
	if pErr != nil {
		return probe.StepResult{Name: "TURN Allocate", Status: probe.StatusWarn, Message: pErr.Error(), RTTMs: allocRTT}, ""
	}
	if aType == stunMsgAllocateSuccess {
		relay, _ := parseXORAddress(aAttrs[attrXORRelayedAddress], allocTxID)
		return probe.StepResult{Name: "TURN Allocate", Status: probe.StatusHealthy, Code: "OK", Message: fmt.Sprintf("Relay allocated (%s)", relay), RTTMs: allocRTT}, relay
	}
	if aType == stunMsgAllocateError {
		code, reason := parseErrorCode(aAttrs[attrErrorCode])
		if code == 401 {
			if username == "" && credential == "" {
				return probe.StepResult{
					Name:    "TURN Allocate",
					Status:  probe.StatusHealthy,
					Code:    "401 AUTH",
					Message: "401 Unauthorized challenge received — TURN auth is active and reachable",
					RTTMs:   allocRTT,
				}, ""
			}
			// Perform RFC 5766 authenticated Allocate retry with REALM + NONCE + HMAC-SHA1.
			realm := string(aAttrs[attrRealm])
			nonce := string(aAttrs[attrNonce])
			if realm == "" || nonce == "" {
				return probe.StepResult{
					Name:    "TURN Allocate",
					Status:  probe.StatusWarn,
					Code:    "401 AUTH",
					Message: "401 challenge missing REALM/NONCE — cannot complete credential check",
					RTTMs:   allocRTT,
				}, ""
			}
			authReq, authTxID := buildAuthenticatedTURNAllocate(username, credential, realm, nonce)
			authResp, err := roundTrip(conn, isUDP, authReq, deadline)
			totalRTT := time.Since(allocStart).Milliseconds()
			if err != nil {
				return probe.StepResult{Name: "TURN Allocate", Status: probe.StatusDown, Message: err.Error(), RTTMs: totalRTT}, ""
			}
			rType, rAttrs, rErr := parseSTUNMessage(authResp, authTxID)
			if rErr != nil {
				return probe.StepResult{Name: "TURN Allocate", Status: probe.StatusDown, Message: rErr.Error(), RTTMs: totalRTT}, ""
			}
			if rType == stunMsgAllocateSuccess {
				relay, _ := parseXORAddress(rAttrs[attrXORRelayedAddress], authTxID)
				return probe.StepResult{
					Name:    "TURN Allocate",
					Status:  probe.StatusHealthy,
					Code:    "OK",
					Message: fmt.Sprintf("Authenticated relay allocated (%s)", relay),
					RTTMs:   totalRTT,
				}, relay
			}
			rCode, rReason := parseErrorCode(rAttrs[attrErrorCode])
			return probe.StepResult{
				Name:    "TURN Allocate",
				Status:  probe.StatusDown,
				Code:    strconv.Itoa(rCode),
				Message: fmt.Sprintf("TURN auth failed (%d: %s)", rCode, rReason),
				RTTMs:   totalRTT,
			}, ""
		}
		return probe.StepResult{Name: "TURN Allocate", Status: probe.StatusWarn, Code: strconv.Itoa(code), Message: fmt.Sprintf("TURN error %d: %s", code, reason), RTTMs: allocRTT}, ""
	}
	return probe.StepResult{Name: "TURN Allocate", Status: probe.StatusWarn, Message: "unexpected TURN response", RTTMs: allocRTT}, ""
}

func overallStatus(steps []probe.StepResult) probe.Status {
	hasWarn := false
	for _, s := range steps {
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
