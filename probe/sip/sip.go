package sip

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/relayprobe/probe/probe"
	"github.com/relayprobe/probe/probe/netguard"
)

// Options configures a lightweight RFC 3261 SIP OPTIONS probe.
type Options struct {
	Host         string
	Port         int
	Transport    string // udp | tcp | tls
	Timeout      time.Duration
	AllowPrivate bool
	Region       string
	ProbeIP      string
}

// Check executes a single SIP OPTIONS ping (secondary tab / v0.2 preview).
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
	if transport != "udp" && transport != "tcp" && transport != "tls" {
		return probe.CheckResult{
			Kind:       "sip",
			Target:     opts.Host,
			Transport:  strings.ToUpper(transport),
			Status:     probe.StatusDown,
			Summary:    "Unsupported SIP transport (use udp, tcp, or tls)",
			CheckedAt:  start.UTC(),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	host := strings.TrimSpace(strings.Trim(opts.Host, "[]"))
	port := opts.Port
	if h, p, err := net.SplitHostPort(host); err == nil {
		host = h
		pn, err := strconv.Atoi(p)
		if err != nil || pn < 1 || pn > 65535 {
			return probe.CheckResult{
				Kind:       "sip",
				Target:     opts.Host,
				Transport:  strings.ToUpper(transport),
				Status:     probe.StatusDown,
				Summary:    fmt.Sprintf("Invalid SIP port %q", p),
				CheckedAt:  start.UTC(),
				DurationMs: time.Since(start).Milliseconds(),
			}
		}
		port = pn
	}
	if host == "" || strings.ContainsAny(host, "\r\n \t@<>") {
		return probe.CheckResult{
			Kind:       "sip",
			Target:     opts.Host,
			Transport:  strings.ToUpper(transport),
			Status:     probe.StatusDown,
			Summary:    "Invalid SIP hostname",
			CheckedAt:  start.UTC(),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}
	if port <= 0 {
		if transport == "tls" {
			port = 5061
		} else {
			port = 5060
		}
	}

	target := net.JoinHostPort(host, strconv.Itoa(port))
	res := probe.CheckResult{
		Kind:       "sip",
		Target:     target,
		Transport:  strings.ToUpper(transport),
		Coverage:   probe.CoverageReachability,
		Region:     opts.Region,
		ProbeIP:    opts.ProbeIP,
		CheckedAt:  start.UTC(),
		CLICommand: fmt.Sprintf("relayprobe sip %s --transport %s", target, transport),
	}

	dnsStart := time.Now()
	addr, err := netguard.ResolvePublicIP(ctx, host, nil, opts.AllowPrivate)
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

	dialAddr := net.JoinHostPort(addr.String(), strconv.Itoa(port))
	var conn net.Conn
	if transport == "tls" {
		tlsStart := time.Now()
		d := &net.Dialer{Timeout: opts.Timeout}
		tlsCfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
		tc, err := (&tls.Dialer{NetDialer: d, Config: tlsCfg}).DialContext(ctx, "tcp", dialAddr)
		tlsRTT := time.Since(tlsStart).Milliseconds()
		if err != nil {
			res.Status = probe.StatusDown
			res.Summary = "SIP TLS handshake failed — check certificate and port 5061"
			res.Steps = append(res.Steps, probe.StepResult{Name: "TLS Handshake", Status: probe.StatusDown, Message: err.Error(), RTTMs: tlsRTT})
			res.DurationMs = time.Since(start).Milliseconds()
			return res
		}
		conn = tc
		if tlsConn, ok := tc.(*tls.Conn); ok {
			state := tlsConn.ConnectionState()
			if len(state.PeerCertificates) > 0 {
				cert := state.PeerCertificates[0]
				days := int(time.Until(cert.NotAfter).Hours() / 24)
				res.TLSDays = &days
				st := probe.StatusHealthy
				if days < 14 {
					st = probe.StatusWarn
				}
				res.Steps = append(res.Steps, probe.StepResult{
					Name:    "TLS Certificate",
					Status:  st,
					Code:    "VALID",
					Message: fmt.Sprintf("Expires in %d days (%s)", days, cert.Issuer.CommonName),
					RTTMs:   tlsRTT,
				})
			}
		}
	} else {
		d := &net.Dialer{Timeout: opts.Timeout}
		c, err := d.DialContext(ctx, transport, dialAddr)
		if err != nil {
			res.Status = probe.StatusDown
			res.Summary = fmt.Sprintf("SIP %s unreachable — check firewall / allowlist", strings.ToUpper(transport))
			res.Steps = append(res.Steps, probe.StepResult{Name: "Connect", Status: probe.StatusDown, Message: err.Error()})
			res.DurationMs = time.Since(start).Milliseconds()
			return res
		}
		conn = c
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	req := buildOptionsRequest(host, port, transport)
	optStart := time.Now()
	if _, err := conn.Write([]byte(req)); err != nil {
		res.Status = probe.StatusDown
		res.Summary = "Failed to send SIP OPTIONS"
		res.Steps = append(res.Steps, probe.StepResult{Name: "SIP OPTIONS", Status: probe.StatusDown, Message: err.Error()})
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}

	statusLine, serverHeader, err := readSIPResponse(conn, transport == "udp")
	optRTT := time.Since(optStart).Milliseconds()
	if err != nil {
		res.Status = probe.StatusDown
		res.Summary = fmt.Sprintf("No SIP response on %s/%d (firewall may drop unknown IPs)", strings.ToUpper(transport), port)
		res.Steps = append(res.Steps, probe.StepResult{Name: "SIP OPTIONS", Status: probe.StatusDown, Message: err.Error(), RTTMs: optRTT})
		res.DurationMs = time.Since(start).Milliseconds()
		return res
	}

	res.TotalRTTMs = optRTT
	code := parseStatusCode(statusLine)
	st := probe.StatusHealthy
	msg := statusLine
	if serverHeader != "" {
		msg = fmt.Sprintf("%s · %s", statusLine, serverHeader)
	}
	if code == 401 || code == 403 || code == 404 || code == 405 {
		st = probe.StatusWarn
		msg += " (host alive — auth/ACL active)"
	} else if code >= 500 || code == 0 {
		st = probe.StatusDown
	}
	res.Steps = append(res.Steps, probe.StepResult{
		Name:    "SIP OPTIONS",
		Status:  st,
		Code:    strconv.Itoa(code),
		Message: msg,
		RTTMs:   optRTT,
	})

	if code >= 200 && code < 300 {
		res.Coverage = probe.CoverageFull
	}
	res.Status = st
	for _, s := range res.Steps {
		if s.Status == probe.StatusWarn && res.Status == probe.StatusHealthy {
			res.Status = probe.StatusWarn
		}
	}
	res.Summary = fmt.Sprintf("%s responded %s (%d ms)", target, statusLine, optRTT)
	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func buildOptionsRequest(host string, port int, transport string) string {
	branch := "z9hG4bK-" + randomHex(8)
	callID := randomHex(12) + "@probe.relayprobe.net"
	tag := randomHex(6)
	tr := strings.ToUpper(transport)
	return fmt.Sprintf(
		"OPTIONS sip:%s:%d SIP/2.0\r\n"+
			"Via: SIP/2.0/%s probe.relayprobe.net:5060;branch=%s;rport\r\n"+
			"Max-Forwards: 70\r\n"+
			"To: <sip:%s>\r\n"+
			"From: <sip:probe@probe.relayprobe.net>;tag=%s\r\n"+
			"Call-ID: %s\r\n"+
			"CSeq: 1 OPTIONS\r\n"+
			"User-Agent: RelayProbe/0.3 (+https://relayprobe.com/probes)\r\n"+
			"Accept: application/sdp\r\n"+
			"Content-Length: 0\r\n\r\n",
		host, port, tr, branch, host, tag, callID,
	)
}

func readSIPResponse(conn net.Conn, isUDP bool) (statusLine, server string, err error) {
	if isUDP {
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return "", "", err
		}
		lines := strings.Split(string(buf[:n]), "\r\n")
		if len(lines) == 0 {
			return "", "", fmt.Errorf("empty SIP response")
		}
		statusLine = strings.TrimSpace(lines[0])
		for _, l := range lines[1:] {
			lower := strings.ToLower(l)
			if strings.HasPrefix(lower, "server:") || strings.HasPrefix(lower, "user-agent:") {
				server = strings.TrimSpace(l[strings.Index(l, ":")+1:])
				break
			}
		}
		return statusLine, server, nil
	}

	br := bufio.NewReaderSize(conn, 16*1024)
	first, err := br.ReadString('\n')
	if err != nil {
		return "", "", err
	}
	statusLine = strings.TrimSpace(first)
	totalBytes := len(first)
	for totalBytes < 16*1024 {
		line, err := br.ReadString('\n')
		if err != nil {
			break
		}
		totalBytes += len(line)
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			break
		}
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "server:") || strings.HasPrefix(lower, "user-agent:") {
			server = strings.TrimSpace(trimmed[strings.Index(trimmed, ":")+1:])
		}
	}
	return statusLine, server, nil
}

func parseStatusCode(statusLine string) int {
	parts := strings.Fields(statusLine)
	if len(parts) < 2 {
		return 0
	}
	c, _ := strconv.Atoi(parts[1])
	return c
}
