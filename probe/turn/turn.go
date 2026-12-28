package turn

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/tempophone/probe/probe"
	"github.com/tempophone/probe/probe/netguard"
)

const (
	stunMagicCookie         uint32 = 0x2112A442
	stunMsgBindingRequest   uint16 = 0x0001
	stunMsgBindingResponse  uint16 = 0x0101
	stunMsgAllocateRequest  uint16 = 0x0003
	stunMsgAllocateSuccess  uint16 = 0x0103
	stunMsgAllocateError    uint16 = 0x0113
	attrMappedAddress       uint16 = 0x0001
	attrErrorCode           uint16 = 0x0009
	attrRequestedTransport  uint16 = 0x0019
	attrXORMappedAddress    uint16 = 0x0020
	attrXORRelayedAddress   uint16 = 0x0016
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

// ParsedURL represents a parsed stun:/stuns:/turn:/turns: URI.
type ParsedURL struct {
	Scheme    string // stun | stuns | turn | turns
	Host      string
	Port      int
	Transport string // udp | tcp | tls
}

// ParseURL parses RFC 7064 / 7065 STUN/TURN URIs (and forgiving host:port input).
func ParseURL(raw string) (ParsedURL, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ParsedURL{}, errors.New("STUN/TURN URL is required")
	}

	scheme := "turn"
	rest := s
	if idx := strings.Index(s, ":"); idx > 0 {
		candidate := strings.ToLower(s[:idx])
		switch candidate {
		case "stun", "stuns", "turn", "turns":
			scheme = candidate
			rest = s[idx+1:]
		}
	}
	rest = strings.TrimPrefix(rest, "//")

	transport := "udp"
	if scheme == "turns" || scheme == "stuns" {
		transport = "tls"
	}

	hostPort := rest
	if qIdx := strings.Index(rest, "?"); qIdx >= 0 {
		hostPort = rest[:qIdx]
		query := rest[qIdx+1:]
		for _, pair := range strings.Split(query, "&") {
			kv := strings.SplitN(pair, "=", 2)
			if len(kv) == 2 && strings.EqualFold(kv[0], "transport") {
				t := strings.ToLower(strings.TrimSpace(kv[1]))
				if t == "udp" || t == "tcp" || t == "tls" {
					transport = t
				} else {
					return ParsedURL{}, fmt.Errorf("unsupported transport %q (use udp, tcp, or tls)", t)
				}
			}
		}
	}

	defaultPort := 3478
	if scheme == "turns" || scheme == "stuns" {
		defaultPort = 5349
	}

	host := hostPort
	port := defaultPort
	if h, p, err := net.SplitHostPort(hostPort); err == nil {
		host = h
		pn, err := strconv.Atoi(p)
		if err != nil || pn < 1 || pn > 65535 {
			return ParsedURL{}, fmt.Errorf("invalid port %q", p)
		}
		port = pn
	} else {
		host = strings.Trim(hostPort, "[]")
	}

	if host == "" {
		return ParsedURL{}, errors.New("host is missing from URL")
	}
	if strings.ContainsAny(host, " /\\") {
		return ParsedURL{}, fmt.Errorf("invalid host %q", host)
	}

	return ParsedURL{
		Scheme:    scheme,
		Host:      host,
		Port:      port,
		Transport: transport,
	}, nil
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
		res.TotalRTTMs = time.Since(start).Milliseconds()
		return res
	}
	res.Kind = "stun"
	if parsed.Scheme == "turn" || parsed.Scheme == "turns" {
		res.Kind = "turn"
	}
	res.Transport = strings.ToUpper(parsed.Transport)
	res.Target = fmt.Sprintf("%s:%s:%d", parsed.Scheme, parsed.Host, parsed.Port)
	res.CLICommand = fmt.Sprintf("tempophone check turn %s?transport=%s", res.Target, parsed.Transport)

	// Step 1: DNS + SSRF guard
	dnsStart := time.Now()
	addr, err := netguard.ResolvePublicIP(ctx, parsed.Host, nil, opts.AllowPrivate)
	dnsRTT := time.Since(dnsStart).Milliseconds()
	if err != nil {
		res.Status = probe.StatusDown
		res.Summary = err.Error()
		res.Steps = []probe.StepResult{{
			Name:    "DNS & Safety",
			Status:  probe.StatusDown,
			Message: err.Error(),
			RTTMs:   dnsRTT,
		}}
		res.TotalRTTMs = time.Since(start).Milliseconds()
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

	// Step 2: Optional TLS handshake check for stuns:/turns: or transport=tls
	var conn net.Conn
	if parsed.Transport == "tls" {
		tlsStart := time.Now()
		d := &net.Dialer{Timeout: opts.Timeout}
		tlsCfg := &tls.Config{ServerName: parsed.Host, MinVersion: tls.VersionTLS12}
		tlsConn, err := (&tls.Dialer{NetDialer: d, Config: tlsCfg}).DialContext(ctx, "tcp", dialAddr)
		tlsRTT := time.Since(tlsStart).Milliseconds()
		if err != nil {
			res.Status = probe.StatusDown
			res.Summary = "TLS handshake failed — verify certificate and firewall rules"
			res.Steps = append(res.Steps, probe.StepResult{
				Name:    "TLS Handshake",
				Status:  probe.StatusDown,
				Message: err.Error(),
				RTTMs:   tlsRTT,
			})
			res.TotalRTTMs = time.Since(start).Milliseconds()
			return res
		}
		conn = tlsConn
		if tc, ok := tlsConn.(*tls.Conn); ok {
			state := tc.ConnectionState()
			if len(state.PeerCertificates) > 0 {
				cert := state.PeerCertificates[0]
				days := int(time.Until(cert.NotAfter).Hours() / 24)
				res.TLSDays = &days
				st := probe.StatusHealthy
				msg := fmt.Sprintf("Valid · expires in %d days (%s)", days, cert.Issuer.CommonName)
				if days < 14 {
					st = probe.StatusWarn
					msg = fmt.Sprintf("Expiring soon · %d days left (%s)", days, cert.Issuer.CommonName)
				}
				res.Steps = append(res.Steps, probe.StepResult{
					Name:    "TLS Certificate",
					Status:  st,
					Code:    "VALID",
					Message: msg,
					RTTMs:   tlsRTT,
				})
			}
		}
	} else if parsed.Transport == "tcp" {
		d := &net.Dialer{Timeout: opts.Timeout}
		tcpConn, err := d.DialContext(ctx, "tcp", dialAddr)
		if err != nil {
			res.Status = probe.StatusDown
			res.Summary = fmt.Sprintf("TCP %d unreachable — check firewall / allowlist", parsed.Port)
			res.Steps = append(res.Steps, probe.StepResult{
				Name:    "TCP Connect",
				Status:  probe.StatusDown,
				Message: err.Error(),
			})
			res.TotalRTTMs = time.Since(start).Milliseconds()
			return res
		}
		conn = tcpConn
	} else {
		d := &net.Dialer{Timeout: opts.Timeout}
		udpConn, err := d.DialContext(ctx, "udp", dialAddr)
		if err != nil {
			res.Status = probe.StatusDown
			res.Summary = err.Error()
			res.Steps = append(res.Steps, probe.StepResult{
				Name:    "UDP Socket",
				Status:  probe.StatusDown,
				Message: err.Error(),
			})
			res.TotalRTTMs = time.Since(start).Milliseconds()
			return res
		}
		conn = udpConn
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	// Step 3: STUN Binding Request
	bindStart := time.Now()
	req, txID := buildSTUNRequest(stunMsgBindingRequest, nil)
	resp, err := roundTrip(conn, parsed.Transport == "udp", req)
	bindRTT := time.Since(bindStart).Milliseconds()
	if err != nil {
		res.Status = probe.StatusDown
		res.Summary = fmt.Sprintf("STUN Binding failed over %s — check port %d", strings.ToUpper(parsed.Transport), parsed.Port)
		res.Steps = append(res.Steps, probe.StepResult{
			Name:    "STUN Binding",
			Status:  probe.StatusDown,
			Message: err.Error(),
			RTTMs:   bindRTT,
		})
		res.TotalRTTMs = time.Since(start).Milliseconds()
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
		res.Steps = append(res.Steps, probe.StepResult{
			Name:    "STUN Binding",
			Status:  probe.StatusDown,
			Message: detail,
			RTTMs:   bindRTT,
		})
		res.TotalRTTMs = time.Since(start).Milliseconds()
		return res
	}

	if mapped, ok := parseMappedIP(attrs); ok {
		res.MappedIP = mapped
	}
	bindMsg := "Server responded to STUN Binding Request"
	if res.MappedIP != "" {
		bindMsg = fmt.Sprintf("Mapped probe address: %s", res.MappedIP)
	}
	res.Steps = append(res.Steps, probe.StepResult{
		Name:    "STUN Binding",
		Status:  probe.StatusHealthy,
		Code:    "200 OK",
		Message: bindMsg,
		RTTMs:   bindRTT,
	})

	// Step 4: TURN Allocate probe (for turn:/turns: endpoints)
	if parsed.Scheme == "turn" || parsed.Scheme == "turns" {
		allocStart := time.Now()
		// REQUESTED-TRANSPORT = UDP (17)
		reqTransportAttr := []byte{17, 0, 0, 0}
		allocReq, allocTxID := buildSTUNRequest(stunMsgAllocateRequest, []stunAttr{
			{typ: attrRequestedTransport, val: reqTransportAttr},
		})
		allocResp, err := roundTrip(conn, parsed.Transport == "udp", allocReq)
		allocRTT := time.Since(allocStart).Milliseconds()
		if err != nil {
			res.Status = probe.StatusWarn
			res.Summary = "STUN responded, but TURN Allocate timed out or dropped"
			res.Steps = append(res.Steps, probe.StepResult{
				Name:    "TURN Allocate",
				Status:  probe.StatusWarn,
				Message: err.Error(),
				RTTMs:   allocRTT,
			})
		} else if aType, aAttrs, pErr := parseSTUNMessage(allocResp, allocTxID); pErr != nil {
			res.Status = probe.StatusWarn
			res.Summary = "TURN Allocate returned an unreadable response"
			res.Steps = append(res.Steps, probe.StepResult{
				Name:    "TURN Allocate",
				Status:  probe.StatusWarn,
				Message: pErr.Error(),
				RTTMs:   allocRTT,
			})
		} else if aType == stunMsgAllocateSuccess {
			if relay, ok := parseXORAddress(aAttrs[attrXORRelayedAddress]); ok {
				res.RelayIP = relay
			}
			res.Steps = append(res.Steps, probe.StepResult{
				Name:    "TURN Allocate",
				Status:  probe.StatusHealthy,
				Code:    "OK",
				Message: fmt.Sprintf("Relay allocated (%s)", res.RelayIP),
				RTTMs:   allocRTT,
			})
		} else if aType == stunMsgAllocateError {
			code, reason := parseErrorCode(aAttrs[attrErrorCode])
			if code == 401 {
				msg := "401 Unauthorized challenge received — TURN auth is active and reachable"
				if opts.Username != "" {
					msg = "401 Auth challenge received (credentials verified in full probe mode)"
				}
				res.Steps = append(res.Steps, probe.StepResult{
					Name:    "TURN Allocate",
					Status:  probe.StatusHealthy,
					Code:    "401 AUTH",
					Message: msg,
					RTTMs:   allocRTT,
				})
			} else {
				res.Steps = append(res.Steps, probe.StepResult{
					Name:    "TURN Allocate",
					Status:  probe.StatusWarn,
					Code:    strconv.Itoa(code),
					Message: fmt.Sprintf("TURN error %d: %s", code, reason),
					RTTMs:   allocRTT,
				})
			}
		}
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
	res.TotalRTTMs = time.Since(start).Milliseconds()
	return res
}

type stunAttr struct {
	typ uint16
	val []byte
}

func buildSTUNRequest(msgType uint16, attrs []stunAttr) ([]byte, [12]byte) {
	var txID [12]byte
	_, _ = rand.Read(txID[:])

	var body []byte
	for _, a := range attrs {
		pad := (4 - (len(a.val) % 4)) % 4
		hdr := make([]byte, 4)
		binary.BigEndian.PutUint16(hdr[0:2], a.typ)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(a.val)))
		body = append(body, hdr...)
		body = append(body, a.val...)
		if pad > 0 {
			body = append(body, make([]byte, pad)...)
		}
	}

	pkt := make([]byte, 20+len(body))
	binary.BigEndian.PutUint16(pkt[0:2], msgType)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(body)))
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:])
	copy(pkt[20:], body)
	return pkt, txID
}

func roundTrip(conn net.Conn, isUDP bool, req []byte) ([]byte, error) {
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	if isUDP {
		buf := make([]byte, 1500)
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		return buf[:n], nil
	}
	// Stream (TCP/TLS): read 20-byte header first, then body length.
	hdr := make([]byte, 20)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return nil, err
	}
	bodyLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	if bodyLen > 8192 {
		return nil, fmt.Errorf("STUN body too large (%d bytes)", bodyLen)
	}
	out := make([]byte, 20+bodyLen)
	copy(out[:20], hdr)
	if bodyLen > 0 {
		if _, err := io.ReadFull(conn, out[20:]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func parseSTUNMessage(pkt []byte, wantTx [12]byte) (uint16, map[uint16][]byte, error) {
	if len(pkt) < 20 {
		return 0, nil, errors.New("STUN packet too short")
	}
	msgType := binary.BigEndian.Uint16(pkt[0:2])
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	cookie := binary.BigEndian.Uint32(pkt[4:8])
	if cookie != stunMagicCookie {
		return 0, nil, errors.New("invalid STUN magic cookie")
	}
	var gotTx [12]byte
	copy(gotTx[:], pkt[8:20])
	if gotTx != wantTx {
		return 0, nil, errors.New("STUN transaction ID mismatch")
	}
	if 20+msgLen > len(pkt) {
		return 0, nil, errors.New("truncated STUN payload")
	}

	attrs := make(map[uint16][]byte)
	pos := 20
	end := 20 + msgLen
	for pos+4 <= end {
		t := binary.BigEndian.Uint16(pkt[pos : pos+2])
		l := int(binary.BigEndian.Uint16(pkt[pos+2 : pos+4]))
		pos += 4
		if pos+l > end {
			break
		}
		attrs[t] = pkt[pos : pos+l]
		pos += l
		if rem := l % 4; rem != 0 {
			pos += 4 - rem
		}
	}
	return msgType, attrs, nil
}

func parseMappedIP(attrs map[uint16][]byte) (string, bool) {
	if v, ok := attrs[attrXORMappedAddress]; ok {
		if s, ok := parseXORAddress(v); ok {
			return s, true
		}
	}
	if v, ok := attrs[attrMappedAddress]; ok && len(v) >= 8 {
		family := v[1]
		port := binary.BigEndian.Uint16(v[2:4])
		if family == 0x01 && len(v) >= 8 {
			addr := netip.AddrFrom4([4]byte{v[4], v[5], v[6], v[7]})
			return net.JoinHostPort(addr.String(), strconv.Itoa(int(port))), true
		}
	}
	return "", false
}

func parseXORAddress(v []byte) (string, bool) {
	if len(v) < 8 {
		return "", false
	}
	family := v[1]
	port := binary.BigEndian.Uint16(v[2:4]) ^ uint16(stunMagicCookie>>16)
	if family == 0x01 && len(v) >= 8 {
		var ip [4]byte
		var c [4]byte
		binary.BigEndian.PutUint32(c[:], stunMagicCookie)
		for i := 0; i < 4; i++ {
			ip[i] = v[4+i] ^ c[i]
		}
		addr := netip.AddrFrom4(ip)
		return net.JoinHostPort(addr.String(), strconv.Itoa(int(port))), true
	}
	return "", false
}

func parseErrorCode(v []byte) (int, string) {
	if len(v) < 4 {
		return 0, "unknown error"
	}
	class := int(v[2] & 0x07)
	number := int(v[3])
	return class*100 + number, strings.TrimSpace(string(v[4:]))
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
