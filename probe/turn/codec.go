package turn

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	stunMagicCookie        uint32 = 0x2112A442
	stunMsgBindingRequest  uint16 = 0x0001
	stunMsgBindingResponse uint16 = 0x0101
	stunMsgAllocateRequest uint16 = 0x0003
	stunMsgAllocateSuccess uint16 = 0x0103
	stunMsgAllocateError   uint16 = 0x0113
	attrMappedAddress      uint16 = 0x0001
	attrUsername           uint16 = 0x0006
	attrMessageIntegrity   uint16 = 0x0008
	attrErrorCode          uint16 = 0x0009
	attrRealm              uint16 = 0x0014
	attrNonce              uint16 = 0x0015
	attrRequestedTransport uint16 = 0x0019
	attrXORMappedAddress   uint16 = 0x0020
	attrXORRelayedAddress  uint16 = 0x0016
)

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

	var host string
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
	if strings.ContainsAny(host, "\r\n \t@<>/\\") {
		return ParsedURL{}, fmt.Errorf("invalid host %q", host)
	}

	return ParsedURL{
		Scheme:    scheme,
		Host:      host,
		Port:      port,
		Transport: transport,
	}, nil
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

// buildAuthenticatedTURNAllocate builds an RFC 5766 Allocate request signed
// with long-term credential HMAC-SHA1 MESSAGE-INTEGRITY (key = MD5(user:realm:pass)).
func buildAuthenticatedTURNAllocate(username, password, realm, nonce string) ([]byte, [12]byte) {
	attrs := []stunAttr{
		{typ: attrRequestedTransport, val: []byte{17, 0, 0, 0}},
		{typ: attrUsername, val: []byte(username)},
		{typ: attrRealm, val: []byte(realm)},
		{typ: attrNonce, val: []byte(nonce)},
	}
	base, txID := buildSTUNRequest(stunMsgAllocateRequest, attrs)

	// Per RFC 5389 §15.4, length header covers up to and including MESSAGE-INTEGRITY (24 bytes).
	lenWithMI := uint16(len(base) - 20 + 24)
	signed := make([]byte, len(base))
	copy(signed, base)
	binary.BigEndian.PutUint16(signed[2:4], lenWithMI)

	key := md5.Sum([]byte(username + ":" + realm + ":" + password))
	mac := hmac.New(sha1.New, key[:])
	mac.Write(signed)
	sum := mac.Sum(nil)

	mi := make([]byte, 24)
	binary.BigEndian.PutUint16(mi[0:2], attrMessageIntegrity)
	binary.BigEndian.PutUint16(mi[2:4], 20)
	copy(mi[4:24], sum)
	return append(signed, mi...), txID
}

func roundTrip(conn net.Conn, isUDP bool, req []byte, deadline time.Time) ([]byte, error) {
	if isUDP {
		// RFC 8489 lightweight retransmission: up to 3 attempts within context/conn deadline.
		buf := make([]byte, 1500)
		var lastErr error
		backoff := 400 * time.Millisecond
		for attempt := 0; attempt < 3; attempt++ {
			if !deadline.IsZero() && !time.Now().Before(deadline) {
				if lastErr != nil {
					return nil, lastErr
				}
				return nil, fmt.Errorf("i/o timeout")
			}
			if _, err := conn.Write(req); err != nil {
				return nil, err
			}
			readDeadline := time.Now().Add(backoff)
			if !deadline.IsZero() && readDeadline.After(deadline) {
				readDeadline = deadline
			}
			_ = conn.SetReadDeadline(readDeadline)
			n, err := conn.Read(buf)
			if err == nil {
				return buf[:n], nil
			}
			lastErr = err
			if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
				return nil, err
			}
			backoff *= 2
		}
		return nil, lastErr
	}
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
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

func parseMappedIP(attrs map[uint16][]byte, txID [12]byte) (string, bool) {
	if v, ok := attrs[attrXORMappedAddress]; ok {
		if s, ok := parseXORAddress(v, txID); ok {
			return s, true
		}
	}
	if v, ok := attrs[attrMappedAddress]; ok && len(v) >= 8 {
		family := v[1]
		port := binary.BigEndian.Uint16(v[2:4])
		if family == 0x01 {
			addr := netip.AddrFrom4([4]byte{v[4], v[5], v[6], v[7]})
			return net.JoinHostPort(addr.String(), strconv.Itoa(int(port))), true
		}
		if family == 0x02 && len(v) >= 20 {
			var ip [16]byte
			copy(ip[:], v[4:20])
			addr := netip.AddrFrom16(ip)
			return net.JoinHostPort(addr.String(), strconv.Itoa(int(port))), true
		}
	}
	return "", false
}

func parseXORAddress(v []byte, txID [12]byte) (string, bool) {
	if len(v) < 8 {
		return "", false
	}
	family := v[1]
	port := binary.BigEndian.Uint16(v[2:4]) ^ uint16(stunMagicCookie>>16)
	if family == 0x01 {
		var ip [4]byte
		var c [4]byte
		binary.BigEndian.PutUint32(c[:], stunMagicCookie)
		for i := 0; i < 4; i++ {
			ip[i] = v[4+i] ^ c[i]
		}
		addr := netip.AddrFrom4(ip)
		return net.JoinHostPort(addr.String(), strconv.Itoa(int(port))), true
	}
	if family == 0x02 && len(v) >= 20 {
		var ip [16]byte
		var mask [16]byte
		binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
		copy(mask[4:16], txID[:])
		for i := 0; i < 16; i++ {
			ip[i] = v[4+i] ^ mask[i]
		}
		addr := netip.AddrFrom16(ip)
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
