package turn

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const (
	stunMagicCookie        uint32 = 0x2112A442
	stunMsgBindingRequest  uint16 = 0x0001
	stunMsgBindingResponse uint16 = 0x0101
	stunMsgAllocateRequest uint16 = 0x0003
	stunMsgAllocateSuccess uint16 = 0x0103
	stunMsgAllocateError   uint16 = 0x0113

	stunMsgRefreshRequest    uint16 = 0x0004
	stunMsgRefreshSuccess    uint16 = 0x0104
	stunMsgRefreshError      uint16 = 0x0114
	stunMsgCreatePermRequest uint16 = 0x0008
	stunMsgCreatePermSuccess uint16 = 0x0108
	stunMsgCreatePermError   uint16 = 0x0118
	stunMsgSendIndication    uint16 = 0x0016
	stunMsgDataIndication    uint16 = 0x0017

	attrMappedAddress      uint16 = 0x0001
	attrUsername           uint16 = 0x0006
	attrMessageIntegrity   uint16 = 0x0008
	attrErrorCode          uint16 = 0x0009
	attrRealm              uint16 = 0x0014
	attrNonce              uint16 = 0x0015
	attrRequestedTransport uint16 = 0x0019
	attrXORMappedAddress   uint16 = 0x0020
	attrXORRelayedAddress  uint16 = 0x0016

	attrLifetime               uint16 = 0x000D
	attrXORPeerAddress         uint16 = 0x0012
	attrData                   uint16 = 0x0013
	attrRequestedAddressFamily uint16 = 0x0017
	attrUnknownAttributes      uint16 = 0x000A
	attrAlternateServer        uint16 = 0x8023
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

// creds are long-term credentials plus the server's REALM/NONCE challenge.
type creds struct {
	username, password, realm, nonce string
}

// buildRequest builds a STUN message with a random transaction ID. When c is
// non-nil it appends USERNAME, REALM, NONCE and a long-term-credential
// MESSAGE-INTEGRITY (key = MD5(username:realm:password)).
func buildRequest(msgType uint16, attrs []stunAttr, c *creds) ([]byte, [12]byte) {
	var txID [12]byte
	_, _ = rand.Read(txID[:])
	return buildRequestTx(msgType, attrs, c, txID), txID
}

// buildRequestTx is buildRequest with a caller-chosen transaction ID.
func buildRequestTx(msgType uint16, attrs []stunAttr, c *creds, txID [12]byte) []byte {
	if c != nil {
		attrs = append(attrs[:len(attrs):len(attrs)],
			stunAttr{typ: attrUsername, val: []byte(c.username)},
			stunAttr{typ: attrRealm, val: []byte(c.realm)},
			stunAttr{typ: attrNonce, val: []byte(c.nonce)},
		)
	}
	body := encodeAttrs(attrs)

	pkt := make([]byte, 20+len(body))
	binary.BigEndian.PutUint16(pkt[0:2], msgType)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(body)))
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:])
	copy(pkt[20:], body)
	if c == nil {
		return pkt
	}

	// RFC 8489 §14.5: the HMAC covers the message up to (excluding) the
	// MESSAGE-INTEGRITY attribute, with the header length already adjusted
	// to include it (24 bytes). No FINGERPRINT follows.
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(body)+24))
	key := md5.Sum([]byte(c.username + ":" + c.realm + ":" + c.password))
	mac := hmac.New(sha1.New, key[:])
	mac.Write(pkt)
	return append(pkt, encodeAttrs([]stunAttr{{typ: attrMessageIntegrity, val: mac.Sum(nil)}})...)
}

func encodeAttrs(attrs []stunAttr) []byte {
	var body []byte
	for _, a := range attrs {
		var hdr [4]byte
		binary.BigEndian.PutUint16(hdr[0:2], a.typ)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(a.val)))
		body = append(body, hdr[:]...)
		body = append(body, a.val...)
		if pad := (4 - len(a.val)%4) % 4; pad > 0 {
			body = append(body, make([]byte, pad)...)
		}
	}
	return body
}

// encodeXORAddress encodes ap as an XOR-*-ADDRESS attribute value (RFC 8489
// §14.2). IPv4-mapped IPv6 addresses are encoded as IPv4.
func encodeXORAddress(ap netip.AddrPort, txID [12]byte) []byte {
	ip := ap.Addr().Unmap()
	var mask [16]byte
	binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
	copy(mask[4:16], txID[:])

	raw := ip.AsSlice()
	v := make([]byte, 4+len(raw))
	v[1] = 0x01
	if ip.Is6() {
		v[1] = 0x02
	}
	binary.BigEndian.PutUint16(v[2:4], ap.Port()^uint16(stunMagicCookie>>16))
	for i, b := range raw {
		v[4+i] = b ^ mask[i]
	}
	return v
}

// parseSTUNMessage parses pkt and checks that its transaction ID is wantTx.
func parseSTUNMessage(pkt []byte, wantTx [12]byte) (uint16, map[uint16][]byte, error) {
	msgType, gotTx, attrs, err := parseSTUN(pkt)
	if err != nil {
		return 0, nil, err
	}
	if gotTx != wantTx {
		return 0, nil, errors.New("STUN transaction ID mismatch")
	}
	return msgType, attrs, nil
}

// parseSTUN parses a STUN message without matching its transaction ID.
// Attribute values alias pkt.
func parseSTUN(pkt []byte) (msgType uint16, txID [12]byte, attrs map[uint16][]byte, err error) {
	if len(pkt) < 20 {
		return 0, txID, nil, errors.New("STUN packet too short")
	}
	if pkt[0]&0xC0 != 0 {
		return 0, txID, nil, errors.New("not a STUN message")
	}
	msgType = binary.BigEndian.Uint16(pkt[0:2])
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if binary.BigEndian.Uint32(pkt[4:8]) != stunMagicCookie {
		return 0, txID, nil, errors.New("invalid STUN magic cookie")
	}
	copy(txID[:], pkt[8:20])
	if 20+msgLen > len(pkt) {
		return 0, txID, nil, errors.New("truncated STUN payload")
	}

	attrs = make(map[uint16][]byte)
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
	return msgType, txID, attrs, nil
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
	ap, ok := parseXORAddrPort(v, txID)
	if !ok {
		return "", false
	}
	return ap.String(), true
}

// parseXORAddrPort decodes an XOR-*-ADDRESS attribute value (RFC 8489 §14.2).
func parseXORAddrPort(v []byte, txID [12]byte) (netip.AddrPort, bool) {
	if len(v) < 8 {
		return netip.AddrPort{}, false
	}
	var mask [16]byte
	binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
	copy(mask[4:16], txID[:])
	port := binary.BigEndian.Uint16(v[2:4]) ^ uint16(stunMagicCookie>>16)
	switch {
	case v[1] == 0x01:
		var ip [4]byte
		for i := range ip {
			ip[i] = v[4+i] ^ mask[i]
		}
		return netip.AddrPortFrom(netip.AddrFrom4(ip), port), true
	case v[1] == 0x02 && len(v) >= 20:
		var ip [16]byte
		for i := range ip {
			ip[i] = v[4+i] ^ mask[i]
		}
		return netip.AddrPortFrom(netip.AddrFrom16(ip), port), true
	}
	return netip.AddrPort{}, false
}

// parseAddrPort decodes a plain MAPPED-ADDRESS-format attribute value, as
// used by ALTERNATE-SERVER (RFC 8489 §14.1, §14.15).
func parseAddrPort(v []byte) (netip.AddrPort, bool) {
	if len(v) < 8 {
		return netip.AddrPort{}, false
	}
	port := binary.BigEndian.Uint16(v[2:4])
	switch {
	case v[1] == 0x01:
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(v[4:8])), port), true
	case v[1] == 0x02 && len(v) >= 20:
		return netip.AddrPortFrom(netip.AddrFrom16([16]byte(v[4:20])), port), true
	}
	return netip.AddrPort{}, false
}

func parseErrorCode(v []byte) (int, string) {
	if len(v) < 4 {
		return 0, "unknown error"
	}
	class := int(v[2] & 0x07)
	number := int(v[3])
	return class*100 + number, strings.TrimSpace(string(v[4:]))
}
