package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

var (
	// ErrBlockedIP is returned when a resolved address belongs to a private,
	// loopback, link-local, multicast, or cloud-metadata range.
	ErrBlockedIP = errors.New("target IP address is not allowed (private or reserved range)")
	// ErrEmptyHost is returned when no host is provided.
	ErrEmptyHost = errors.New("host is required")
)

var blockedPrefixes = mustParsePrefixes([]string{
	"0.0.0.0/8",       // "this" network
	"10.0.0.0/8",      // RFC1918
	"100.64.0.0/10",   // CGNAT
	"127.0.0.0/8",     // Loopback
	"169.254.0.0/16",  // Link-local & cloud metadata (169.254.169.254)
	"172.16.0.0/12",   // RFC1918
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // TEST-NET-1
	"192.88.99.0/24",  // 6to4 relay anycast (RFC 7526)
	"192.168.0.0/16",  // RFC1918
	"198.18.0.0/15",   // Benchmarking
	"198.51.100.0/24", // TEST-NET-2
	"203.0.113.0/24",  // TEST-NET-3
	"224.0.0.0/4",     // Multicast
	"240.0.0.0/4",     // Reserved
	"255.255.255.255/32",
	"::/96",          // Deprecated IPv4-compatible IPv6
	"::/128",         // Unspecified
	"::1/128",        // IPv6 loopback
	"64:ff9b::/96",   // IPv4/IPv6 translation NAT64 (RFC 6052)
	"64:ff9b:1::/48", // Local-use IPv4/IPv6 translation (RFC 8215)
	"2001::/32",      // Teredo tunneling
	"2002::/16",      // 6to4 tunneling
	"fc00::/7",       // Unique local
	"fe80::/10",      // Link-local
	"ff00::/8",       // Multicast
	"2001:db8::/32",  // Documentation
	"100::/64",       // Discard
})

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// IsBlockedAddr returns true if the IP is private, loopback, link-local,
// multicast, unspecified, documentation, or metadata.
func IsBlockedAddr(addr netip.Addr) bool {
	addr = addr.WithZone("").Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// alwaysBlockedPrefixes are refused as server-supplied addresses even with
// allowPrivate: link-local (incl. cloud metadata 169.254.169.254), the AWS
// IPv6 metadata address, and transition ranges whose embedded IPv4 cannot be
// located reliably — local-use NAT64 64:ff9b:1::/48 (RFC 8215, operator-
// chosen layout) and Teredo 2001::/32 (obfuscated client address).
var alwaysBlockedPrefixes = mustParsePrefixes([]string{
	"169.254.0.0/16",
	"fe80::/10",
	"fd00:ec2::254/128",
	"64:ff9b:1::/48",
	"2001::/32",
})

// AllowServerSupplied decides whether the probe may send to addr, an address
// a server told it to use (ALTERNATE-SERVER, XOR-RELAYED-ADDRESS, SRV target)
// while probing original (the target's resolved, already-vetted IP).
//
// IPv4 embedded in IPv6 (mapped, compatible, NAT64 64:ff9b::/96, 6to4) is
// decoded from both before classifying. Link-local, metadata, unspecified,
// multicast and broadcast addresses — raw or decoded — are always refused, as
// are local-use NAT64 (64:ff9b:1::/48) and Teredo (2001::/32), whose embedded
// IPv4 is never guessed (as original they never count as private). Public addresses
// are allowed. A private or reserved addr is allowed only when allowPrivate is
// set AND original is a private target (loopback, RFC 1918, ULA, CGNAT; see
// isPrivateTarget), so a public server cannot point the probe inward even
// where private targets are permitted (e.g. the CLI). Errors wrap ErrBlockedIP.
func AllowServerSupplied(addr, original netip.Addr, allowPrivate bool) error {
	addr = addr.WithZone("").Unmap()
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid address", ErrBlockedIP)
	}
	decoded := embeddedIPv4(addr)
	if alwaysRefused(addr) || alwaysRefused(decoded) {
		return fmt.Errorf("%w: %s", ErrBlockedIP, addr)
	}
	if !IsBlockedAddr(addr) && !IsBlockedAddr(decoded) {
		return nil
	}
	if allowPrivate && isPrivateTarget(embeddedIPv4(original.WithZone("").Unmap())) {
		return nil
	}
	return fmt.Errorf("%w: %s (server-supplied, target %s)", ErrBlockedIP, addr, original)
}

// IsAlwaysRefused reports whether a is never acceptable as a server-supplied
// address, even with allowPrivate: invalid, link-local (incl. cloud
// metadata), multicast, unspecified, broadcast, local-use NAT64 and Teredo,
// checked raw and with any embedded IPv4 decoded (as AllowServerSupplied).
func IsAlwaysRefused(a netip.Addr) bool {
	a = a.WithZone("").Unmap()
	return !a.IsValid() || alwaysRefused(a) || alwaysRefused(embeddedIPv4(a))
}

// EmbeddedIPv4 returns the IPv4 address embedded in a (IPv4-mapped,
// IPv4-compatible ::a.b.c.d, NAT64 64:ff9b::/96, 6to4 2002::/16), or a itself,
// unmapped and zone-free. Callers applying their own policy to a
// server-supplied address check both forms, so a transition address cannot
// reach an IPv4 host their policy refuses.
func EmbeddedIPv4(a netip.Addr) netip.Addr {
	return embeddedIPv4(a.WithZone("").Unmap())
}

// alwaysRefused reports addresses never acceptable as a server-supplied peer.
func alwaysRefused(a netip.Addr) bool {
	if a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() ||
		a.IsUnspecified() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return true
	}
	for _, p := range alwaysBlockedPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

var (
	nat64Prefix     = netip.MustParsePrefix("64:ff9b::/96")
	sixToFourPrefix = netip.MustParsePrefix("2002::/16")
	compatPrefix    = netip.MustParsePrefix("::/96")
)

// embeddedIPv4 returns the IPv4 address embedded in a (IPv4-mapped, IPv4-
// compatible ::a.b.c.d, NAT64 64:ff9b::/96 in the last 32 bits, 6to4
// 2002::/16 in bits 16–47), or a itself. Local-use NAT64 64:ff9b:1::/48 is
// deliberately not decoded: its layout is operator-chosen (RFC 6052 §2.2).
func embeddedIPv4(a netip.Addr) netip.Addr {
	a = a.Unmap()
	if !a.Is6() {
		return a
	}
	b := a.As16()
	switch {
	case nat64Prefix.Contains(a):
		return netip.AddrFrom4([4]byte(b[12:16]))
	case sixToFourPrefix.Contains(a):
		return netip.AddrFrom4([4]byte(b[2:6]))
	case compatPrefix.Contains(a) && !a.IsUnspecified() && !a.IsLoopback():
		return netip.AddrFrom4([4]byte(b[12:16]))
	}
	return a
}

var privateTargetPrefixes = mustParsePrefixes([]string{
	"127.0.0.0/8", "::1/128", // loopback
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", // RFC 1918
	"fc00::/7",      // ULA
	"100.64.0.0/10", // CGNAT
})

// isPrivateTarget is the narrow "the operator is probing their own network"
// predicate: loopback, RFC 1918, ULA, CGNAT. Other reserved or transition
// ranges never count.
func isPrivateTarget(a netip.Addr) bool {
	for _, p := range privateTargetPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Resolver allows tests to inject deterministic DNS results.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// CheckAddr returns an error wrapping ErrBlockedIP when the probe may not
// send to a (invalid, or blocked per IsBlockedAddr unless allowPrivate).
func CheckAddr(a netip.Addr, allowPrivate bool) error {
	a = a.WithZone("").Unmap()
	if !a.IsValid() {
		return fmt.Errorf("%w: invalid address", ErrBlockedIP)
	}
	if !allowPrivate && IsBlockedAddr(a) {
		return fmt.Errorf("%w: %s", ErrBlockedIP, a)
	}
	return nil
}

// CheckHostName refuses names that always mean a private target (localhost,
// *.localhost, *.internal) unless allowPrivate. ResolvePublicIPs applies it;
// callers that query DNS for host before resolving it (e.g. SRV) call it first.
func CheckHostName(host string, allowPrivate bool) error {
	lower := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if !allowPrivate && (lower == "localhost" || strings.HasSuffix(lower, ".localhost") || strings.HasSuffix(lower, ".internal")) {
		return fmt.Errorf("%w: %s", ErrBlockedIP, host)
	}
	return nil
}

// ResolvePublicIP resolves host and returns the first globally routable IP
// (IPv4 preferred); see ResolvePublicIPs.
func ResolvePublicIP(ctx context.Context, host string, r Resolver, allowPrivate bool) (netip.Addr, error) {
	addrs, err := ResolvePublicIPs(ctx, host, r, allowPrivate)
	if err != nil {
		return netip.Addr{}, err
	}
	return addrs[0], nil
}

// ResolvePublicIPs resolves host (A and AAAA; nil r = net.DefaultResolver)
// and returns every address, IPv4 first, each family in resolver order,
// zone-stripped, unmapped and deduplicated. It fails if any address is
// blocked (unless allowPrivate), so a split answer cannot smuggle in a
// private IP. Callers MUST dial the returned IPs directly (not the hostname)
// to prevent DNS rebinding between validation and connection.
func ResolvePublicIPs(ctx context.Context, host string, r Resolver, allowPrivate bool) ([]netip.Addr, error) {
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if host == "" {
		return nil, ErrEmptyHost
	}
	if err := CheckHostName(host, allowPrivate); err != nil {
		return nil, err
	}

	// Literal IP fast-path
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.WithZone("").Unmap()
		if err := CheckAddr(addr, allowPrivate); err != nil {
			return nil, err
		}
		return []netip.Addr{addr}, nil
	}

	if r == nil {
		r = net.DefaultResolver
	}
	addrs, err := r.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("dns lookup failed for %s: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("dns lookup returned no addresses for %s", host)
	}

	var v4, v6 []netip.Addr
	seen := make(map[netip.Addr]bool, len(addrs))
	for _, a := range addrs {
		a = a.WithZone("").Unmap()
		if err := CheckAddr(a, allowPrivate); err != nil {
			return nil, fmt.Errorf("%w: %s resolved to %s", ErrBlockedIP, host, a)
		}
		if seen[a] {
			continue
		}
		seen[a] = true
		if a.Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	return append(v4, v6...), nil
}
