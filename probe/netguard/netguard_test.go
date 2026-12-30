package netguard

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

type fakeResolver struct {
	addrs []netip.Addr
	err   error
}

func (f fakeResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	return f.addrs, f.err
}

func TestIsBlockedAddr(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.0.0.5",
		"172.16.0.1",
		"192.168.1.10",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"224.0.0.1",
		"::1",
		"fe80::1",
		"fe80::1%eth0",
		"fc00::1",
		"64:ff9b::127.0.0.1",
		"64:ff9b:1::10.0.0.1",
		"2001::1",
		"2002:7f00:0001::",
		"192.88.99.1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
	}
	for _, s := range blocked {
		a := netip.MustParseAddr(s)
		if !IsBlockedAddr(a) {
			t.Errorf("expected %s to be blocked", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"74.125.250.129",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		a := netip.MustParseAddr(s)
		if IsBlockedAddr(a) {
			t.Errorf("expected %s to be allowed", s)
		}
	}
}

func TestResolvePublicIP(t *testing.T) {
	ctx := context.Background()

	// Blocks metadata / private hostnames even before DNS
	if _, err := ResolvePublicIP(ctx, "localhost", nil, false); !errors.Is(err, ErrBlockedIP) {
		t.Fatalf("expected ErrBlockedIP for localhost, got %v", err)
	}
	if _, err := ResolvePublicIP(ctx, "169.254.169.254", nil, false); !errors.Is(err, ErrBlockedIP) {
		t.Fatalf("expected ErrBlockedIP for metadata IP, got %v", err)
	}

	// Allows literal private IP when allowPrivate=true (for local CLI testing)
	got, err := ResolvePublicIP(ctx, "127.0.0.1", nil, true)
	if err != nil || got.String() != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1 when allowPrivate=true, got %v err=%v", got, err)
	}

	// Rejects mixed DNS response containing a private IP
	rMixed := fakeResolver{addrs: []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("10.0.0.1"),
	}}
	if _, err := ResolvePublicIP(ctx, "rebind.example.com", rMixed, false); !errors.Is(err, ErrBlockedIP) {
		t.Fatalf("expected ErrBlockedIP for mixed DNS response, got %v", err)
	}

	// Prefers IPv4 when both v4 and v6 are public
	rDual := fakeResolver{addrs: []netip.Addr{
		netip.MustParseAddr("2606:4700:4700::1111"),
		netip.MustParseAddr("1.1.1.1"),
	}}
	got, err = ResolvePublicIP(ctx, "stun.example.com", rDual, false)
	if err != nil || got.String() != "1.1.1.1" {
		t.Fatalf("expected 1.1.1.1, got %v err=%v", got, err)
	}

	// Strips IPv6 zone IDs on returned addresses
	got, err = ResolvePublicIP(ctx, "2606:4700:4700::1111%eth0", nil, false)
	if err != nil || got.Zone() != "" || got.String() != "2606:4700:4700::1111" {
		t.Fatalf("expected zone-stripped 2606:4700:4700::1111, got %v err=%v", got, err)
	}
}

func TestAllowServerSupplied(t *testing.T) {
	ip := netip.MustParseAddr
	cases := []struct {
		addr, original string
		allowPrivate   bool
		ok             bool
	}{
		{"8.8.4.4", "8.8.8.8", false, true},       // public → public
		{"8.8.4.4", "127.0.0.1", true, true},      // private → public
		{"10.0.0.1", "8.8.8.8", true, false},      // public target redirecting to RFC1918, even with AllowPrivate
		{"127.0.0.1", "8.8.8.8", true, false},     // public → loopback
		{"127.0.0.2", "127.0.0.1", true, true},    // loopback → loopback (LAN / tests)
		{"10.0.0.1", "192.168.1.5", true, true},   // private → private
		{"10.0.0.1", "192.168.1.5", false, false}, // private needs AllowPrivate
		{"169.254.169.254", "127.0.0.1", true, false},
		{"169.254.1.1", "10.0.0.1", true, false},
		{"fe80::1", "::1", true, false},
		{"fd00:ec2::254", "fd00::1", true, false}, // AWS IPv6 metadata
		{"::ffff:169.254.169.254", "127.0.0.1", true, false},
		{"0.0.0.0", "127.0.0.1", true, false},
		{"224.0.0.1", "127.0.0.1", true, false},
	}
	for _, tc := range cases {
		err := AllowServerSupplied(ip(tc.addr), ip(tc.original), tc.allowPrivate)
		if (err == nil) != tc.ok {
			t.Errorf("AllowServerSupplied(%s, %s, %v) = %v, want ok=%v", tc.addr, tc.original, tc.allowPrivate, err, tc.ok)
		}
		if err != nil && !errors.Is(err, ErrBlockedIP) {
			t.Errorf("%s: error %v does not wrap ErrBlockedIP", tc.addr, err)
		}
	}
	if err := AllowServerSupplied(netip.Addr{}, ip("8.8.8.8"), true); err == nil {
		t.Error("invalid address allowed")
	}
}

func TestAllowServerSuppliedEmbeddedIPv4(t *testing.T) {
	ip := netip.MustParseAddr
	cases := []struct {
		addr, original string
		allowPrivate   bool
		ok             bool
	}{
		{"10.0.0.2", "64:ff9b::a00:1", true, true},         // NAT64 of 10.0.0.1 is a private target
		{"10.0.0.2", "64:ff9b:1::a00:1", true, false},      // local-use NAT64 layout is never guessed: not private
		{"10.0.0.1", "2002:808:808::", true, false},        // 6to4 of public 8.8.8.8 is not private
		{"10.0.0.1", "64:ff9b::808:808", true, false},      // NAT64 of public 8.8.8.8
		{"10.0.0.1", "192.0.2.1", true, false},             // TEST-NET: reserved, not private
		{"10.0.0.1", "240.0.0.1", true, false},             // reserved, not private
		{"10.0.0.1", "2001::1", true, false},               // Teredo range is not private
		{"10.0.0.1", "100.64.0.1", true, true},             // CGNAT counts as private
		{"10.0.0.1", "fd12::1", true, true},                // ULA counts as private
		{"64:ff9b::a9fe:a9fe", "127.0.0.1", true, false},   // metadata via NAT64
		{"64:ff9b:1::a9fe:a9fe", "127.0.0.1", true, false}, // metadata via local-use NAT64
		{"2002:a9fe:a9fe::1", "127.0.0.1", true, false},    // metadata via 6to4
		{"::a9fe:a9fe", "127.0.0.1", true, false},          // metadata via IPv4-compatible
		{"::ffff:a9fe:a9fe", "127.0.0.1", true, false},     // metadata via IPv4-mapped
		{"64:ff9b::a00:2", "8.8.8.8", true, false},         // NAT64 of private from a public target
		{"2002:a00:1::", "8.8.8.8", true, false},           // 6to4 of private from a public target
		{"64:ff9b::a00:2", "10.0.0.1", true, true},         // NAT64 of private from a private target
	}
	for _, tc := range cases {
		err := AllowServerSupplied(ip(tc.addr), ip(tc.original), tc.allowPrivate)
		if (err == nil) != tc.ok {
			t.Errorf("AllowServerSupplied(%s, %s, %v) = %v, want ok=%v", tc.addr, tc.original, tc.allowPrivate, err, tc.ok)
		}
	}
}

func TestAllowServerSuppliedTransitionRanges(t *testing.T) {
	ip := netip.MustParseAddr
	cases := []struct {
		addr, original string
		allowPrivate   bool
		ok             bool
	}{
		// 64:ff9b:1::/48 (RFC 8215) embeds IPv4 at an operator-chosen offset:
		// always refused as a server-supplied address, never "private" as the target.
		{"64:ff9b:1:a9fe:a9:fe00:808:808", "127.0.0.1", true, false}, // 169.254.169.254 at /48 layout
		{"64:ff9b:1:a9fe:a9:fe00:808:808", "8.8.8.8", false, false},
		{"64:ff9b:1::808:808", "8.8.8.8", false, false},
		{"10.0.0.2", "64:ff9b:1:808:8:800:a00:1", true, false}, // original decodes to 10.0.0.1 only by guessing
		{"127.0.0.2", "64:ff9b:1:808:8:800:a00:1", true, false},
		// Teredo 2001::/32: always refused as server-supplied.
		{"2001::1", "127.0.0.1", true, false},
		{"2001:0:4136:e378:8000:63bf:3fff:fdd2", "8.8.8.8", false, false},
		{"2001:0:4136:e378:8000:63bf:3fff:fdd2", "fd00::1", true, false},
	}
	for _, tc := range cases {
		err := AllowServerSupplied(ip(tc.addr), ip(tc.original), tc.allowPrivate)
		if (err == nil) != tc.ok {
			t.Errorf("AllowServerSupplied(%s, %s, %v) = %v, want ok=%v", tc.addr, tc.original, tc.allowPrivate, err, tc.ok)
		}
		if err != nil && !errors.Is(err, ErrBlockedIP) {
			t.Errorf("%s: error %v does not wrap ErrBlockedIP", tc.addr, err)
		}
	}
}

func TestCheckAddr(t *testing.T) {
	ip := netip.MustParseAddr
	if err := CheckAddr(ip("8.8.8.8"), false); err != nil {
		t.Errorf("public: %v", err)
	}
	if err := CheckAddr(ip("10.0.0.1"), false); !errors.Is(err, ErrBlockedIP) {
		t.Errorf("private without allowPrivate: %v", err)
	}
	if err := CheckAddr(ip("10.0.0.1"), true); err != nil {
		t.Errorf("private with allowPrivate: %v", err)
	}
	if err := CheckAddr(ip("::ffff:127.0.0.1"), false); !errors.Is(err, ErrBlockedIP) {
		t.Errorf("mapped loopback: %v", err)
	}
	if err := CheckAddr(netip.Addr{}, true); err == nil {
		t.Error("invalid address accepted")
	}
}

func TestResolvePublicIPs(t *testing.T) {
	ctx := context.Background()
	ip := netip.MustParseAddr
	strs := func(as []netip.Addr) []string {
		out := make([]string, len(as))
		for i, a := range as {
			out[i] = a.String()
		}
		return out
	}

	// IPv4 first, each family in resolver order; mapped and duplicate entries folded.
	r := fakeResolver{addrs: []netip.Addr{
		ip("2606:4700:4700::1111"), ip("1.1.1.1"), ip("2606:4700:4700::1001"),
		ip("1.0.0.1"), ip("::ffff:1.1.1.1"), ip("2606:4700:4700::1111"),
	}}
	got, err := ResolvePublicIPs(ctx, "dual.example.com", r, false)
	want := []string{"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"}
	if err != nil || strings.Join(strs(got), ",") != strings.Join(want, ",") {
		t.Fatalf("got %v err=%v, want %v", strs(got), err, want)
	}

	// Any blocked address rejects the whole answer.
	rMixed := fakeResolver{addrs: []netip.Addr{ip("1.1.1.1"), ip("2606:4700:4700::1111"), ip("fd00::1")}}
	if _, err := ResolvePublicIPs(ctx, "rebind.example.com", rMixed, false); !errors.Is(err, ErrBlockedIP) {
		t.Fatalf("mixed answer: err=%v, want ErrBlockedIP", err)
	}
	if got, err := ResolvePublicIPs(ctx, "lan.example.com", rMixed, true); err != nil || len(got) != 3 {
		t.Fatalf("allowPrivate: got %v err=%v", got, err)
	}

	// No cap in the resolver (the caller decides how many to probe).
	var many []netip.Addr
	for i := 1; i <= 6; i++ {
		many = append(many, netip.AddrFrom4([4]byte{8, 8, 8, byte(i)}))
	}
	if got, err := ResolvePublicIPs(ctx, "many.example.com", fakeResolver{addrs: many}, false); err != nil || len(got) != 6 {
		t.Fatalf("6 addresses: got %d err=%v", len(got), err)
	}

	// Literal IPs and the hostname guard behave like ResolvePublicIP.
	if got, err := ResolvePublicIPs(ctx, "[2606:4700:4700::1111]", nil, false); err != nil || len(got) != 1 {
		t.Fatalf("literal: got %v err=%v", got, err)
	}
	if _, err := ResolvePublicIPs(ctx, "metadata.internal", nil, false); !errors.Is(err, ErrBlockedIP) {
		t.Fatalf(".internal: err=%v", err)
	}
	if _, err := ResolvePublicIPs(ctx, "empty.example.com", fakeResolver{}, false); err == nil {
		t.Fatal("empty answer accepted")
	}
	if _, err := ResolvePublicIPs(ctx, " ", nil, false); !errors.Is(err, ErrEmptyHost) {
		t.Fatalf("empty host: err=%v", err)
	}
}

func TestIsAlwaysRefused(t *testing.T) {
	for s, want := range map[string]bool{
		"169.254.169.254":        true,
		"::ffff:169.254.169.254": true,
		"64:ff9b::a9fe:a9fe":     true, // NAT64-embedded metadata
		"fe80::1":                true,
		"fd00:ec2::254":          true,
		"224.0.0.1":              true,
		"0.0.0.0":                true,
		"255.255.255.255":        true,
		"10.0.0.5":               false,
		"127.0.0.1":              false,
		"8.8.8.8":                false,
	} {
		if got := IsAlwaysRefused(netip.MustParseAddr(s)); got != want {
			t.Errorf("IsAlwaysRefused(%s) = %v, want %v", s, got, want)
		}
	}
	if !IsAlwaysRefused(netip.Addr{}) {
		t.Error("invalid address must be refused")
	}
}

func TestCheckHostName(t *testing.T) {
	for _, h := range []string{"localhost", "LOCALHOST.", "a.localhost", "metadata.google.internal", "x.internal."} {
		if err := CheckHostName(h, false); !errors.Is(err, ErrBlockedIP) {
			t.Errorf("%s: %v, want blocked", h, err)
		}
		if err := CheckHostName(h, true); err != nil {
			t.Errorf("%s with allowPrivate: %v", h, err)
		}
	}
	if err := CheckHostName("sip.example.com", false); err != nil {
		t.Errorf("public name: %v", err)
	}
}
