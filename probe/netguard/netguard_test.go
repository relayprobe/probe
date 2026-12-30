package netguard

import (
	"context"
	"errors"
	"net/netip"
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
		{"10.0.0.2", "64:ff9b:1::a00:1", true, true},       // local-use NAT64 of 10.0.0.1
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
