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
