package multiaddr

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/relayprobe/probe/probe"
)

func TestHasRoute(t *testing.T) {
	if !HasRoute(netip.MustParseAddr("127.0.0.1")) {
		t.Error("no route to loopback")
	}
}

func TestSplit(t *testing.T) {
	in := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("1.1.1.2"),
		netip.MustParseAddr("1.1.1.3"), netip.MustParseAddr("1.1.1.4")}
	capped, probed, skipped := Split(in, func(netip.Addr) bool { return false })
	if len(capped) != MaxProbed || len(probed) != 3 || len(skipped) != 1 || skipped[0].String() != "2001:db8::1" {
		t.Fatalf("capped %v probed %v skipped %v", capped, probed, skipped)
	}
}

func TestAggregate(t *testing.T) {
	ok := Outcome{IP: "1.1.1.1", Status: probe.StatusHealthy, Message: "ok"}
	warn := Outcome{IP: "1.1.1.1", Status: probe.StatusWarn, Message: "w"}
	bad := Outcome{IP: "1.1.1.2", Status: probe.StatusDown, Message: "bad"}
	cases := []struct {
		name    string
		outs    []Outcome
		primary int
		p       Primary
		want    probe.Status
		summary []string
	}{
		{"single", []Outcome{ok}, 0, Primary{Status: probe.StatusHealthy, Summary: "s"}, probe.StatusHealthy, []string{"s"}},
		{"some failing keeps warn reason and note", []Outcome{warn, bad}, 0,
			Primary{Status: probe.StatusWarn, Summary: "s", WarnReason: "Expiring soon", Note: "redirected to x"},
			probe.StatusWarn, []string{"t: 1 of 2 addresses failing: 1.1.1.2; Expiring soon (redirected to x)"}},
		{"some failing healthy primary", []Outcome{ok, bad}, 0, Primary{Status: probe.StatusHealthy, Summary: "s"},
			probe.StatusWarn, []string{"t: 1 of 2 addresses failing: 1.1.1.2"}},
		{"all failing", []Outcome{bad, bad}, -1, Primary{Status: probe.StatusDown, Summary: "s"},
			probe.StatusDown, []string{"all 2 addresses failing — s"}},
		{"primary downed later keeps own summary", []Outcome{{IP: "1.1.1.1", Status: probe.StatusDown}, ok}, 0,
			Primary{Status: probe.StatusDown, Summary: "s"}, probe.StatusDown, []string{"s"}},
		{"warn elsewhere", []Outcome{ok, {IP: "1.1.1.2", Status: probe.StatusWarn}}, 0, Primary{Status: probe.StatusHealthy, Summary: "s"},
			probe.StatusWarn, []string{"warnings on other addresses"}},
	}
	for _, tc := range cases {
		st, sum, list := Aggregate("t", tc.outs, tc.primary, tc.p, nil)
		if st != tc.want {
			t.Errorf("%s: status %s, want %s", tc.name, st, tc.want)
		}
		for _, w := range tc.summary {
			if !strings.Contains(sum, w) {
				t.Errorf("%s: summary %q lacks %q", tc.name, sum, w)
			}
		}
		if len(tc.outs) > 1 && len(list) != len(tc.outs) || len(tc.outs) == 1 && list != nil {
			t.Errorf("%s: addresses %+v", tc.name, list)
		}
	}
	st, sum, list := Aggregate("t", []Outcome{ok}, 0, Primary{Status: probe.StatusHealthy, Summary: "s"}, []netip.Addr{netip.MustParseAddr("2001:db8::1")})
	if st != probe.StatusHealthy || !strings.Contains(sum, "IPv6 not tested") || len(list) != 2 || list[1].Status != probe.StatusUnknown {
		t.Errorf("skipped: %s %q %+v", st, sum, list)
	}
}
