package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/alecthomas/kong"

	"github.com/relayprobe/probe/probe"
)

func render(res probe.CheckResult) string {
	return renderWith(res, false)
}

func renderWith(res probe.CheckResult, credentialsGiven bool) string {
	var b bytes.Buffer
	renderHuman(&b, res, credentialsGiven)
	return b.String()
}

func TestRenderHuman(t *testing.T) {
	out := render(probe.CheckResult{Kind: "turn", Status: probe.StatusHealthy, Coverage: probe.CoverageRelay})
	if !strings.Contains(out, "relay verified") {
		t.Errorf("missing 'relay verified':\n%s", out)
	}

	out = render(probe.CheckResult{Kind: "turn", Status: probe.StatusHealthy, Coverage: probe.CoverageReachability})
	if !strings.Contains(out, "reachability only — add --username/--credential to test the relay") {
		t.Errorf("missing reachability hint:\n%s", out)
	}

	const hint = "add --username/--credential"
	out = render(probe.CheckResult{Kind: "turn", Status: probe.StatusWarn, Coverage: probe.CoverageReachability})
	if !strings.Contains(out, hint) {
		t.Errorf("warn without credentials should show the hint:\n%s", out)
	}
	out = render(probe.CheckResult{Kind: "turn", Status: probe.StatusDown, Coverage: probe.CoverageReachability})
	if strings.Contains(out, hint) {
		t.Errorf("down result must not suggest credentials:\n%s", out)
	}
	out = renderWith(probe.CheckResult{Kind: "turn", Status: probe.StatusHealthy, Coverage: probe.CoverageReachability}, true)
	if strings.Contains(out, hint) {
		t.Errorf("credentials were supplied; hint must not show:\n%s", out)
	}
	if !strings.Contains(out, "coverage: reachability") {
		t.Errorf("missing plain coverage line:\n%s", out)
	}

	out = render(probe.CheckResult{Kind: "sip", Status: probe.StatusHealthy, Coverage: probe.CoverageReachability})
	if strings.Contains(out, "--username") {
		t.Errorf("sip should not show credential hint:\n%s", out)
	}

	rtt := int64(42)
	out = render(probe.CheckResult{Kind: "turn", Status: probe.StatusHealthy, Coverage: probe.CoverageRelay, RelayRTTMs: &rtt})
	if !strings.Contains(out, "relay RTT 42 ms") {
		t.Errorf("missing relay RTT:\n%s", out)
	}
}

func TestDefaultTimeout(t *testing.T) {
	var cli CLI
	k, err := kong.New(&cli)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"turn", "sip"} {
		var found bool
		for _, c := range k.Model.Children {
			if c.Name != name {
				continue
			}
			found = true
			for _, f := range c.Flags {
				if f.Name == "timeout" && f.Default != "10s" {
					t.Errorf("%s default timeout = %q, want 10s", name, f.Default)
				}
			}
		}
		if !found {
			t.Errorf("command %s not found", name)
		}
	}
}

func TestTrustNetworkFlag(t *testing.T) {
	var cli CLI
	k, err := kong.New(&cli)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Parse([]string{"turn", "turn:example.com"}); err != nil {
		t.Fatal(err)
	}
	if cli.Turn.TrustNetwork {
		t.Error("--trust-network must default to false")
	}
	if _, err := k.Parse([]string{"turn", "--trust-network", "turn:example.com"}); err != nil {
		t.Fatal(err)
	}
	if !cli.Turn.TrustNetwork || !cli.Turn.options().TrustPeerNetwork {
		t.Error("--trust-network not mapped to Options.TrustPeerNetwork")
	}
}

func TestRenderHumanStripsControlCharacters(t *testing.T) {
	out := render(probe.CheckResult{
		Kind: "turn", Status: probe.StatusDown, Target: "turn:x\x1b]0;pwn\x07", Summary: "s\x1b[31m\u202e",
		Steps:     []probe.StepResult{{Name: "TURN Allocate", Message: "reason\x1b[2J\x9b"}},
		Addresses: []probe.AddressResult{{IP: "1.2.3.4", Message: "m\x1b[0m"}},
	})
	for _, bad := range []string{"\x1b", "\x07", "\x9b", "\u202e"} {
		if strings.Contains(out, bad) {
			t.Errorf("output contains %q: %q", bad, out)
		}
	}
}

func TestUnknownStatus(t *testing.T) {
	out := render(probe.CheckResult{Kind: "turn", Status: probe.StatusUnknown,
		Addresses: []probe.AddressResult{{IP: "2001:db8::1", Status: probe.StatusUnknown, Message: "IPv6 not tested (no IPv6 route from this probe)"}}})
	if !strings.HasPrefix(out, "[unknown]") || !strings.Contains(out, "[unknown] IPv6 not tested") {
		t.Errorf("unknown not rendered:\n%s", out)
	}
	if strings.Contains(out, "add --username/--credential") || strings.Contains(out, "coverage:") {
		t.Errorf("nothing was tested; no coverage line or credential hint:\n%s", out)
	}
	for st, want := range map[probe.Status]int{probe.StatusHealthy: 0, probe.StatusWarn: 0, probe.StatusUnknown: 0, probe.StatusDown: 1} {
		if got := exitCode(st); got != want {
			t.Errorf("exitCode(%s) = %d, want %d", st, got, want)
		}
	}
}
