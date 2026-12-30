package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/alecthomas/kong"

	"github.com/relayprobe/probe/probe"
)

func render(res probe.CheckResult) string {
	var b bytes.Buffer
	renderHuman(&b, res)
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
