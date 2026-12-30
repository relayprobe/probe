package probe

import (
	"encoding/json"
	"testing"
)

func TestCheckResultJSONFields(t *testing.T) {
	b, err := json.Marshal(CheckResult{Coverage: CoverageRelay})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"coverage", "duration_ms", "total_rtt_ms"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing key %q in %s", k, b)
		}
	}
	for _, k := range []string{"relay_rtt_ms", "addresses"} {
		if _, ok := m[k]; ok {
			t.Errorf("key %q should be omitted when empty: %s", k, b)
		}
	}
	if m["coverage"] != "relay" {
		t.Errorf("coverage = %v", m["coverage"])
	}

	rtt := int64(42)
	b, _ = json.Marshal(CheckResult{RelayRTTMs: &rtt, Addresses: []AddressResult{{IP: "1.2.3.4", Status: StatusWarn, Message: "m"}}})
	m = map[string]any{}
	_ = json.Unmarshal(b, &m)
	if m["relay_rtt_ms"] != float64(42) {
		t.Errorf("relay_rtt_ms = %v", m["relay_rtt_ms"])
	}
	addrs, _ := m["addresses"].([]any)
	if len(addrs) != 1 {
		t.Fatalf("addresses = %v", m["addresses"])
	}
	a := addrs[0].(map[string]any)
	if a["ip"] != "1.2.3.4" || a["status"] != "warn" || a["message"] != "m" {
		t.Errorf("address = %v", a)
	}
}

func TestCoverageOmittedOnlyForUnknown(t *testing.T) {
	for _, st := range []Status{StatusHealthy, StatusWarn, StatusDown} {
		b, _ := json.Marshal(CheckResult{Status: st, Coverage: CoverageReachability})
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		if m["coverage"] != "reachability" {
			t.Errorf("%s: coverage = %v, want present: %s", st, m["coverage"], b)
		}
	}
	b, _ := json.Marshal(CheckResult{Status: StatusUnknown})
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if _, ok := m["coverage"]; ok {
		t.Errorf("unknown result claims coverage: %s", b)
	}
}

func TestCoverageValues(t *testing.T) {
	for c, want := range map[Coverage]string{
		CoverageReachability: "reachability",
		CoverageAllocation:   "allocation",
		CoverageRelay:        "relay",
		CoverageFull:         "full",
	} {
		if string(c) != want {
			t.Errorf("%q != %q", c, want)
		}
	}
}

func TestWorstStatus(t *testing.T) {
	tests := []struct {
		in   []Status
		want Status
	}{
		{nil, StatusHealthy},
		{[]Status{StatusHealthy}, StatusHealthy},
		{[]Status{StatusHealthy, StatusWarn}, StatusWarn},
		{[]Status{StatusWarn, StatusDown, StatusHealthy}, StatusDown},
		{[]Status{StatusDown, StatusWarn}, StatusDown},
		{[]Status{StatusUnknown}, StatusUnknown},
		{[]Status{StatusUnknown, StatusUnknown}, StatusUnknown},
		{[]Status{StatusUnknown, StatusHealthy}, StatusHealthy}, // unknown never masks a tested result
		{[]Status{StatusHealthy, StatusUnknown}, StatusHealthy},
		{[]Status{StatusUnknown, StatusWarn}, StatusWarn},
		{[]Status{StatusUnknown, StatusDown}, StatusDown},
	}
	for _, tc := range tests {
		if got := WorstStatus(tc.in...); got != tc.want {
			t.Errorf("WorstStatus(%v) = %s, want %s", tc.in, got, tc.want)
		}
	}
}
