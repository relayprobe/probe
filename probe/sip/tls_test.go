package sip

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/relayprobe/probe/probe"
)

func tlsStep(t *testing.T, res probe.CheckResult) probe.StepResult {
	t.Helper()
	for _, s := range res.Steps {
		if s.Name == "TLS Certificate" {
			return s
		}
	}
	t.Fatalf("no TLS Certificate step: %+v", res.Steps)
	return probe.StepResult{}
}

func TestCheckTLSExpiredCertReportsDaysAndReason(t *testing.T) {
	f := newTLSSIP(t, -60*time.Hour, replyWith(200, "OK"))
	res := Check(context.Background(), optsFor(f, "tls"))
	if res.Status != probe.StatusDown || res.Coverage != probe.CoverageReachability {
		t.Fatalf("status %s coverage %q: %+v", res.Status, res.Coverage, res.Steps)
	}
	if res.TLSDays == nil || *res.TLSDays >= 0 {
		t.Errorf("TLSDays %v, want negative", res.TLSDays)
	}
	if st := tlsStep(t, res); st.Status != probe.StatusDown || !strings.Contains(st.Message, "expired") {
		t.Errorf("TLS step %+v", st)
	}
}

func TestCheckTLSValidCert(t *testing.T) {
	f := newTLSSIP(t, 90*24*time.Hour, replyWith(200, "OK"))
	res := Check(context.Background(), optsFor(f, "tls"))
	if res.Status != probe.StatusHealthy || res.TLSDays == nil || *res.TLSDays < 89 {
		t.Fatalf("status %s days %v: %+v", res.Status, res.TLSDays, res.Steps)
	}
	if v := f.requests()[0].headers["via"]; !strings.HasPrefix(v, "SIP/2.0/TLS ") {
		t.Errorf("Via %q", v)
	}
}

// sipsSRV points _sips._tcp.example.test at sip.provider.test on f.
func sipsSRV(f *fakeSIP) *fakeDNS {
	return &fakeDNS{
		hosts: map[string][]netip.Addr{"sip.provider.test": ips("127.0.0.1")},
		srv:   map[string][]*net.SRV{"_sips._tcp.example.test": {{Target: "sip.provider.test.", Port: uint16(f.port()), Priority: 1}}},
	}
}

func TestSIPTLSNameEitherMatches(t *testing.T) {
	t.Run("SRV target", func(t *testing.T) {
		f := newTLSSIP(t, 90*24*time.Hour, replyWith(200, "OK"), "sip.provider.test")
		res := Check(context.Background(), Options{Host: "example.test", Transport: "tls", Timeout: 2 * time.Second, AllowPrivate: true, Resolver: sipsSRV(f)})
		if res.Status != probe.StatusHealthy {
			t.Fatalf("status %s: %s %+v", res.Status, res.Summary, res.Steps)
		}
		if st := tlsStep(t, res); !strings.Contains(st.Message, "matched sip.provider.test") {
			t.Errorf("TLS step should name the matched SRV target: %q", st.Message)
		}
	})
	t.Run("original domain", func(t *testing.T) {
		f := newTLSSIP(t, 90*24*time.Hour, replyWith(200, "OK"), "example.test")
		res := Check(context.Background(), Options{Host: "example.test", Transport: "tls", Timeout: 2 * time.Second, AllowPrivate: true, Resolver: sipsSRV(f)})
		if res.Status != probe.StatusHealthy {
			t.Fatalf("status %s: %s %+v", res.Status, res.Summary, res.Steps)
		}
		if st := tlsStep(t, res); strings.Contains(st.Message, "matched") {
			t.Errorf("domain match needs no note: %q", st.Message)
		}
	})
	t.Run("neither", func(t *testing.T) {
		f := newTLSSIP(t, 90*24*time.Hour, replyWith(200, "OK"), "other.test")
		res := Check(context.Background(), Options{Host: "example.test", Transport: "tls", Timeout: 2 * time.Second, AllowPrivate: true, Resolver: sipsSRV(f)})
		if res.Status != probe.StatusDown || !strings.Contains(tlsStep(t, res).Message, "hostname mismatch") {
			t.Fatalf("status %s: %+v", res.Status, res.Steps)
		}
	})
}
