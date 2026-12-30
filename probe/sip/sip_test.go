package sip

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/relayprobe/probe/probe"
)

const checkSlack = 250 * time.Millisecond

func optsFor(f *fakeSIP, transport string) Options {
	return Options{Host: f.addr, Transport: transport, Timeout: 2 * time.Second, AllowPrivate: true}
}

func optionsStep(t *testing.T, res probe.CheckResult) probe.StepResult {
	t.Helper()
	for _, s := range res.Steps {
		if s.Name == "SIP OPTIONS" {
			return s
		}
	}
	t.Fatalf("no SIP OPTIONS step: %+v", res.Steps)
	return probe.StepResult{}
}

func TestSIPGrading(t *testing.T) {
	cases := []struct {
		code int
		want probe.Status
		cov  probe.Coverage
	}{
		{200, probe.StatusHealthy, probe.CoverageFull},
		{401, probe.StatusHealthy, probe.CoverageReachability},
		{403, probe.StatusHealthy, probe.CoverageReachability},
		{407, probe.StatusHealthy, probe.CoverageReachability},
		{404, probe.StatusHealthy, probe.CoverageReachability},
		{405, probe.StatusHealthy, probe.CoverageReachability},
		{302, probe.StatusHealthy, probe.CoverageReachability},
		{603, probe.StatusHealthy, probe.CoverageReachability},
		{501, probe.StatusHealthy, probe.CoverageReachability},
		{500, probe.StatusDown, probe.CoverageReachability},
		{503, probe.StatusDown, probe.CoverageReachability},
	}
	for _, tc := range cases {
		t.Run(strconv.Itoa(tc.code), func(t *testing.T) {
			f := newTCPSIP(t, "127.0.0.1:0", replyWith(tc.code, "Reason"))
			res := Check(context.Background(), optsFor(f, "tcp"))
			if res.Status != tc.want || res.Coverage != tc.cov {
				t.Fatalf("%d: status %s coverage %q, want %s %q (%s)", tc.code, res.Status, res.Coverage, tc.want, tc.cov, res.Summary)
			}
			st := optionsStep(t, res)
			if st.Code != strconv.Itoa(tc.code) || !strings.Contains(st.Message, strconv.Itoa(tc.code)) {
				t.Errorf("step %+v does not show code %d", st, tc.code)
			}
			if tc.code == 401 || tc.code == 403 || tc.code == 407 {
				if !strings.Contains(st.Message, "auth/ACL active") {
					t.Errorf("step %q lacks auth note", st.Message)
				}
			}
			if res.TotalRTTMs < 0 || res.DurationMs < res.TotalRTTMs {
				t.Errorf("rtt %d duration %d", res.TotalRTTMs, res.DurationMs)
			}
		})
	}
}

func TestSIPSkips1xx(t *testing.T) {
	for _, tr := range []string{"udp", "tcp"} {
		t.Run(tr, func(t *testing.T) {
			resp := func(r sipRequest) []string {
				return []string{reply(r, 100, "Trying"), reply(r, 180, "Ringing"), reply(r, 200, "OK")}
			}
			var f *fakeSIP
			if tr == "udp" {
				f = newUDPSIP(t, "127.0.0.1:0", resp)
			} else {
				f = newTCPSIP(t, "127.0.0.1:0", resp)
			}
			res := Check(context.Background(), optsFor(f, tr))
			if res.Status != probe.StatusHealthy || res.Coverage != probe.CoverageFull {
				t.Fatalf("status %s coverage %q: %s", res.Status, res.Coverage, res.Summary)
			}
			if c := optionsStep(t, res).Code; c != "200" {
				t.Errorf("code %s, want 200", c)
			}
		})
	}
}

func TestSIPDiscardsUnmatched(t *testing.T) {
	mutations := map[string]func(r sipRequest) string{
		"call-id": func(r sipRequest) string {
			return strings.Replace(reply(r, 503, "Busy"), r.headers["call-id"], "other@elsewhere", 1)
		},
		"branch": func(r sipRequest) string {
			return strings.Replace(reply(r, 503, "Busy"), "branch=", "branch=x", 1)
		},
		"cseq": func(r sipRequest) string {
			return strings.Replace(reply(r, 503, "Busy"), "CSeq: 1 OPTIONS", "CSeq: 2 OPTIONS", 1)
		},
		"method": func(r sipRequest) string {
			return strings.Replace(reply(r, 503, "Busy"), "CSeq: 1 OPTIONS", "CSeq: 1 INVITE", 1)
		},
		"with-body": func(r sipRequest) string { // unmatched, with a body that looks like a status line
			m := strings.Replace(reply(r, 503, "Busy"), r.headers["call-id"], "other@elsewhere", 1)
			body := "SIP/2.0 500 Body\r\n\r\n"
			return strings.Replace(m, "Content-Length: 0\r\n\r\n", "Content-Length: "+strconv.Itoa(len(body))+"\r\n\r\n"+body, 1)
		},
	}
	for name, bad := range mutations {
		for _, tr := range []string{"udp", "tcp"} {
			t.Run(name+"/"+tr, func(t *testing.T) {
				resp := func(r sipRequest) []string { return []string{bad(r), reply(r, 200, "OK")} }
				var f *fakeSIP
				if tr == "udp" {
					f = newUDPSIP(t, "127.0.0.1:0", resp)
				} else {
					f = newTCPSIP(t, "127.0.0.1:0", resp)
				}
				res := Check(context.Background(), optsFor(f, tr))
				if res.Status != probe.StatusHealthy || res.Coverage != probe.CoverageFull {
					t.Fatalf("status %s coverage %q: %s %+v", res.Status, res.Coverage, res.Summary, res.Steps)
				}
			})
		}
	}
}

func TestSIPTimerA(t *testing.T) {
	f := newUDPSIP(t, "127.0.0.1:0", func(r sipRequest) []string {
		if r.n < 3 {
			return nil
		}
		return []string{reply(r, 200, "OK")}
	})
	opts := optsFor(f, "udp")
	opts.Timeout = 3 * time.Second
	res := Check(context.Background(), opts)
	if res.Status != probe.StatusHealthy {
		t.Fatalf("status %s: %s", res.Status, res.Summary)
	}
	reqs := f.requests()
	if len(reqs) != 3 {
		t.Fatalf("%d transmissions, want 3", len(reqs))
	}
	if reqs[1].raw != reqs[0].raw || reqs[2].raw != reqs[0].raw {
		t.Error("retransmissions differ from the original request")
	}
	g1, g2 := reqs[1].at.Sub(reqs[0].at), reqs[2].at.Sub(reqs[1].at)
	if g1 < 450*time.Millisecond || g1 > time.Second || g2 < 900*time.Millisecond || g2 > 1800*time.Millisecond {
		t.Errorf("retransmit gaps %v, %v; want ~500ms, ~1s", g1, g2)
	}
}

func TestSIPViaUsesLocalAddr(t *testing.T) {
	for _, tr := range []string{"udp", "tcp"} {
		t.Run(tr, func(t *testing.T) {
			var f *fakeSIP
			if tr == "udp" {
				f = newUDPSIP(t, "127.0.0.1:0", replyWith(200, "OK"))
			} else {
				f = newTCPSIP(t, "127.0.0.1:0", replyWith(200, "OK"))
			}
			res := Check(context.Background(), optsFor(f, tr))
			if res.Status != probe.StatusHealthy {
				t.Fatalf("status %s: %s", res.Status, res.Summary)
			}
			r := f.requests()[0]
			want := "SIP/2.0/" + strings.ToUpper(tr) + " " + r.from.String() + ";branch=z9hG4bK"
			if !strings.HasPrefix(r.headers["via"], want) || !strings.Contains(r.headers["via"], ";rport") {
				t.Errorf("Via %q, want prefix %q and rport", r.headers["via"], want)
			}
			if !strings.HasPrefix(r.raw, "OPTIONS sip:127.0.0.1:"+strconv.Itoa(f.port())+" SIP/2.0\r\n") {
				t.Errorf("request line: %q", strings.SplitN(r.raw, "\r\n", 2)[0])
			}
		})
	}
}

func TestSIPOversizedHeader(t *testing.T) {
	cases := map[string]func(r sipRequest) []string{
		"first-line": func(sipRequest) []string { return []string{"SIP/2.0 200 " + strings.Repeat("A", 17*1024)} },
		"header-block": func(r sipRequest) []string {
			m := reply(r, 200, "OK")
			pad := strings.Repeat("X-Pad: "+strings.Repeat("p", 1000)+"\r\n", 17)
			return []string{strings.Replace(m, "Content-Length", pad+"Content-Length", 1)}
		},
		"garbage": func(sipRequest) []string { return []string{"HTTP/1.1 400 Bad Request\r\n\r\n"} },
	}
	for name, resp := range cases {
		t.Run(name, func(t *testing.T) {
			f := newTCPSIP(t, "127.0.0.1:0", resp) // holds the connection open
			opts := optsFor(f, "tcp")
			opts.Timeout = 5 * time.Second
			start := time.Now()
			res := Check(context.Background(), opts)
			if el := time.Since(start); el > time.Second {
				t.Errorf("took %v; an over-long header must fail at once", el)
			}
			if res.Status != probe.StatusDown || !strings.Contains(optionsStep(t, res).Message, "malformed response") {
				t.Fatalf("status %s step %+v", res.Status, optionsStep(t, res))
			}
			if res.TotalRTTMs != 0 {
				t.Errorf("TotalRTTMs = %d, want 0 for a malformed response", res.TotalRTTMs)
			}
			if res.Coverage != probe.CoverageReachability {
				t.Errorf("coverage %q", res.Coverage)
			}
		})
	}
}

func TestSIPOnly1xxTimesOut(t *testing.T) {
	for _, tr := range []string{"udp", "tcp"} {
		t.Run(tr, func(t *testing.T) {
			resp := func(r sipRequest) []string { return []string{reply(r, 100, "Trying")} }
			var f *fakeSIP
			if tr == "udp" {
				f = newUDPSIP(t, "127.0.0.1:0", resp)
			} else {
				f = newTCPSIP(t, "127.0.0.1:0", resp)
			}
			opts := optsFor(f, tr)
			opts.Timeout = time.Second
			start := time.Now()
			res := Check(context.Background(), opts)
			if el := time.Since(start); el > opts.Timeout+checkSlack {
				t.Errorf("took %v", el)
			}
			if res.Status != probe.StatusDown {
				t.Fatalf("status %s: %s", res.Status, res.Summary)
			}
			if !strings.Contains(optionsStep(t, res).Message, "100 Trying") {
				t.Errorf("step should name the last provisional: %+v", optionsStep(t, res))
			}
		})
	}
}

func TestSIPSilentServerWithinDeadline(t *testing.T) {
	silent := func(sipRequest) []string { return nil }
	for _, tr := range []string{"udp", "tcp", "tls"} {
		t.Run(tr, func(t *testing.T) {
			var f *fakeSIP
			switch tr {
			case "udp":
				f = newUDPSIP(t, "127.0.0.1:0", silent)
			case "tcp":
				f = newTCPSIP(t, "127.0.0.1:0", silent)
			default:
				f = newTLSSIP(t, 90*24*time.Hour, silent)
			}
			opts := optsFor(f, tr)
			opts.Timeout = time.Second
			start := time.Now()
			res := Check(context.Background(), opts)
			if el := time.Since(start); el > opts.Timeout+checkSlack {
				t.Errorf("took %v", el)
			}
			if res.Status != probe.StatusDown || res.Coverage != probe.CoverageReachability {
				t.Fatalf("status %s coverage %q", res.Status, res.Coverage)
			}
			// No final response: no protocol RTT (the step keeps the wait).
			if res.TotalRTTMs != 0 {
				t.Errorf("TotalRTTMs = %d, want 0 without a final response", res.TotalRTTMs)
			}
			if st := optionsStep(t, res); st.RTTMs < 500 {
				t.Errorf("OPTIONS step RTTMs = %d, want the elapsed wait", st.RTTMs)
			}
		})
	}
}

func TestSIPEarlyReturnsSetCoverage(t *testing.T) {
	for _, o := range []Options{
		{Host: "sip.example.test", Transport: "sctp"},
		{Host: "sip.example.test:99999", Transport: "tcp"},
		{Host: "sip.example.test", Port: 70000, Transport: "tcp"},
		{Host: "bad host", Transport: "tcp"},
	} {
		res := Check(context.Background(), o)
		if res.Status != probe.StatusDown || res.Coverage != probe.CoverageReachability {
			t.Errorf("%+v: status %s coverage %q", o, res.Status, res.Coverage)
		}
	}
}

func TestSIPCleansServerText(t *testing.T) {
	f := newTCPSIP(t, "127.0.0.1:0", replyWith(200, "OK\x1b[31m\u202Eevil", "Server: Mock\u202EPBX\x07"))
	res := Check(context.Background(), optsFor(f, "tcp"))
	if res.Status != probe.StatusHealthy {
		t.Fatalf("status %s: %s", res.Status, res.Summary)
	}
	for _, s := range []string{optionsStep(t, res).Message, res.Summary} {
		if strings.ContainsAny(s, "\x1b\u202E\x07") {
			t.Errorf("unclean text %q", s)
		}
	}
	if !strings.Contains(optionsStep(t, res).Message, "MockPBX") {
		t.Errorf("server header missing: %q", optionsStep(t, res).Message)
	}
}

func TestSIPExplicitOptsPort(t *testing.T) {
	f := newTCPSIP(t, "127.0.0.1:0", replyWith(200, "OK"))
	dns := &fakeDNS{hosts: map[string][]netip.Addr{"example.test": ips("127.0.0.1")}}
	res := Check(context.Background(), Options{Host: "example.test", Port: f.port(), Transport: "tcp", Timeout: 2 * time.Second, AllowPrivate: true, Resolver: dns})
	if res.Status != probe.StatusHealthy {
		t.Fatalf("status %s: %s", res.Status, res.Summary)
	}
	if len(dns.calls()) != 0 {
		t.Errorf("SRV queried despite opts.Port: %v", dns.calls())
	}
}

func TestSIPSRV(t *testing.T) {
	t.Run("picks lowest priority then highest weight", func(t *testing.T) {
		f := newTCPSIP(t, "127.0.0.1:0", replyWith(200, "OK"))
		dns := &fakeDNS{
			hosts: map[string][]netip.Addr{"a.test": ips("127.0.0.1"), "b.test": ips("127.0.0.1"), "c.test": ips("127.0.0.1")},
			srv: map[string][]*net.SRV{"_sip._tcp.example.test": {
				{Target: "a.test.", Port: uint16(freePort(t)), Priority: 20, Weight: 100},
				{Target: "b.test.", Port: uint16(freePort(t)), Priority: 10, Weight: 10},
				{Target: "c.test.", Port: uint16(f.port()), Priority: 10, Weight: 60},
			}},
		}
		res := Check(context.Background(), Options{Host: "example.test", Transport: "tcp", Timeout: 2 * time.Second, AllowPrivate: true, Resolver: dns})
		if res.Status != probe.StatusHealthy || res.Coverage != probe.CoverageFull {
			t.Fatalf("status %s coverage %q: %s %+v", res.Status, res.Coverage, res.Summary, res.Steps)
		}
		var srvStep *probe.StepResult
		for i := range res.Steps {
			if res.Steps[i].Name == "SRV Lookup" {
				srvStep = &res.Steps[i]
			}
		}
		if srvStep == nil || !strings.Contains(srvStep.Message, "c.test:"+strconv.Itoa(f.port())) || strings.Contains(srvStep.Message, "c.test.") {
			t.Fatalf("SRV step %+v", srvStep)
		}
		r := f.requests()[0]
		if !strings.HasPrefix(r.raw, "OPTIONS sip:example.test SIP/2.0\r\n") || r.headers["to"] != "<sip:example.test>" {
			t.Errorf("request must address the original domain: %q / To %q", strings.SplitN(r.raw, "\r\n", 2)[0], r.headers["to"])
		}
	})

	t.Run("explicit port skips SRV", func(t *testing.T) {
		f := newTCPSIP(t, "127.0.0.1:0", replyWith(200, "OK"))
		dns := &fakeDNS{
			hosts: map[string][]netip.Addr{"example.test": ips("127.0.0.1"), "c.test": ips("10.0.0.5")},
			srv:   map[string][]*net.SRV{"_sip._tcp.example.test": {{Target: "c.test.", Port: 5060, Priority: 1}}},
		}
		res := Check(context.Background(), Options{Host: "example.test:" + strconv.Itoa(f.port()), Transport: "tcp", Timeout: 2 * time.Second, AllowPrivate: true, Resolver: dns})
		if res.Status != probe.StatusHealthy {
			t.Fatalf("status %s: %s", res.Status, res.Summary)
		}
		if len(dns.calls()) != 0 {
			t.Errorf("SRV queried despite explicit port: %v", dns.calls())
		}
	})

	t.Run("service names per transport", func(t *testing.T) {
		for tr, want := range map[string]string{"udp": "_sip._udp.example.test", "tcp": "_sip._tcp.example.test", "tls": "_sips._tcp.example.test"} {
			dns := &fakeDNS{}
			_ = Check(context.Background(), Options{Host: "example.test", Transport: tr, Timeout: time.Second, AllowPrivate: true, Resolver: dns})
			if c := dns.calls(); len(c) != 1 || c[0] != want {
				t.Errorf("%s: SRV queries %v, want [%s]", tr, c, want)
			}
		}
	})

	t.Run("no SRV falls back to default port", func(t *testing.T) {
		dns := &fakeDNS{hosts: map[string][]netip.Addr{"example.test": ips("127.0.0.1")}}
		res := Check(context.Background(), Options{Host: "example.test", Transport: "tls", Timeout: time.Second, AllowPrivate: true, Resolver: dns})
		if res.Target != "example.test:5061" {
			t.Errorf("target %q, want example.test:5061", res.Target)
		}
	})

	t.Run("SRV target 10.x blocked", func(t *testing.T) {
		dns := &fakeDNS{
			hosts: map[string][]netip.Addr{"example.test": ips("203.0.114.1"), "internal.test": ips("10.0.0.5")},
			srv:   map[string][]*net.SRV{"_sip._tcp.example.test": {{Target: "internal.test.", Port: 5060, Priority: 1}}},
		}
		res := Check(context.Background(), Options{Host: "example.test", Transport: "tcp", Timeout: time.Second, Resolver: dns})
		if res.Status != probe.StatusDown || !strings.Contains(res.Summary, "not allowed") {
			t.Fatalf("status %s: %s", res.Status, res.Summary)
		}
		if res.Coverage != probe.CoverageReachability {
			t.Errorf("coverage %q", res.Coverage)
		}
		for _, s := range res.Steps {
			if s.Name == "SIP OPTIONS" || s.Name == "Connect" {
				t.Errorf("dialled a blocked SRV target: %+v", s)
			}
		}
	})

	t.Run("SRV target link-local blocked even with AllowPrivate", func(t *testing.T) {
		dns := &fakeDNS{
			hosts: map[string][]netip.Addr{"meta.test": ips("169.254.169.254")},
			srv:   map[string][]*net.SRV{"_sip._udp.example.test": {{Target: "meta.test.", Port: 5060, Priority: 1}}},
		}
		res := Check(context.Background(), Options{Host: "example.test", Transport: "udp", Timeout: time.Second, AllowPrivate: true, Resolver: dns})
		if res.Status != probe.StatusDown || !strings.Contains(res.Summary, "not allowed") {
			t.Fatalf("status %s: %s", res.Status, res.Summary)
		}
	})

	t.Run("SRV target name is cleaned", func(t *testing.T) {
		dns := &fakeDNS{srv: map[string][]*net.SRV{"_sip._tcp.example.test": {{Target: "ev\u202Eil\x1b.test.", Port: 5060, Priority: 1}}}}
		res := Check(context.Background(), Options{Host: "example.test", Transport: "tcp", Timeout: time.Second, AllowPrivate: true, Resolver: dns})
		for _, s := range append([]string{res.Summary}, stepMessages(res)...) {
			if strings.ContainsAny(s, "\u202E\x1b") {
				t.Errorf("unclean %q", s)
			}
		}
	})

	t.Run("service declared unavailable", func(t *testing.T) {
		dns := &fakeDNS{srv: map[string][]*net.SRV{"_sip._tcp.example.test": {{Target: ".", Port: 0}}}}
		res := Check(context.Background(), Options{Host: "example.test", Transport: "tcp", Timeout: time.Second, AllowPrivate: true, Resolver: dns})
		if res.Status != probe.StatusDown || !strings.Contains(res.Summary, "not offered") {
			t.Fatalf("status %s: %s", res.Status, res.Summary)
		}
	})
}

func stepMessages(res probe.CheckResult) []string {
	var out []string
	for _, s := range res.Steps {
		out = append(out, s.Message)
	}
	return out
}

func TestSIPMultiAddress(t *testing.T) {
	skipUnlessLocal(t, "127.0.0.2")
	f := newTCPSIP(t, "127.0.0.1:0", replyWith(200, "OK"))
	// Nothing listens on 127.0.0.2 at that port.
	dns := &fakeDNS{hosts: map[string][]netip.Addr{"multi.test": ips("127.0.0.2", "127.0.0.1")}}
	res := Check(context.Background(), Options{Host: "multi.test:" + strconv.Itoa(f.port()), Transport: "tcp", Timeout: 2 * time.Second, AllowPrivate: true, Resolver: dns})
	if res.Status != probe.StatusWarn {
		t.Fatalf("status %s: %s", res.Status, res.Summary)
	}
	if !strings.Contains(res.Summary, "1 of 2 addresses failing: 127.0.0.2") {
		t.Errorf("summary %q", res.Summary)
	}
	if res.ResolvedIP != "127.0.0.1" || res.Coverage != probe.CoverageFull {
		t.Errorf("top-level %s coverage %q, want the passing address", res.ResolvedIP, res.Coverage)
	}
	if len(res.Addresses) != 2 || res.Addresses[0].Status != probe.StatusDown || res.Addresses[1].Status != probe.StatusHealthy {
		t.Errorf("addresses %+v", res.Addresses)
	}
}

func TestSIPAllAddressesFail(t *testing.T) {
	skipUnlessLocal(t, "127.0.0.2")
	p := freePort(t)
	dns := &fakeDNS{hosts: map[string][]netip.Addr{"multi.test": ips("127.0.0.1", "127.0.0.2")}}
	res := Check(context.Background(), Options{Host: "multi.test:" + strconv.Itoa(p), Transport: "tcp", Timeout: time.Second, AllowPrivate: true, Resolver: dns})
	if res.Status != probe.StatusDown || !strings.Contains(res.Summary, "all 2 addresses failing") || res.ResolvedIP != "127.0.0.1" {
		t.Fatalf("status %s ip %s: %s", res.Status, res.ResolvedIP, res.Summary)
	}
}

func TestSIPNoIPv6RouteIsUnknown(t *testing.T) {
	stubRoute(t, false)
	dns := &fakeDNS{hosts: map[string][]netip.Addr{"v6.test": ips("2001:db8::1")}}
	res := Check(context.Background(), Options{Host: "v6.test:5060", Transport: "udp", Timeout: time.Second, AllowPrivate: true, Resolver: dns})
	if res.Status != probe.StatusUnknown || res.Coverage != "" {
		t.Fatalf("status %s coverage %q: %s", res.Status, res.Coverage, res.Summary)
	}
	if len(res.Addresses) != 1 || res.Addresses[0].Status != probe.StatusUnknown {
		t.Errorf("addresses %+v", res.Addresses)
	}
}

func TestParseStatusLine(t *testing.T) {
	cases := map[string]int{
		"SIP/2.0 200 OK":           200,
		"SIP/2.0 401 Unauthorized": 401,
		"SIP/2.0 503 Unavailable":  503,
		"SIP/2.0 99 Low":           0,
		"SIP/2.0 700 High":         0,
		"garbage":                  0,
	}
	for line, want := range cases {
		code, _, ok := parseStatusLine(line)
		if ok != (want != 0) || (ok && code != want) {
			t.Errorf("parseStatusLine(%q) = %d %v, want %d", line, code, ok, want)
		}
	}
}

func TestSIPMatchedBodyNotRead(t *testing.T) {
	for _, cl := range []int{500, 100000} {
		t.Run(strconv.Itoa(cl), func(t *testing.T) {
			// Body announced but never sent, connection held open.
			f := newTCPSIP(t, "127.0.0.1:0", func(r sipRequest) []string {
				return []string{strings.Replace(reply(r, 200, "OK"), "Content-Length: 0", "Content-Length: "+strconv.Itoa(cl), 1)}
			})
			opts := optsFor(f, "tcp")
			opts.Timeout = 3 * time.Second
			start := time.Now()
			res := Check(context.Background(), opts)
			if el := time.Since(start); el > 500*time.Millisecond {
				t.Errorf("took %v: the matched response's body must not be awaited", el)
			}
			if res.Status != probe.StatusHealthy || res.Coverage != probe.CoverageFull {
				t.Fatalf("status %s coverage %q: %s", res.Status, res.Coverage, res.Summary)
			}
		})
	}
}

func TestSIPSkippedBodyTooLarge(t *testing.T) {
	f := newTCPSIP(t, "127.0.0.1:0", func(r sipRequest) []string {
		return []string{strings.Replace(reply(r, 100, "Trying"), "Content-Length: 0", "Content-Length: 70000", 1)}
	})
	opts := optsFor(f, "tcp")
	opts.Timeout = 3 * time.Second
	start := time.Now()
	res := Check(context.Background(), opts)
	if el := time.Since(start); el > time.Second {
		t.Errorf("took %v", el)
	}
	if res.Status != probe.StatusDown || !strings.Contains(optionsStep(t, res).Message, "malformed response") {
		t.Fatalf("status %s step %+v", res.Status, optionsStep(t, res))
	}
}

func TestSIPSlowDripHeadBounded(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		for _, b := range []byte("SIP/2.0 200 OK\r\nVia: SIP/2.0/TCP x;branch=z9hG4bK-dripdripdripdrip\r\nX-Slow: ") {
			if _, err := c.Write([]byte{b}); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		for { // then drip forever
			if _, err := c.Write([]byte("a")); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	opts := Options{Host: ln.Addr().String(), Transport: "tcp", Timeout: time.Second, AllowPrivate: true}
	start := time.Now()
	res := Check(context.Background(), opts)
	if el := time.Since(start); el > opts.Timeout+checkSlack {
		t.Errorf("took %v", el)
	}
	if res.Status != probe.StatusDown {
		t.Fatalf("status %s: %s", res.Status, res.Summary)
	}
}

func TestSIPDefaultPortDialled(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:5060")
	if err != nil {
		t.Skipf("cannot bind 127.0.0.1:5060: %v", err)
	}
	f := newStreamSIP(t, ln, replyWith(200, "OK"))
	dns := &fakeDNS{hosts: map[string][]netip.Addr{"example.test": ips("127.0.0.1")}}
	res := Check(context.Background(), Options{Host: "example.test", Transport: "tcp", Timeout: 2 * time.Second, AllowPrivate: true, Resolver: dns})
	if res.Status != probe.StatusHealthy || len(f.requests()) != 1 {
		t.Fatalf("status %s requests %d: %s", res.Status, len(f.requests()), res.Summary)
	}
	if res.Target != "example.test:5060" {
		t.Errorf("target %q", res.Target)
	}
}

func TestSIPUDPBareLF(t *testing.T) {
	f := newUDPSIP(t, "127.0.0.1:0", func(r sipRequest) []string {
		return []string{strings.ReplaceAll(reply(r, 200, "OK", "Server: LF-PBX"), "\r\n", "\n")}
	})
	res := Check(context.Background(), optsFor(f, "udp"))
	if res.Status != probe.StatusHealthy || !strings.Contains(optionsStep(t, res).Message, "LF-PBX") {
		t.Fatalf("status %s: %s %+v", res.Status, res.Summary, res.Steps)
	}
}

func TestSIPTimerEAfterProvisional(t *testing.T) {
	// 100 Trying to every transmission, never a final response. Timer E keeps
	// the running 500 ms timer, then resets to T2 (4 s): 2 transmissions in
	// 2.5 s instead of 3 (0, 0.5, 1.5 s) without the provisional.
	f := newUDPSIP(t, "127.0.0.1:0", func(r sipRequest) []string { return []string{reply(r, 100, "Trying")} })
	opts := optsFor(f, "udp")
	opts.Timeout = 2500 * time.Millisecond
	res := Check(context.Background(), opts)
	if res.Status != probe.StatusDown {
		t.Fatalf("status %s", res.Status)
	}
	if n := len(f.requests()); n != 2 {
		t.Errorf("%d transmissions, want 2 (T2 interval after a provisional)", n)
	}
}

func TestSIPMultiAddressKeepsPrimaryWarn(t *testing.T) {
	skipUnlessLocal(t, "127.0.0.2")
	f := newTLSSIP(t, 5*24*time.Hour, replyWith(200, "OK"), "multi.test") // expiring soon → warn
	dns := &fakeDNS{hosts: map[string][]netip.Addr{"multi.test": ips("127.0.0.1", "127.0.0.2")}}
	res := Check(context.Background(), Options{Host: "multi.test:" + strconv.Itoa(f.port()), Transport: "tls", Timeout: 2 * time.Second, AllowPrivate: true, Resolver: dns})
	if res.Status != probe.StatusWarn {
		t.Fatalf("status %s: %s", res.Status, res.Summary)
	}
	if !strings.Contains(res.Summary, "1 of 2 addresses failing: 127.0.0.2") || !strings.Contains(res.Summary, "Expiring soon") {
		t.Errorf("summary %q must name the failing address and the primary's warning", res.Summary)
	}
}

func TestSIPSRVLookupFailure(t *testing.T) {
	dns := &fakeDNS{srvErr: &net.DNSError{Err: "server misbehaving\x1b", Name: "_sip._tcp.example.test", IsTemporary: true},
		hosts: map[string][]netip.Addr{"example.test": ips("127.0.0.1")}}
	res := Check(context.Background(), Options{Host: "example.test", Transport: "tcp", Timeout: time.Second, AllowPrivate: true, Resolver: dns})
	var step *probe.StepResult
	for i := range res.Steps {
		if res.Steps[i].Name == "SRV Lookup" {
			step = &res.Steps[i]
		}
	}
	if step == nil || step.Status != probe.StatusHealthy || !strings.Contains(step.Message, "SRV lookup failed (") ||
		!strings.Contains(step.Message, "using default port") || strings.Contains(step.Message, "\x1b") {
		t.Fatalf("SRV step %+v", step)
	}
	if res.Target != "example.test:5060" {
		t.Errorf("target %q", res.Target)
	}
}

func TestSIPBlockedNameBeforeSRV(t *testing.T) {
	for _, h := range []string{"pbx.internal", "localhost"} {
		dns := &fakeDNS{}
		res := Check(context.Background(), Options{Host: h, Transport: "tcp", Timeout: time.Second, Resolver: dns})
		if res.Status != probe.StatusDown || !strings.Contains(res.Summary, "not allowed") {
			t.Errorf("%s: status %s: %s", h, res.Status, res.Summary)
		}
		if c := dns.calls(); len(c) != 0 {
			t.Errorf("%s: SRV queried for a blocked name: %v", h, c)
		}
	}
}
