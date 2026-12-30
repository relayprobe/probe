package turn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/relayprobe/probe/probe"
)

const (
	testRealm    = "relayprobe.test"
	testUser     = "alice"
	testPassword = "s3cr3t-🙂"
)

var testRelayed = netip.MustParseAddrPort("198.51.100.7:49152")

// --- scripted Allocate / Refresh handlers ---

func isAuthenticated(r fakeRequest) bool {
	_, ok := r.Attrs[attrMessageIntegrity]
	return ok
}

// allocErrorFor answers r with an Allocate error response.
func allocErrorFor(r fakeRequest, code int, reason string, extra ...stunAttr) []fakeReply {
	attrs := append([]stunAttr{errorCodeAttr(code, reason)}, extra...)
	return []fakeReply{{Data: stunMsg(stunMsgAllocateError, r.TxID, attrs...)}}
}

func challengeFor(r fakeRequest, nonce string) []fakeReply {
	return allocErrorFor(r, 401, "Unauthorized",
		stunAttr{typ: attrRealm, val: []byte(testRealm)},
		stunAttr{typ: attrNonce, val: []byte(nonce)})
}

func allocSuccessFor(r fakeRequest) []fakeReply {
	lt := make([]byte, 4)
	binary.BigEndian.PutUint32(lt, 600)
	return []fakeReply{{Data: stunMsg(stunMsgAllocateSuccess, r.TxID,
		xorAddrAttr(attrXORRelayedAddress, testRelayed, r.TxID),
		stunAttr{typ: attrLifetime, val: lt},
	)}}
}

// alternateAttr encodes ALTERNATE-SERVER (plain MAPPED-ADDRESS format, RFC 8489 §14.15).
func alternateAttr(ap netip.AddrPort) stunAttr {
	ip := ap.Addr().Unmap()
	raw := ip.AsSlice()
	v := make([]byte, 4+len(raw))
	v[1] = 0x01
	if ip.Is6() {
		v[1] = 0x02
	}
	binary.BigEndian.PutUint16(v[2:4], ap.Port())
	copy(v[4:], raw)
	return stunAttr{typ: attrAlternateServer, val: v}
}

// authFlow: unauthenticated → 401 challenge (nonce-1); authenticated → final(r, nth authenticated request).
func authFlow(final func(r fakeRequest, n int) []fakeReply) fakeHandler {
	n := 0
	return func(r fakeRequest) []fakeReply {
		if !isAuthenticated(r) {
			return challengeFor(r, "nonce-1")
		}
		n++
		return final(r, n)
	}
}

func refreshOK(r fakeRequest) []fakeReply {
	return []fakeReply{{Data: stunMsg(stunMsgRefreshSuccess, r.TxID, stunAttr{typ: attrLifetime, val: []byte{0, 0, 0, 0}})}}
}

// newTxn connects a UDP txn to s with the given budget.
func newTxn(t *testing.T, s *fakeServer, budget time.Duration) *txn {
	t.Helper()
	conn, err := net.Dial("udp", s.addr())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return &txn{conn: conn, udp: true, deadline: time.Now().Add(budget)}
}

func testCreds() *creds { return &creds{username: testUser, password: testPassword} }

type allocRow struct {
	name      string
	withCreds bool
	handler   fakeHandler // Allocate handler; nil = silent
	status    probe.Status
	cov       probe.Coverage
	code      string
	msg       string
	wantAlloc bool
	wantAuth  bool // allocation authenticated (release carries MESSAGE-INTEGRITY)
	authReqs  int  // expected authenticated Allocate requests; -1 = don't check
}

func allocRows() []allocRow {
	return []allocRow{
		{
			name: "no creds 401", handler: func(r fakeRequest) []fakeReply { return challengeFor(r, "nonce-1") },
			status: probe.StatusHealthy, cov: probe.CoverageReachability, code: "401 AUTH", msg: "relay not verified", authReqs: 0,
		},
		{
			name: "no creds success (open relay)", handler: allocSuccessFor,
			status: probe.StatusWarn, cov: probe.CoverageAllocation, code: "OK", msg: "unauthenticated", wantAlloc: true, authReqs: 0,
		},
		{
			name: "creds 401 then success", withCreds: true,
			handler: authFlow(func(r fakeRequest, _ int) []fakeReply { return allocSuccessFor(r) }),
			status:  probe.StatusHealthy, cov: probe.CoverageAllocation, code: "OK", msg: "relay allocated", wantAlloc: true, wantAuth: true, authReqs: 1,
		},
		{
			name: "creds but unauthenticated success", withCreds: true, handler: allocSuccessFor,
			status: probe.StatusWarn, cov: probe.CoverageAllocation, code: "OK", msg: "unauthenticated", wantAlloc: true, authReqs: 0,
		},
		{
			name: "438 then success", withCreds: true,
			handler: authFlow(func(r fakeRequest, n int) []fakeReply {
				if n == 1 {
					return allocErrorFor(r, 438, "Stale Nonce", stunAttr{typ: attrNonce, val: []byte("nonce-2")}, stunAttr{typ: attrRealm, val: []byte(testRealm)})
				}
				if string(r.Attrs[attrNonce]) != "nonce-2" {
					return allocErrorFor(r, 438, "Stale Nonce", stunAttr{typ: attrNonce, val: []byte("nonce-2")})
				}
				return allocSuccessFor(r)
			}),
			status: probe.StatusHealthy, cov: probe.CoverageAllocation, code: "OK", wantAlloc: true, wantAuth: true, authReqs: 2,
		},
		{
			name: "438 twice", withCreds: true,
			handler: authFlow(func(r fakeRequest, _ int) []fakeReply {
				return allocErrorFor(r, 438, "Stale Nonce", stunAttr{typ: attrNonce, val: []byte("nonce-x")})
			}),
			status: probe.StatusDown, cov: probe.CoverageReachability, code: "438", authReqs: 2,
		},
		{
			name: "401 after creds", withCreds: true,
			handler: authFlow(func(r fakeRequest, _ int) []fakeReply { return challengeFor(r, "nonce-1") }),
			status:  probe.StatusDown, cov: probe.CoverageReachability, code: "401", msg: "credentials rejected", authReqs: 1,
		},
		{
			name: "441 wrong credentials", withCreds: true,
			handler: authFlow(func(r fakeRequest, _ int) []fakeReply { return allocErrorFor(r, 441, "Wrong Credentials") }),
			status:  probe.StatusDown, cov: probe.CoverageReachability, code: "441", msg: "credentials rejected", authReqs: 1,
		},
		{
			name: "401 challenge missing realm/nonce", withCreds: true,
			handler: func(r fakeRequest) []fakeReply { return allocErrorFor(r, 401, "Unauthorized") },
			status:  probe.StatusDown, cov: probe.CoverageReachability, code: "401", msg: "malformed", authReqs: 0,
		},
		{
			name: "403 forbidden", handler: func(r fakeRequest) []fakeReply { return allocErrorFor(r, 403, "Forbidden") },
			status: probe.StatusDown, cov: probe.CoverageReachability, code: "403", msg: "403", authReqs: 0,
		},
		{
			name: "403 after auth", withCreds: true,
			handler: authFlow(func(r fakeRequest, _ int) []fakeReply { return allocErrorFor(r, 403, "Forbidden") }),
			status:  probe.StatusDown, cov: probe.CoverageReachability, code: "403", msg: "Forbidden", authReqs: 1,
		},
		{
			name: "442 unsupported transport", handler: func(r fakeRequest) []fakeReply { return allocErrorFor(r, 442, "Unsupported Transport Protocol") },
			status: probe.StatusDown, cov: probe.CoverageReachability, code: "442", msg: "442", authReqs: 0,
		},
		{
			name: "508 insufficient capacity", withCreds: true,
			handler: authFlow(func(r fakeRequest, _ int) []fakeReply { return allocErrorFor(r, 508, "Insufficient Capacity") }),
			status:  probe.StatusDown, cov: probe.CoverageReachability, code: "508", msg: "508", authReqs: 1,
		},
		{
			name: "486 quota", withCreds: true,
			handler: authFlow(func(r fakeRequest, _ int) []fakeReply { return allocErrorFor(r, 486, "Allocation Quota Reached") }),
			status:  probe.StatusWarn, cov: probe.CoverageReachability, code: "486", msg: "quota reached", authReqs: 1,
		},
		{
			name: "allocate timeout", withCreds: true, handler: nil,
			status: probe.StatusDown, cov: probe.CoverageReachability, code: "TIMEOUT", msg: "TURN service not answering", authReqs: 0,
		},
		{
			name: "unknown code 599", handler: func(r fakeRequest) []fakeReply { return allocErrorFor(r, 599, "Weird") },
			status: probe.StatusDown, cov: probe.CoverageReachability, code: "599", msg: "599", authReqs: 0,
		},
		{
			name: "success without relayed address", handler: func(r fakeRequest) []fakeReply {
				return []fakeReply{{Data: stunMsg(stunMsgAllocateSuccess, r.TxID)}}
			},
			status: probe.StatusDown, cov: probe.CoverageReachability, code: "MALFORMED", msg: "malformed", wantAlloc: true, authReqs: 0,
		},
	}
}

// runAllocRow runs one row against a fresh fake server and returns the
// server and allocate's results.
func runAllocRow(t *testing.T, row allocRow) (*fakeServer, *txn, *allocation, probe.StepResult, probe.Coverage, *netip.AddrPort) {
	t.Helper()
	s := newFakeUDPServer(t)
	if row.handler != nil {
		s.handle(stunMsgAllocateRequest, row.handler)
	}
	s.handle(stunMsgRefreshRequest, refreshOK)
	tx := newTxn(t, s, 1200*time.Millisecond)
	var c *creds
	if row.withCreds {
		c = testCreds()
	}
	a, step, cov, alt := allocate(tx, 0x01, c)
	return s, tx, a, step, cov, alt
}

func TestAllocateGrading(t *testing.T) {
	for _, row := range allocRows() {
		t.Run(row.name, func(t *testing.T) {
			s, _, a, step, cov, alt := runAllocRow(t, row)
			if step.Status != row.status || cov != row.cov || step.Code != row.code {
				t.Fatalf("got (%s, %s, %q) %q; want (%s, %s, %q)", step.Status, cov, step.Code, step.Message, row.status, row.cov, row.code)
			}
			if step.Name != "TURN Allocate" {
				t.Errorf("step name = %q", step.Name)
			}
			if row.msg != "" && !strings.Contains(step.Message, row.msg) {
				t.Errorf("message %q does not contain %q", step.Message, row.msg)
			}
			if alt != nil {
				t.Errorf("unexpected alternate %v", *alt)
			}
			if (a != nil) != row.wantAlloc {
				t.Fatalf("allocation = %+v, want present=%v", a, row.wantAlloc)
			}
			if a != nil && (a.creds != nil) != row.wantAuth {
				t.Errorf("allocation creds present = %v, want %v", a.creds != nil, row.wantAuth)
			}
			if a != nil && step.Status != probe.StatusDown {
				if a.relayed != testRelayed || a.lifetime != 600 {
					t.Errorf("allocation = relayed %v lifetime %d", a.relayed, a.lifetime)
				}
			}
			if row.authReqs >= 0 {
				n := 0
				for _, r := range s.requests(stunMsgAllocateRequest) {
					if isAuthenticated(r) {
						n++
					}
				}
				if n != row.authReqs {
					t.Errorf("authenticated Allocate requests = %d, want %d", n, row.authReqs)
				}
			}
			if a != nil && a.creds != nil && a.creds.nonce != "nonce-2" && row.authReqs == 2 {
				t.Errorf("allocation nonce = %q, want the refreshed nonce", a.creds.nonce)
			}
		})
	}
}

func TestAllocateCleansReason(t *testing.T) {
	for _, tc := range []struct{ code int }{{403}, {486}, {599}} {
		s := newFakeUDPServer(t)
		reason := "evil\x1b[31m\u202e" + strings.Repeat("x", 300)
		s.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply { return allocErrorFor(r, tc.code, reason) })
		_, step, _, _ := allocate(newTxn(t, s, time.Second), 0x01, nil)
		if strings.ContainsAny(step.Message, "\x1b\u202e") {
			t.Errorf("%d: control runes in %q", tc.code, step.Message)
		}
		if strings.Count(step.Message, "x") > maxReasonRunes {
			t.Errorf("%d: reason not capped (%d runes)", tc.code, len([]rune(step.Message)))
		}
	}
}

func TestServerTextRedactsBeforeCap(t *testing.T) {
	pad := strings.Repeat("x", maxReasonRunes-3)
	for name, reason := range map[string]string{
		"padded":           pad + testPassword,
		"split by ESC":     "bad " + testPassword[:3] + "\x1b" + testPassword[3:],
		"split by RLO":     "bad " + testPassword[:2] + "\u202e" + testPassword[2:],
		"padded and split": pad + testPassword[:3] + "\x07" + testPassword[3:],
	} {
		got := serverText(reason, testPassword)
		if strings.Contains(got, testPassword[:3]) {
			t.Errorf("%s: %q leaks a password prefix", name, got)
		}
		if n := len([]rune(got)); n > maxReasonRunes {
			t.Errorf("%s: %d runes, want ≤ %d", name, n, maxReasonRunes)
		}
	}
}

func TestDialAlternateCleansTLSText(t *testing.T) {
	// The certificate's CommonName (shown as the issuer in the TLS step) carries
	// control runes; the step messages must not.
	pool := x509.NewCertPool()
	_, cert := testCertWithPool(t, pool, "localhost")
	key := cert.PrivateKey
	tmpl := *cert.Leaf
	tmpl.Subject.CommonName = "evil\x1b[31m\u202eCA"
	tmpl.RawSubject, tmpl.RawIssuer = nil, nil
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, cert.Leaf.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool = x509.NewCertPool()
	pool.AddCert(leaf)
	setTestRootCAs(t, pool)
	alt := newFakeTLSServer(t, goodOrOther(tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}))

	for _, host := range []string{"localhost", "other.test"} { // success and handshake failure
		parsed := ParsedURL{Scheme: "turns", Host: host, Port: 5349, Transport: "tls"}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		tx, steps := dialAlternate(ctx, parsed, netip.MustParseAddr("127.0.0.1"), netip.MustParseAddrPort(alt.addr()), Options{AllowPrivate: true, Timeout: time.Second})
		cancel()
		if tx != nil {
			tx.conn.Close()
		}
		if len(steps) == 0 {
			t.Fatalf("%s: no steps", host)
		}
		for _, st := range steps {
			if strings.ContainsAny(st.Message, "\x1b\u202e") {
				t.Errorf("%s: control runes in %q", host, st.Message)
			}
		}
	}
}

func TestAllocateRequestedFamily(t *testing.T) {
	for _, fam := range []byte{0x01, 0x02} {
		s := newFakeUDPServer(t)
		s.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply { return challengeFor(r, "n") })
		tx := newTxn(t, s, time.Second)
		allocate(tx, fam, nil)
		reqs := s.requests(stunMsgAllocateRequest)
		if len(reqs) != 1 {
			t.Fatalf("family %d: %d requests", fam, len(reqs))
		}
		v, ok := reqs[0].Attrs[attrRequestedAddressFamily]
		switch {
		case fam == 0x01 && ok:
			t.Errorf("IPv4: REQUESTED-ADDRESS-FAMILY must be omitted, got %x", v)
		case fam == 0x02 && (!ok || len(v) != 4 || v[0] != 0x02):
			t.Errorf("IPv6: REQUESTED-ADDRESS-FAMILY = %x (present %v)", v, ok)
		}
		if tr := reqs[0].Attrs[attrRequestedTransport]; len(tr) != 4 || tr[0] != 17 {
			t.Errorf("REQUESTED-TRANSPORT = %x", tr)
		}
	}
}

func TestAllocateIPv6FamilyFallback(t *testing.T) {
	// 440 for an IPv6 REQUESTED-ADDRESS-FAMILY → one retry without it (IPv4).
	v6Rejecting := func(r fakeRequest) []fakeReply {
		if _, v6 := r.Attrs[attrRequestedAddressFamily]; v6 {
			return allocErrorFor(r, 440, "Address Family not Supported")
		}
		return allocSuccessFor(r)
	}
	cases := map[string]struct {
		c       *creds
		handler fakeHandler
		reqs    int
	}{
		"unauthenticated":      {nil, v6Rejecting, 2},
		"after auth challenge": {testCreds(), authFlow(func(r fakeRequest, _ int) []fakeReply { return v6Rejecting(r) }), 3},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := newFakeUDPServer(t)
			s.handle(stunMsgAllocateRequest, tc.handler)
			a, step, cov, _ := allocate(newTxn(t, s, time.Second), 0x02, tc.c)
			if a == nil || a.relayed != testRelayed || cov != probe.CoverageAllocation || step.Status == probe.StatusDown {
				t.Fatalf("got alloc %+v step %+v cov %s", a, step, cov)
			}
			reqs := s.requests(stunMsgAllocateRequest)
			if len(reqs) != tc.reqs {
				t.Fatalf("Allocate requests = %d, want %d", len(reqs), tc.reqs)
			}
			if _, v6 := reqs[len(reqs)-1].Attrs[attrRequestedAddressFamily]; v6 {
				t.Error("retry still carries REQUESTED-ADDRESS-FAMILY")
			}
		})
	}

	// 440 for IPv4 (no attribute) is not retried: down.
	s := newFakeUDPServer(t)
	s.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply { return allocErrorFor(r, 440, "Address Family not Supported") })
	_, step, _, _ := allocate(newTxn(t, s, time.Second), 0x01, nil)
	if step.Status != probe.StatusDown || len(s.requests(stunMsgAllocateRequest)) != 1 {
		t.Errorf("IPv4 440: step %+v, requests %d", step, len(s.requests(stunMsgAllocateRequest)))
	}
	// A second 440 after the fallback is not retried again.
	s = newFakeUDPServer(t)
	s.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply { return allocErrorFor(r, 440, "Address Family not Supported") })
	_, step, _, _ = allocate(newTxn(t, s, time.Second), 0x02, nil)
	if step.Status != probe.StatusDown || len(s.requests(stunMsgAllocateRequest)) != 2 {
		t.Errorf("440 twice: step %+v, requests %d", step, len(s.requests(stunMsgAllocateRequest)))
	}
}

// TestAllocate420UnknownFamily: a server that does not know
// REQUESTED-ADDRESS-FAMILY answers 420 listing 0x0017 — same IPv4 retry as 440.
func TestAllocate420UnknownFamily(t *testing.T) {
	unknown := func(attrs ...uint16) stunAttr {
		v := make([]byte, 0, 2*len(attrs))
		for _, a := range attrs {
			v = binary.BigEndian.AppendUint16(v, a)
		}
		return stunAttr{typ: attrUnknownAttributes, val: v}
	}
	v6Unknown := func(r fakeRequest) []fakeReply {
		if _, v6 := r.Attrs[attrRequestedAddressFamily]; v6 {
			return allocErrorFor(r, 420, "Unknown Attribute", unknown(0x8022, attrRequestedAddressFamily))
		}
		return allocSuccessFor(r)
	}
	for name, tc := range map[string]struct {
		c       *creds
		handler fakeHandler
		reqs    int
	}{
		"unauthenticated":      {nil, v6Unknown, 2},
		"after auth challenge": {testCreds(), authFlow(func(r fakeRequest, _ int) []fakeReply { return v6Unknown(r) }), 3},
	} {
		t.Run(name, func(t *testing.T) {
			s := newFakeUDPServer(t)
			s.handle(stunMsgAllocateRequest, tc.handler)
			a, step, cov, _ := allocate(newTxn(t, s, time.Second), 0x02, tc.c)
			if a == nil || cov != probe.CoverageAllocation || step.Status == probe.StatusDown {
				t.Fatalf("got alloc %+v step %+v cov %s", a, step, cov)
			}
			if n := len(s.requests(stunMsgAllocateRequest)); n != tc.reqs {
				t.Fatalf("Allocate requests = %d, want %d", n, tc.reqs)
			}
		})
	}
	// 420 naming some other attribute is not retried: down.
	s := newFakeUDPServer(t)
	s.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply {
		return allocErrorFor(r, 420, "Unknown Attribute", unknown(0x8022))
	})
	_, step, _, _ := allocate(newTxn(t, s, time.Second), 0x02, nil)
	if step.Status != probe.StatusDown || len(s.requests(stunMsgAllocateRequest)) != 1 {
		t.Errorf("420 other: step %+v, requests %d", step, len(s.requests(stunMsgAllocateRequest)))
	}
}

func TestAllocateTryAlternate(t *testing.T) {
	want := netip.MustParseAddrPort("192.0.2.10:3479")
	for _, withCreds := range []bool{false, true} {
		s := newFakeUDPServer(t)
		s.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply {
			if withCreds && !isAuthenticated(r) {
				return challengeFor(r, "n")
			}
			return allocErrorFor(r, 300, "Try Alternate", alternateAttr(want))
		})
		tx := newTxn(t, s, time.Second)
		var c *creds
		if withCreds {
			c = testCreds()
		}
		a, step, cov, alt := allocate(tx, 0x01, c)
		if a != nil || alt == nil || *alt != want {
			t.Fatalf("creds=%v: alloc %v alt %v, want alt %v", withCreds, a, alt, want)
		}
		if step.Code != "300" || step.Status == probe.StatusDown || cov != probe.CoverageReachability {
			t.Errorf("creds=%v: step %+v cov %s", withCreds, step, cov)
		}
		if !strings.Contains(step.Message, "redirected to "+want.String()) {
			t.Errorf("message %q", step.Message)
		}
	}

	// 300 without ALTERNATE-SERVER is malformed.
	s := newFakeUDPServer(t)
	s.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply { return allocErrorFor(r, 300, "Try Alternate") })
	_, step, cov, alt := allocate(newTxn(t, s, time.Second), 0x01, nil)
	if alt != nil || step.Status != probe.StatusDown || cov != probe.CoverageReachability {
		t.Errorf("300 without ALTERNATE-SERVER: step %+v cov %s alt %v", step, cov, alt)
	}
}

func refreshLifetimeZero(r fakeRequest) bool {
	v, ok := r.Attrs[attrLifetime]
	return ok && len(v) == 4 && binary.BigEndian.Uint32(v) == 0
}

func TestReleaseAlwaysSent(t *testing.T) {
	for _, row := range allocRows() {
		if !row.wantAlloc {
			continue
		}
		t.Run(row.name, func(t *testing.T) {
			s, tx, a, _, _, _ := runAllocRow(t, row)
			if a == nil {
				t.Fatal("no allocation")
			}
			step := release(tx, a)
			if step.Name != "Release Allocation" || step.Status != probe.StatusHealthy {
				t.Errorf("release step %+v", step)
			}
			refs := s.requests(stunMsgRefreshRequest)
			if len(refs) != 1 || !refreshLifetimeZero(refs[0]) {
				t.Fatalf("Refresh requests = %d, LIFETIME 0 = %v", len(refs), len(refs) == 1 && refreshLifetimeZero(refs[0]))
			}
			if isAuthenticated(refs[0]) != row.wantAuth {
				t.Errorf("Refresh MESSAGE-INTEGRITY present = %v, want %v", isAuthenticated(refs[0]), row.wantAuth)
			}
			if row.wantAuth && string(refs[0].Attrs[attrUsername]) != testUser {
				t.Errorf("Refresh USERNAME = %q", refs[0].Attrs[attrUsername])
			}
		})
	}
}

func TestReleaseStaleNonceAndFailures(t *testing.T) {
	a := func() *allocation {
		return &allocation{relayed: testRelayed, lifetime: 600,
			creds: &creds{username: testUser, password: testPassword, realm: testRealm, nonce: "nonce-1"}}
	}

	// 438 → one retry with the new nonce.
	s := newFakeUDPServer(t)
	s.handle(stunMsgRefreshRequest, func(r fakeRequest) []fakeReply {
		if string(r.Attrs[attrNonce]) != "nonce-2" {
			return []fakeReply{{Data: stunMsg(stunMsgRefreshError, r.TxID, errorCodeAttr(438, "Stale Nonce"), stunAttr{typ: attrNonce, val: []byte("nonce-2")})}}
		}
		return refreshOK(r)
	})
	if step := release(newTxn(t, s, time.Second), a()); step.Status != probe.StatusHealthy {
		t.Errorf("438 then ok: %+v", step)
	}
	if n := len(s.requests(stunMsgRefreshRequest)); n != 2 {
		t.Errorf("Refresh requests = %d, want 2", n)
	}

	// Persistent 438 / other error / silence → warn, never down, at most 2 requests.
	cases := map[string]fakeHandler{
		"438 twice": func(r fakeRequest) []fakeReply {
			return []fakeReply{{Data: stunMsg(stunMsgRefreshError, r.TxID, errorCodeAttr(438, "Stale Nonce"), stunAttr{typ: attrNonce, val: []byte("nonce-x")})}}
		},
		"437 mismatch": func(r fakeRequest) []fakeReply {
			return []fakeReply{{Data: stunMsg(stunMsgRefreshError, r.TxID, errorCodeAttr(437, "Allocation Mismatch"))}}
		},
		"silent": nil,
	}
	for name, h := range cases {
		s := newFakeUDPServer(t)
		if h != nil {
			s.handle(stunMsgRefreshRequest, h)
		}
		begin := time.Now()
		step := release(newTxn(t, s, 600*time.Millisecond), a())
		if el := time.Since(begin); el > 600*time.Millisecond+250*time.Millisecond {
			t.Errorf("%s: release took %v, beyond budget + 250 ms", name, el)
		}
		if step.Name != "Release Allocation" || step.Status != probe.StatusWarn {
			t.Errorf("%s: release step %+v, want warn", name, step)
		}
		if strings.Contains(step.Message, testPassword) {
			t.Errorf("%s: password leaked: %q", name, step.Message)
		}
	}
}

func TestReleaseDoesNotChangeVerdict(t *testing.T) {
	steps := []probe.StepResult{
		{Name: "STUN Binding", Status: probe.StatusHealthy},
		{Name: "TURN Allocate", Status: probe.StatusHealthy},
		{Name: "Release Allocation", Status: probe.StatusWarn},
	}
	if got := overallStatus(steps); got != probe.StatusHealthy {
		t.Errorf("overallStatus = %s, want healthy (release is a note)", got)
	}
}

func TestNoCredentialLeak(t *testing.T) {
	// A hostile server echoing the password in its reason phrase.
	echo := func(r fakeRequest, _ int) []fakeReply { return allocErrorFor(r, 441, "bad "+testPassword) }
	rows := append(allocRows(), allocRow{name: "echo", withCreds: true, handler: authFlow(echo), authReqs: -1})
	for _, row := range rows {
		row := row
		row.withCreds = true
		_, tx, a, step, _, _ := runAllocRow(t, row)
		if strings.Contains(step.Message, testPassword) || strings.Contains(step.Code, testPassword) {
			t.Errorf("%s: allocate step leaks password: %+v", row.name, step)
		}
		if a != nil {
			if rs := release(tx, a); strings.Contains(rs.Message, testPassword) {
				t.Errorf("%s: release step leaks password: %+v", row.name, rs)
			}
		}
	}

	// A password that is a word of our own wording is not "redacted" out of it.
	for _, pw := range []string{"relay", "auth", "open", "server"} {
		s := newFakeUDPServer(t)
		s.handle(stunMsgAllocateRequest, authFlow(func(r fakeRequest, _ int) []fakeReply { return allocSuccessFor(r) }))
		s.handle(stunMsgRefreshRequest, refreshOK)
		tx := newTxn(t, s, time.Second)
		_, step, _, _ := allocate(tx, 0x01, &creds{username: testUser, password: pw})
		if strings.Contains(step.Message, "[redacted]") {
			t.Errorf("password %q mangled our message: %q", pw, step.Message)
		}
	}

	// Check level (no relay involved): 401 → 441.
	s := newFakeUDPServer(t)
	s.handle(stunMsgBindingRequest, bindingOK(netip.MustParseAddrPort("203.0.113.42:54321")))
	s.handle(stunMsgAllocateRequest, authFlow(echo))
	res := Check(context.Background(), Options{URL: "turn:" + s.addr(), Username: testUser, Credential: testPassword, Timeout: 2 * time.Second, AllowPrivate: true})
	if res.Status != probe.StatusDown {
		t.Errorf("Check status = %s", res.Status)
	}
	if strings.Contains(res.Summary, testPassword) {
		t.Errorf("summary leaks password: %q", res.Summary)
	}
	for _, st := range res.Steps {
		if strings.Contains(st.Message, testPassword) {
			t.Errorf("step %q leaks password: %q", st.Name, st.Message)
		}
	}
}

// --- Try Alternate at Check level (no credentials, so no relay test) ---

func TestTryAlternate(t *testing.T) {
	mapped := netip.MustParseAddrPort("203.0.113.42:54321")

	t.Run("udp redirect, result from alternate", func(t *testing.T) {
		alt := newFakeUDPServer(t)
		alt.handle(stunMsgAllocateRequest, allocSuccessFor) // open relay on the alternate
		alt.handle(stunMsgRefreshRequest, refreshOK)
		altAP := netip.MustParseAddrPort(alt.addr())

		first := newFakeUDPServer(t)
		first.handle(stunMsgBindingRequest, bindingOK(mapped))
		first.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply {
			return allocErrorFor(r, 300, "Try Alternate", alternateAttr(altAP))
		})

		res := Check(context.Background(), Options{URL: "turn:" + first.addr(), Timeout: 2 * time.Second, AllowPrivate: true})
		if res.Status != probe.StatusWarn || res.Coverage != probe.CoverageAllocation {
			t.Fatalf("got %s/%s %q: %+v", res.Status, res.Coverage, res.Summary, res.Steps)
		}
		if !strings.Contains(res.Summary, "redirected to "+altAP.String()) {
			t.Errorf("summary %q lacks redirect note", res.Summary)
		}
		if res.RelayIP != testRelayed.String() {
			t.Errorf("RelayIP = %q", res.RelayIP)
		}
		if n := len(alt.requests(stunMsgAllocateRequest)); n != 1 {
			t.Errorf("alternate Allocate requests = %d", n)
		}
		if refs := alt.requests(stunMsgRefreshRequest); len(refs) != 1 || !refreshLifetimeZero(refs[0]) {
			t.Errorf("alternate Refresh requests = %d", len(refs))
		}
		if n := len(first.requests(stunMsgRefreshRequest)); n != 0 {
			t.Errorf("original got %d Refresh requests", n)
		}
	})

	t.Run("open relay ignoring Refresh stays within Timeout + 250 ms", func(t *testing.T) {
		s := newFakeUDPServer(t)
		s.handle(stunMsgBindingRequest, bindingOK(mapped))
		s.handle(stunMsgAllocateRequest, allocSuccessFor) // no Refresh handler
		const timeout = time.Second
		begin := time.Now()
		res := Check(context.Background(), Options{URL: "turn:" + s.addr(), Timeout: timeout, AllowPrivate: true})
		if el := time.Since(begin); el > timeout+250*time.Millisecond {
			t.Errorf("Check took %v, want ≤ %v", el, timeout+250*time.Millisecond)
		}
		if res.Status != probe.StatusWarn || res.Coverage != probe.CoverageAllocation {
			t.Errorf("got %s/%s; the failed release must not change the verdict: %+v", res.Status, res.Coverage, res.Steps)
		}
		if !hasStep(res.Steps, "Release Allocation", probe.StatusWarn, "release not confirmed") {
			t.Errorf("want a warn release step: %+v", res.Steps)
		}
	})

	t.Run("second redirect is not followed", func(t *testing.T) {
		alt := newFakeUDPServer(t)
		first := newFakeUDPServer(t)
		altAP := netip.MustParseAddrPort(alt.addr())
		firstAP := netip.MustParseAddrPort(first.addr())
		alt.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply {
			return allocErrorFor(r, 300, "Try Alternate", alternateAttr(firstAP))
		})
		first.handle(stunMsgBindingRequest, bindingOK(mapped))
		first.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply {
			return allocErrorFor(r, 300, "Try Alternate", alternateAttr(altAP))
		})
		res := Check(context.Background(), Options{URL: "turn:" + first.addr(), Timeout: 2 * time.Second, AllowPrivate: true})
		// Our one-redirect limit, not a server failure: warn, not down.
		if res.Status != probe.StatusWarn || res.Coverage != probe.CoverageReachability {
			t.Fatalf("got %s/%s %q", res.Status, res.Coverage, res.Summary)
		}
		if !hasStep(res.Steps, stepAllocate, probe.StatusWarn, "redirected twice; only one redirect is followed") {
			t.Errorf("steps %+v", res.Steps)
		}
		if n := len(first.requests(stunMsgAllocateRequest)); n != 1 {
			t.Errorf("original Allocate requests = %d, want 1", n)
		}
	})

	t.Run("blocked alternate", func(t *testing.T) {
		parsed := ParsedURL{Scheme: "turn", Host: "turn.example.com", Port: 3478, Transport: "udp"}
		public, loopback := netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("127.0.0.1")
		for _, tc := range []struct {
			original     netip.Addr
			alt          string
			allowPrivate bool
		}{
			{public, "10.0.0.1:3478", false},
			{public, "127.0.0.1:3478", false},
			{public, "10.0.0.1:3478", true}, // AllowPrivate does not let a public server point inward
			{public, "169.254.169.254:3478", true},
			{loopback, "169.254.169.254:3478", true}, // link-local / metadata: always refused
		} {
			tx, steps := dialAlternate(context.Background(), parsed, tc.original, netip.MustParseAddrPort(tc.alt), Options{AllowPrivate: tc.allowPrivate, Timeout: time.Second})
			if tx != nil {
				t.Errorf("%v → %s: dialed a blocked alternate", tc.original, tc.alt)
				tx.conn.Close()
			}
			if len(steps) != 1 || steps[0].Status != probe.StatusDown || !strings.Contains(steps[0].Message, tc.alt) {
				t.Errorf("%v → %s: steps %+v", tc.original, tc.alt, steps)
			}
		}
	})

	t.Run("tls alternate verifies the original hostname", func(t *testing.T) {
		pool, goodCert := testCert(t, "localhost")
		_, otherCert := testCertWithPool(t, pool, "other.test")
		setTestRootCAs(t, pool)

		for _, tc := range []struct {
			name   string
			cert   tls.Certificate
			status probe.Status
		}{
			{"cert for original name", goodCert, probe.StatusHealthy},
			{"cert for another name", otherCert, probe.StatusDown},
		} {
			alt := newFakeTLSServer(t, goodOrOther(tc.cert))
			alt.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply { return challengeFor(r, "n") })
			altAP := netip.MustParseAddrPort(alt.addr())

			first := newFakeTLSServer(t, goodOrOther(goodCert))
			first.handle(stunMsgBindingRequest, bindingOK(mapped))
			first.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply {
				return allocErrorFor(r, 300, "Try Alternate", alternateAttr(altAP))
			})
			_, port, _ := net.SplitHostPort(first.addr())
			res := Check(context.Background(), Options{URL: "turns:localhost:" + port, Resolver: addrs("127.0.0.1"), Timeout: 2 * time.Second, AllowPrivate: true})
			if res.Status != tc.status {
				t.Errorf("%s: status %s %q: %+v", tc.name, res.Status, res.Summary, res.Steps)
			}
			if tc.status == probe.StatusDown && !hasStep(res.Steps, "TLS Certificate", probe.StatusDown, "hostname mismatch") {
				t.Errorf("%s: want a failed TLS Certificate step at the alternate: %+v", tc.name, res.Steps)
			}
			if tc.status == probe.StatusHealthy && len(alt.requests(stunMsgAllocateRequest)) != 1 {
				t.Errorf("%s: alternate got no Allocate", tc.name)
			}
			if !strings.Contains(res.Summary, "redirected to") {
				t.Errorf("%s: summary %q", tc.name, res.Summary)
			}
		}
	})
}

func hasStep(steps []probe.StepResult, name string, status probe.Status, msg string) bool {
	for _, st := range steps {
		if st.Name == name && st.Status == status && strings.Contains(st.Message, msg) {
			return true
		}
	}
	return false
}

// --- TLS test helpers ---

func goodOrOther(c tls.Certificate) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS12}
}

func setTestRootCAs(t *testing.T, pool *x509.CertPool) {
	t.Helper()
	prev := tlsRootCAs
	tlsRootCAs = pool
	t.Cleanup(func() { tlsRootCAs = prev })
}

// testCert creates a self-signed certificate for dnsName (no IP SANs) and a pool trusting it.
func testCert(t *testing.T, dnsName string) (*x509.CertPool, tls.Certificate) {
	return testCertWithPool(t, x509.NewCertPool(), dnsName)
}

func testCertWithPool(t *testing.T, pool *x509.CertPool, dnsName string) (*x509.CertPool, tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(leaf)
	return pool, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func TestCheckTLSVerifyFailureReportsDays(t *testing.T) {
	pool, _ := testCert(t, "localhost")
	_, other := testCertWithPool(t, x509.NewCertPool(), "other.test")
	setTestRootCAs(t, pool)
	srv := newFakeTLSServer(t, goodOrOther(other))
	_, port, _ := net.SplitHostPort(srv.addr())
	res := Check(context.Background(), Options{URL: "turns:localhost:" + port, Resolver: addrs("127.0.0.1"), Timeout: 2 * time.Second, AllowPrivate: true})
	if res.Status != probe.StatusDown || res.TLSDays == nil || *res.TLSDays < 89 {
		t.Fatalf("status %s days %v: %+v", res.Status, res.TLSDays, res.Steps)
	}
	if !hasStep(res.Steps, "TLS Certificate", probe.StatusDown, "unknown authority") {
		t.Errorf("steps %+v", res.Steps)
	}
}
