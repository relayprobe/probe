package tlsinfo

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/relayprobe/probe/probe"
)

// serve starts a TLS server presenting a self-signed certificate for dnsNames
// valid in [now+from, now+to], and returns its address and a pool trusting it.
func serve(t *testing.T, cn string, from, to time.Duration, dnsNames ...string) (string, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(from),
		NotAfter:              now.Add(to),
		DNSNames:              dnsNames,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
				buf := make([]byte, 1)
				_, _ = c.Read(buf)
			}()
		}
	}()
	return ln.Addr().String(), pool
}

func dial(t *testing.T, addr string, names []string, roots *x509.CertPool) (*tls.Conn, Info, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return Dial(ctx, &net.Dialer{Timeout: 3 * time.Second}, addr, names, roots)
}

const day = 24 * time.Hour

func TestDialValid(t *testing.T) {
	addr, pool := serve(t, "Test CA", -day, 90*day+12*time.Hour, "a.test")
	conn, info, err := dial(t, addr, []string{"a.test"}, pool)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if info.Days == nil || *info.Days != 90 || info.Issuer != "Test CA" || info.VerifyErr != nil {
		t.Fatalf("info %+v", info)
	}
	if info.MatchedName != "a.test" {
		t.Errorf("MatchedName %q", info.MatchedName)
	}
	st := Step(info, 7)
	if st.Name != "TLS Certificate" || st.Status != probe.StatusHealthy || st.RTTMs != 7 {
		t.Errorf("step %+v", st)
	}
}

func TestDialFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		from   time.Duration
		to     time.Duration
		useCA  bool // trust the server's certificate
		names  []string
		reason string
		days   func(int) bool
	}{
		{"expired", -10 * day, -3*day - 12*time.Hour, true, []string{"a.test"}, "expired", func(d int) bool { return d == -4 }},
		{"unknown authority", -day, 30*day + 12*time.Hour, false, []string{"a.test"}, "unknown authority", func(d int) bool { return d == 30 }},
		{"hostname mismatch", -day, 30*day + 12*time.Hour, true, []string{"b.test"}, "hostname mismatch", func(d int) bool { return d == 30 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, pool := serve(t, "Test CA", tc.from, tc.to, "a.test")
			if !tc.useCA {
				pool = x509.NewCertPool()
			}
			conn, info, err := dial(t, addr, tc.names, pool)
			if err == nil || conn != nil {
				t.Fatalf("want error and nil conn, got %v / %v", conn, err)
			}
			if info.VerifyErr == nil || !strings.Contains(info.VerifyErr.Error(), tc.reason) {
				t.Fatalf("VerifyErr %v, want %q", info.VerifyErr, tc.reason)
			}
			if info.Days == nil || !tc.days(*info.Days) || info.Issuer != "Test CA" {
				t.Fatalf("days/issuer not filled: %+v", info)
			}
			st := Step(info, 5)
			if st.Name != "TLS Certificate" || st.Status != probe.StatusDown || !strings.Contains(st.Message, tc.reason) {
				t.Errorf("step %+v", st)
			}
		})
	}
}

func TestDialMatchesAnyName(t *testing.T) {
	addr, pool := serve(t, "Test CA", -day, 90*day+12*time.Hour, "srv.test")
	conn, info, err := dial(t, addr, []string{"example.test", "srv.test"}, pool)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if info.MatchedName != "srv.test" {
		t.Fatalf("MatchedName %q", info.MatchedName)
	}
	st := Step(info, 1)
	if st.Status != probe.StatusHealthy || !strings.Contains(st.Message, "srv.test") {
		t.Errorf("step %+v", st)
	}
}

func TestStepWarnsUnder14Days(t *testing.T) {
	addr, pool := serve(t, "Test CA", -day, 10*day+12*time.Hour, "a.test")
	conn, info, err := dial(t, addr, []string{"a.test"}, pool)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if st := Step(info, 1); st.Status != probe.StatusWarn || !strings.Contains(st.Message, "10") {
		t.Errorf("step %+v", st)
	}
}

func TestStepCleansServerText(t *testing.T) {
	d := 5
	st := Step(Info{Days: &d, Issuer: "evil\x1b[31m\u202eCA", MatchedName: "a.test", primary: "a.test"}, 1)
	if strings.ContainsAny(st.Message, "\x1b\u202e") {
		t.Errorf("unclean %q", st.Message)
	}
}

func TestDialHandshakeFailureHasNoInfo(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			c.Close()
		}
	}()
	conn, info, err := dial(t, ln.Addr().String(), []string{"a.test"}, nil)
	if err == nil || conn != nil || info.Days != nil || info.VerifyErr != nil {
		t.Fatalf("got %v %+v %v", conn, info, err)
	}
}

// serveChain serves chain (leaf first) signed by key; returns the address.
func serveChain(t *testing.T, chain [][]byte, key *ecdsa.PrivateKey) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
				_, _ = c.Read(make([]byte, 1))
			}()
		}
	}()
	return ln.Addr().String()
}

func issue(t *testing.T, tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// chainServer builds root -> intermediate -> leaf with the given validity
// offsets and leaf EKUs; returns address and a pool trusting the root.
func chainServer(t *testing.T, interTo, leafFrom, leafTo time.Duration, eku []x509.ExtKeyUsage) (string, *x509.CertPool) {
	t.Helper()
	now := time.Now()
	rk, ik, lk := newKey(t), newKey(t), newKey(t)
	rootTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Root"},
		NotBefore: now.Add(-100 * day), NotAfter: now.Add(1000 * day), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	root := issue(t, rootTmpl, rootTmpl, &rk.PublicKey, rk)
	inter := issue(t, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Inter CA"},
		NotBefore: now.Add(-100 * day), NotAfter: now.Add(interTo), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}, root, &ik.PublicKey, rk)
	leaf := issue(t, &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: now.Add(leafFrom), NotAfter: now.Add(leafTo), DNSNames: []string{"a.test"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: eku,
		KeyUsage: x509.KeyUsageDigitalSignature}, inter, &lk.PublicKey, ik)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return serveChain(t, [][]byte{leaf.Raw, inter.Raw}, lk), pool
}

var serverAuth = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}

func TestDialIntermediateChain(t *testing.T) {
	addr, pool := chainServer(t, 500*day, -day, 60*day+12*time.Hour, serverAuth)
	conn, info, err := dial(t, addr, []string{"a.test"}, pool)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if st := Step(info, 1); st.Status != probe.StatusHealthy || info.Issuer != "Inter CA" {
		t.Errorf("step %+v issuer %q", st, info.Issuer)
	}
}

func TestDialExpiredIntermediateIsChainExpired(t *testing.T) {
	addr, pool := chainServer(t, -2*day, -day, 60*day+12*time.Hour, serverAuth)
	_, info, err := dial(t, addr, []string{"a.test"}, pool)
	if err == nil || !errors.Is(info.VerifyErr, ErrChainExpired) {
		t.Fatalf("err %v info %+v", err, info)
	}
	st := Step(info, 1)
	if st.Status != probe.StatusDown || !strings.Contains(st.Message, "chain expired") || strings.Contains(st.Message, "days ago") {
		t.Errorf("step %+v", st)
	}
}

func TestDialNotYetValid(t *testing.T) {
	addr, pool := chainServer(t, 500*day, 2*day, 60*day, serverAuth)
	_, info, err := dial(t, addr, []string{"a.test"}, pool)
	if err == nil || !errors.Is(info.VerifyErr, ErrNotYetValid) {
		t.Fatalf("err %v info %+v", err, info)
	}
	if st := Step(info, 1); st.Status != probe.StatusDown || !strings.Contains(st.Message, "not yet valid") {
		t.Errorf("step %+v", st)
	}
}

func TestDialLeafWithoutServerAuthEKU(t *testing.T) {
	addr, pool := chainServer(t, 500*day, -day, 60*day, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	_, info, err := dial(t, addr, []string{"a.test"}, pool)
	if err == nil || info.VerifyErr == nil {
		t.Fatalf("err %v info %+v", err, info)
	}
	if st := Step(info, 1); st.Status != probe.StatusDown {
		t.Errorf("step %+v", st)
	}
}

func TestDialIPLiteralName(t *testing.T) {
	addr, pool := chainServer(t, 500*day, -day, 60*day+12*time.Hour, serverAuth)
	conn, info, err := dial(t, addr, []string{"127.0.0.1"}, pool)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if info.MatchedName != "127.0.0.1" {
		t.Errorf("MatchedName %q", info.MatchedName)
	}
	_, info, err = dial(t, addr, []string{"127.0.0.2"}, pool)
	if err == nil || !errors.Is(info.VerifyErr, ErrHostnameMismatch) {
		t.Errorf("err %v info %+v", err, info)
	}
}

func TestExpiredLessThanADayAgo(t *testing.T) {
	addr, pool := serve(t, "Test CA", -10*day, -2*time.Hour, "a.test")
	_, info, err := dial(t, addr, []string{"a.test"}, pool)
	if err == nil || info.Days == nil || *info.Days != -1 {
		t.Fatalf("err %v info %+v", err, info)
	}
	st := Step(info, 1)
	if !strings.Contains(st.Message, "expired") || !strings.Contains(st.Message, "1 day ago") || strings.Contains(st.Message, "expires") {
		t.Errorf("message %q", st.Message)
	}
}

func TestStepWithoutDaysMakesNoDaysClaim(t *testing.T) {
	st := Step(Info{Issuer: "CA"}, 1)
	if st.Status != probe.StatusHealthy || strings.Contains(st.Message, "days") {
		t.Errorf("step %+v", st)
	}
}
