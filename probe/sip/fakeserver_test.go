package sip

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// sipRequest is a request the fake server received.
type sipRequest struct {
	raw     string
	headers map[string]string // lower-case name → first value
	from    net.Addr          // the client's address as the server saw it
	at      time.Time
	n       int // 1-based index of this request on the server
}

// responder returns the raw messages to send back for a request.
type responder func(r sipRequest) []string

// reply builds a response that matches r (echoing Via, From, To, Call-ID and
// CSeq), with extra header lines appended.
func reply(r sipRequest, code int, reason string, extra ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "SIP/2.0 %d %s\r\n", code, reason)
	fmt.Fprintf(&b, "Via: %s\r\n", r.headers["via"])
	fmt.Fprintf(&b, "From: %s\r\n", r.headers["from"])
	fmt.Fprintf(&b, "To: %s;tag=srv1\r\n", r.headers["to"])
	fmt.Fprintf(&b, "Call-ID: %s\r\n", r.headers["call-id"])
	fmt.Fprintf(&b, "CSeq: %s\r\n", r.headers["cseq"])
	for _, e := range extra {
		b.WriteString(e + "\r\n")
	}
	b.WriteString("Content-Length: 0\r\n\r\n")
	return b.String()
}

// replyWith answers every request with one response.
func replyWith(code int, reason string, extra ...string) responder {
	return func(r sipRequest) []string { return []string{reply(r, code, reason, extra...)} }
}

func parseRequest(raw string) map[string]string {
	h := map[string]string{}
	lines := strings.Split(strings.SplitN(raw, "\r\n\r\n", 2)[0], "\r\n")
	for _, l := range lines[1:] {
		name, val, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		name = strings.ToLower(strings.TrimSpace(name))
		if _, seen := h[name]; !seen {
			h[name] = strings.TrimSpace(val)
		}
	}
	return h
}

// fakeSIP is a scripted SIP server that records every request.
type fakeSIP struct {
	addr string
	mu   sync.Mutex
	reqs []sipRequest
}

func (f *fakeSIP) record(raw string, from net.Addr) sipRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := sipRequest{raw: raw, headers: parseRequest(raw), from: from, at: time.Now(), n: len(f.reqs) + 1}
	f.reqs = append(f.reqs, r)
	return r
}

func (f *fakeSIP) requests() []sipRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sipRequest(nil), f.reqs...)
}

func (f *fakeSIP) port() int {
	_, p, _ := net.SplitHostPort(f.addr)
	n, _ := strconv.Atoi(p)
	return n
}

// newUDPSIP serves resp on a UDP socket at addr ("127.0.0.1:0" for any port).
func newUDPSIP(t *testing.T, addr string, resp responder) *fakeSIP {
	t.Helper()
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	f := &fakeSIP{addr: pc.LocalAddr().String()}
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			r := f.record(string(buf[:n]), from)
			for _, m := range resp(r) {
				_, _ = pc.WriteTo([]byte(m), from)
			}
		}
	}()
	return f
}

// newStreamSIP serves resp on ln (TCP or TLS). Connections stay open after
// replying until the test ends.
func newStreamSIP(t *testing.T, ln net.Listener, resp responder) *fakeSIP {
	t.Helper()
	f := &fakeSIP{addr: ln.Addr().String()}
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			go func() {
				br := bufio.NewReader(c)
				for {
					var raw strings.Builder
					for {
						line, err := br.ReadString('\n')
						if err != nil {
							return
						}
						raw.WriteString(line)
						if line == "\r\n" {
							break
						}
					}
					r := f.record(raw.String(), c.RemoteAddr())
					for _, m := range resp(r) {
						if _, err := c.Write([]byte(m)); err != nil {
							return
						}
					}
				}
			}()
		}
	}()
	return f
}

func newTCPSIP(t *testing.T, addr string, resp responder) *fakeSIP {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	return newStreamSIP(t, ln, resp)
}

// newTLSSIP serves resp over TLS with a self-signed certificate for dnsNames
// (and 127.0.0.1) expiring in notAfter, trusted via tlsRootCAs.
func newTLSSIP(t *testing.T, notAfter time.Duration, resp responder, dnsNames ...string) *fakeSIP {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "SIP Test CA"},
		NotBefore: time.Now().Add(-240 * time.Hour), NotAfter: time.Now().Add(notAfter),
		DNSNames: dnsNames, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true,
	}
	if len(dnsNames) == 0 {
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	prev := tlsRootCAs
	tlsRootCAs = pool
	t.Cleanup(func() { tlsRootCAs = prev })
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	return newStreamSIP(t, ln, resp)
}

// freePort returns a TCP port on 127.0.0.1 that nothing listens on.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return p
}

// fakeDNS answers A/AAAA from hosts and SRV from srv (keyed by the full
// query name, e.g. "_sip._tcp.example.test"), recording SRV queries.
type fakeDNS struct {
	hosts map[string][]netip.Addr
	srv   map[string][]*net.SRV
	// srvErr, when set, is returned for every SRV query.
	srvErr error

	mu       sync.Mutex
	srvCalls []string
}

func (d *fakeDNS) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := d.hosts[host]; ok {
		return a, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (d *fakeDNS) LookupSRV(_ context.Context, service, proto, name string) (string, []*net.SRV, error) {
	q := "_" + service + "._" + proto + "." + name
	d.mu.Lock()
	d.srvCalls = append(d.srvCalls, q)
	d.mu.Unlock()
	if d.srvErr != nil {
		return "", nil, d.srvErr
	}
	if recs, ok := d.srv[q]; ok {
		return q + ".", recs, nil
	}
	return "", nil, &net.DNSError{Err: "no such host", Name: q, IsNotFound: true}
}

func (d *fakeDNS) calls() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.srvCalls...)
}

func ips(ss ...string) []netip.Addr {
	out := make([]netip.Addr, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

// skipUnlessLocal skips the test when ip cannot be bound on this host.
func skipUnlessLocal(t *testing.T, ip string) {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if errors.Is(err, syscall.EADDRNOTAVAIL) {
		t.Skipf("%s is not a local address on this host", ip)
	}
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
}

// stubRoute makes routeAvailable report ok for every address.
func stubRoute(t *testing.T, ok bool) {
	t.Helper()
	orig := routeAvailable
	routeAvailable = func(netip.Addr) bool { return ok }
	t.Cleanup(func() { routeAvailable = orig })
}
