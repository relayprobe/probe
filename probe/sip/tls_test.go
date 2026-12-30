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
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/relayprobe/probe/probe"
)

// tlsSIPServer serves a canned 200 OK over TLS with a self-signed certificate
// for 127.0.0.1 expiring in notAfter, and trusts it via tlsRootCAs.
func tlsSIPServer(t *testing.T, notAfter time.Duration) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "SIP Test CA"},
		NotBefore: time.Now().Add(-240 * time.Hour), NotAfter: time.Now().Add(notAfter),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true,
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
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" {
						break
					}
				}
				_, _ = c.Write([]byte("SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n"))
			}()
		}
	}()
	return ln.Addr().String()
}

func TestCheckTLSExpiredCertReportsDaysAndReason(t *testing.T) {
	addr := tlsSIPServer(t, -60*time.Hour)
	res := Check(context.Background(), Options{Host: addr, Transport: "tls", Timeout: 2 * time.Second, AllowPrivate: true})
	if res.Status != probe.StatusDown {
		t.Fatalf("status %s: %+v", res.Status, res.Steps)
	}
	if res.TLSDays == nil || *res.TLSDays >= 0 {
		t.Errorf("TLSDays %v, want negative", res.TLSDays)
	}
	found := false
	for _, st := range res.Steps {
		if st.Name == "TLS Certificate" && st.Status == probe.StatusDown && strings.Contains(st.Message, "expired") {
			found = true
		}
	}
	if !found {
		t.Errorf("no expired TLS Certificate step: %+v", res.Steps)
	}
}

func TestCheckTLSValidCert(t *testing.T) {
	addr := tlsSIPServer(t, 90*24*time.Hour)
	res := Check(context.Background(), Options{Host: addr, Transport: "tls", Timeout: 2 * time.Second, AllowPrivate: true})
	if res.Status != probe.StatusHealthy || res.TLSDays == nil || *res.TLSDays < 89 {
		t.Fatalf("status %s days %v: %+v", res.Status, res.TLSDays, res.Steps)
	}
}
