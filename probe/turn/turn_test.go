package turn

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/relayprobe/probe/probe"
)

func TestParseURL(t *testing.T) {
	cases := []struct {
		in        string
		scheme    string
		host      string
		port      int
		transport string
		wantErr   bool
	}{
		{"stun:stun.l.google.com:19302", "stun", "stun.l.google.com", 19302, "udp", false},
		{"turns:turn.example.com", "turns", "turn.example.com", 5349, "tls", false},
		{"turn:turn.example.com:3478?transport=tcp", "turn", "turn.example.com", 3478, "tcp", false},
		{"turn.example.com:3478", "turn", "turn.example.com", 3478, "udp", false},
		{"", "", "", 0, "", true},
		{"turn:bad host:3478", "", "", 0, "", true},
		{"turn:turn.example.com:99999", "", "", 0, "", true},
		{"turn:turn.example.com?transport=quic", "", "", 0, "", true},
	}

	for _, tc := range cases {
		got, err := ParseURL(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseURL(%q): expected error, got %+v", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseURL(%q): unexpected error: %v", tc.in, err)
			continue
		}
		if got.Scheme != tc.scheme || got.Host != tc.host || got.Port != tc.port || got.Transport != tc.transport {
			t.Errorf("ParseURL(%q) = %+v, want %s %s %d %s", tc.in, got, tc.scheme, tc.host, tc.port, tc.transport)
		}
	}
}

func TestCheckAgainstMockSTUNAndTURN(t *testing.T) {
	s := newFakeUDPServer(t)
	s.handle(stunMsgBindingRequest, bindingOK(netip.MustParseAddrPort("203.0.113.42:54321")))
	// 401 without REALM/NONCE: fine as a no-credentials challenge, malformed for an auth retry.
	s.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply { return allocErrorFor(r, 401, "Unauthorized") })

	res := Check(context.Background(), Options{
		URL:          "turn:" + s.addr(),
		Timeout:      2 * time.Second,
		AllowPrivate: true,
		Region:       "local-test",
	})
	if res.Status != probe.StatusHealthy {
		t.Fatalf("expected healthy, got %s (%s): %+v", res.Status, res.Summary, res.Steps)
	}
	if res.Coverage != probe.CoverageReachability {
		t.Errorf("401 without creds: coverage = %q, want reachability", res.Coverage)
	}
	if res.DurationMs < res.TotalRTTMs {
		t.Errorf("duration %d < binding rtt %d", res.DurationMs, res.TotalRTTMs)
	}
	if res.MappedIP != "203.0.113.42:54321" {
		t.Errorf("unexpected mapped IP: %q", res.MappedIP)
	}

	resCreds := Check(context.Background(), Options{
		URL:          "turn:" + s.addr(),
		Username:     "user",
		Credential:   "wrong-pass",
		Timeout:      2 * time.Second,
		AllowPrivate: true,
	})
	if resCreds.Status != probe.StatusDown || resCreds.Coverage != probe.CoverageReachability {
		t.Fatalf("401 lacking REALM/NONCE with creds: got %s/%s, want down/reachability", resCreds.Status, resCreds.Coverage)
	}
}

func TestParseSTUNMessageBoundaries(t *testing.T) {
	var tx [12]byte
	tx[0] = 0xAA

	if _, _, err := parseSTUNMessage([]byte{1, 2, 3}, tx); err == nil {
		t.Error("expected error on short STUN packet")
	}

	pkt, realTx := buildRequest(stunMsgBindingResponse, nil, nil)
	if _, _, err := parseSTUNMessage(pkt, tx); err == nil {
		t.Error("expected error on mismatched transaction ID")
	}
	if _, _, err := parseSTUNMessage(pkt, realTx); err != nil {
		t.Errorf("unexpected error on valid packet: %v", err)
	}

	// Truncated payload
	trunc := append([]byte{}, pkt...)
	binary.BigEndian.PutUint16(trunc[2:4], 100)
	if _, _, err := parseSTUNMessage(trunc, realTx); err == nil {
		t.Error("expected error on truncated payload")
	}
}

func TestParseXORAddressIPv6(t *testing.T) {
	txID := [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	wantIP := [16]byte{0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11}
	var mask [16]byte
	binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
	copy(mask[4:16], txID[:])

	attr := make([]byte, 20)
	attr[1] = 0x02
	binary.BigEndian.PutUint16(attr[2:4], 3478^uint16(stunMagicCookie>>16))
	for i := 0; i < 16; i++ {
		attr[4+i] = wantIP[i] ^ mask[i]
	}

	got, ok := parseXORAddress(attr, txID)
	if !ok || got != "[2606:4700:4700::1111]:3478" {
		t.Fatalf("parseXORAddress IPv6 = (%q, %v), want [2606:4700:4700::1111]:3478", got, ok)
	}
}

func TestAuthenticatedTURNAllocate(t *testing.T) {
	const (
		wantUser  = "alice"
		wantPass  = "secret"
		wantRealm = "relayprobe.test"
		wantNonce = "nonce123"
	)
	// verifyMI checks MESSAGE-INTEGRITY independently of buildRequest: HMAC-SHA1
	// over the message up to MI, key MD5(user:realm:pass).
	verifyMI := func(pkt []byte) bool {
		if len(pkt) < 20+24 || binary.BigEndian.Uint16(pkt[len(pkt)-24:]) != attrMessageIntegrity {
			return false
		}
		key := md5.Sum([]byte(wantUser + ":" + wantRealm + ":" + wantPass))
		mac := hmac.New(sha1.New, key[:])
		mac.Write(pkt[:len(pkt)-24])
		return bytes.Equal(mac.Sum(nil), pkt[len(pkt)-20:])
	}
	s := newFakeUDPServer(t)
	f := newFakeRelay(t, s, "127.0.0.1:0")
	s.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply {
		if _, ok := r.Attrs[attrMessageIntegrity]; !ok {
			return allocErrorFor(r, 401, "Unauthorized",
				stunAttr{typ: attrRealm, val: []byte(wantRealm)}, stunAttr{typ: attrNonce, val: []byte(wantNonce)})
		}
		if string(r.Attrs[attrUsername]) == wantUser && string(r.Attrs[attrRealm]) == wantRealm &&
			string(r.Attrs[attrNonce]) == wantNonce && verifyMI(r.Raw) {
			return f.allocated(r)
		}
		return allocErrorFor(r, 403, "Forbidden")
	})
	s.handle(stunMsgCreatePermRequest, func(r fakeRequest) []fakeReply {
		if !verifyMI(r.Raw) {
			return []fakeReply{{Data: stunMsg(stunMsgCreatePermError, r.TxID, errorCodeAttr(401, "Unauthorized"))}}
		}
		return f.permit(r)
	})

	okRes := Check(context.Background(), Options{
		URL:          "turn:" + s.addr(),
		Username:     wantUser,
		Credential:   wantPass,
		Timeout:      2 * time.Second,
		AllowPrivate: true,
	})
	if okRes.Status != probe.StatusHealthy {
		t.Fatalf("expected healthy for valid creds, got %s (%s): %+v", okRes.Status, okRes.Summary, okRes.Steps)
	}
	if okRes.Coverage != probe.CoverageRelay || okRes.RelayRTTMs == nil {
		t.Errorf("authed allocate + relay loop: coverage = %q, rtt %v; want relay", okRes.Coverage, okRes.RelayRTTMs)
	}
	if okRes.RelayIP != f.relayed().String() {
		t.Fatalf("expected relay IP %s, got %q", f.relayed(), okRes.RelayIP)
	}
	refs := s.requests(stunMsgRefreshRequest)
	if len(refs) != 1 || !verifyMI(refs[0].Raw) {
		t.Errorf("expected one authenticated Refresh, got %d", len(refs))
	}

	badRes := Check(context.Background(), Options{
		URL:          "turn:" + s.addr(),
		Username:     wantUser,
		Credential:   "wrong-password",
		Timeout:      2 * time.Second,
		AllowPrivate: true,
	})
	if badRes.Status != probe.StatusDown {
		t.Fatalf("expected down for wrong password, got %s (%s): %+v", badRes.Status, badRes.Summary, badRes.Steps)
	}
	if badRes.RelayIP != "" {
		t.Fatalf("expected empty relay IP on auth failure, got %q", badRes.RelayIP)
	}
}
