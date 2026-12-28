package turn

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/tempophone/probe/probe"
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
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil || n < 20 {
				return
			}
			msgType := binary.BigEndian.Uint16(buf[0:2])
			var txID [12]byte
			copy(txID[:], buf[8:20])

			resp := make([]byte, 20)
			switch msgType {
			case stunMsgBindingRequest:
				binary.BigEndian.PutUint16(resp[0:2], stunMsgBindingResponse)
				binary.BigEndian.PutUint16(resp[2:4], 12)
				binary.BigEndian.PutUint32(resp[4:8], stunMagicCookie)
				copy(resp[8:20], txID[:])
				// XOR-MAPPED-ADDRESS for 203.0.113.42:54321
				attr := make([]byte, 12)
				binary.BigEndian.PutUint16(attr[0:2], attrXORMappedAddress)
				binary.BigEndian.PutUint16(attr[2:4], 8)
				attr[5] = 0x01
				binary.BigEndian.PutUint16(attr[6:8], 54321^uint16(stunMagicCookie>>16))
				var c [4]byte
				binary.BigEndian.PutUint32(c[:], stunMagicCookie)
				ip := [4]byte{203, 0, 113, 42}
				for i := 0; i < 4; i++ {
					attr[8+i] = ip[i] ^ c[i]
				}
				resp = append(resp, attr...)
			case stunMsgAllocateRequest:
				// Return 401 Unauthorized (standard healthy TURN challenge)
				msg := []byte("Unauthorized")
				pad := (4 - (len(msg) % 4)) % 4
				attrVal := append([]byte{0, 0, 4, 1}, msg...)
				attrVal = append(attrVal, make([]byte, pad)...)
				attrHdr := make([]byte, 4)
				binary.BigEndian.PutUint16(attrHdr[0:2], attrErrorCode)
				binary.BigEndian.PutUint16(attrHdr[2:4], uint16(len(attrVal)))
				body := append(attrHdr, attrVal...)
				binary.BigEndian.PutUint16(resp[0:2], stunMsgAllocateError)
				binary.BigEndian.PutUint16(resp[2:4], uint16(len(body)))
				binary.BigEndian.PutUint32(resp[4:8], stunMagicCookie)
				copy(resp[8:20], txID[:])
				resp = append(resp, body...)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	res := Check(context.Background(), Options{
		URL:          "turn:" + pc.LocalAddr().String(),
		Timeout:      2 * time.Second,
		AllowPrivate: true,
		Region:       "local-test",
	})
	if res.Status != probe.StatusHealthy {
		t.Fatalf("expected healthy, got %s (%s): %+v", res.Status, res.Summary, res.Steps)
	}
	if res.MappedIP != "203.0.113.42:54321" {
		t.Errorf("unexpected mapped IP: %q", res.MappedIP)
	}

	// Passing creds when challenge lacks REALM/NONCE returns WARN
	resCreds := Check(context.Background(), Options{
		URL:          "turn:" + pc.LocalAddr().String(),
		Username:     "user",
		Credential:   "wrong-pass",
		Timeout:      2 * time.Second,
		AllowPrivate: true,
	})
	if resCreds.Status != probe.StatusWarn {
		t.Fatalf("expected warn when 401 lacks REALM/NONCE, got %s", resCreds.Status)
	}
}

func TestParseSTUNMessageBoundaries(t *testing.T) {
	var tx [12]byte
	tx[0] = 0xAA

	if _, _, err := parseSTUNMessage([]byte{1, 2, 3}, tx); err == nil {
		t.Error("expected error on short STUN packet")
	}

	pkt, realTx := buildSTUNRequest(stunMsgBindingResponse, nil)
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
