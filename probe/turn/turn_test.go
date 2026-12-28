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
			if msgType == stunMsgBindingRequest {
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
			} else if msgType == stunMsgAllocateRequest {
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
}
