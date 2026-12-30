package sip

import (
	"bufio"
	"context"
	"net"
	"testing"
	"time"

	"github.com/relayprobe/probe/probe"
)

func TestParseStatusCode(t *testing.T) {
	cases := map[string]int{
		"SIP/2.0 200 OK":           200,
		"SIP/2.0 401 Unauthorized": 401,
		"SIP/2.0 503 Unavailable":  503,
		"garbage":                  0,
	}
	for line, want := range cases {
		if got := parseStatusCode(line); got != want {
			t.Errorf("parseStatusCode(%q) = %d, want %d", line, got, want)
		}
	}
}

func TestCheckTCPMockSIP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" || line == "\n" {
				break
			}
		}
		_, _ = conn.Write([]byte("SIP/2.0 200 OK\r\nServer: MockPBX 1.0\r\nContent-Length: 0\r\n\r\n"))
	}()

	res := Check(context.Background(), Options{
		Host:         ln.Addr().String(),
		Transport:    "tcp",
		Timeout:      2 * time.Second,
		AllowPrivate: true,
		Region:       "test",
	})
	if res.Status != probe.StatusHealthy {
		t.Fatalf("expected healthy, got %s (%s)", res.Status, res.Summary)
	}
	if res.Coverage != probe.CoverageFull {
		t.Errorf("2xx: coverage = %q, want full", res.Coverage)
	}
	if len(res.Steps) < 2 || res.Steps[1].Code != "200" {
		t.Fatalf("unexpected steps: %+v", res.Steps)
	}
}

func TestCheckTCPAuthChallengeIsWarn(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" || line == "\n" {
				break
			}
		}
		_, _ = conn.Write([]byte("SIP/2.0 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"))
	}()

	res := Check(context.Background(), Options{
		Host:         ln.Addr().String(),
		Transport:    "tcp",
		Timeout:      2 * time.Second,
		AllowPrivate: true,
	})
	if res.Status != probe.StatusWarn {
		t.Fatalf("expected warn for 401 auth challenge, got %s", res.Status)
	}
}
