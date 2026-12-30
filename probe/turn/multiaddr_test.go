package turn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/relayprobe/probe/probe"
)

// staticResolver answers every lookup with its addresses.
type staticResolver []netip.Addr

func (r staticResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return r, nil
}

func addrs(ss ...string) staticResolver {
	out := make(staticResolver, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

// fakeServersOnPort starts one fake UDP server per IP, all on the same port
// (every resolved address of a target shares the URL's port).
func fakeServersOnPort(t *testing.T, ips ...string) ([]*fakeServer, int) {
	t.Helper()
	for attempt := 0; attempt < 5; attempt++ {
		first := newFakeUDPServerAt(t, net.JoinHostPort(ips[0], "0"))
		port := first.pc.LocalAddr().(*net.UDPAddr).Port
		servers := []*fakeServer{first}
		ok := true
		for _, ip := range ips[1:] {
			pc, err := net.ListenPacket("udp", net.JoinHostPort(ip, strconv.Itoa(port)))
			if errors.Is(err, syscall.EADDRNOTAVAIL) {
				t.Skipf("%s is not a local address on this host", ip)
			}
			if err != nil {
				ok = false
				break
			}
			_ = pc.Close()
			servers = append(servers, newFakeUDPServerAt(t, net.JoinHostPort(ip, strconv.Itoa(port))))
		}
		if ok {
			return servers, port
		}
	}
	t.Fatal("no common free UDP port")
	return nil, 0
}

// stubRoute makes hasRoute report ok for every IPv6 address.
func stubRoute(t *testing.T, ok bool) {
	t.Helper()
	orig := routeAvailable
	routeAvailable = func(netip.Addr) bool { return ok }
	t.Cleanup(func() { routeAvailable = orig })
}

func multiOpts(port int, r staticResolver) Options {
	return Options{URL: "turn:multi.test:" + strconv.Itoa(port), Resolver: r, Timeout: 2 * time.Second, AllowPrivate: true}
}

func challengeOnly(s *fakeServer) {
	s.handle(stunMsgBindingRequest, bindingEcho)
	s.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply { return challengeFor(r, "nonce-1") })
}

func TestMultiAddressPartialFailure(t *testing.T) {
	// Dead address in the middle of the order; nothing listens on 127.0.0.3.
	servers, port := fakeServersOnPort(t, "127.0.0.1", "127.0.0.2")
	for _, s := range servers {
		challengeOnly(s)
	}
	res := Check(context.Background(), multiOpts(port, addrs("127.0.0.1", "127.0.0.3", "127.0.0.2")))
	if res.Status != probe.StatusWarn {
		t.Fatalf("status = %s (%s), want warn: %+v", res.Status, res.Summary, res.Addresses)
	}
	if !strings.Contains(res.Summary, "1 of 3 addresses failing: 127.0.0.3") {
		t.Errorf("summary %q does not name the dead address", res.Summary)
	}
	if len(res.Addresses) != 3 {
		t.Fatalf("addresses = %+v, want 3", res.Addresses)
	}
	wantStatus := []probe.Status{probe.StatusHealthy, probe.StatusDown, probe.StatusHealthy}
	for i, ip := range []string{"127.0.0.1", "127.0.0.3", "127.0.0.2"} {
		if res.Addresses[i].IP != ip || res.Addresses[i].Status != wantStatus[i] || res.Addresses[i].Message == "" {
			t.Errorf("addresses[%d] = %+v, want %s %s", i, res.Addresses[i], ip, wantStatus[i])
		}
	}
	if res.ResolvedIP != "127.0.0.1" || res.Coverage != probe.CoverageReachability {
		t.Errorf("top level = %s/%s, want the primary 127.0.0.1/reachability", res.ResolvedIP, res.Coverage)
	}

	t.Run("dead address first", func(t *testing.T) {
		res := Check(context.Background(), multiOpts(port, addrs("127.0.0.3", "127.0.0.1", "127.0.0.2")))
		if res.Status != probe.StatusWarn || res.ResolvedIP != "127.0.0.1" {
			t.Fatalf("got %s via %s (%s), want warn via 127.0.0.1", res.Status, res.ResolvedIP, res.Summary)
		}
		if _, ok := findStep(res.Steps, "STUN Binding"); !ok {
			t.Errorf("top-level steps are not the primary's: %+v", res.Steps)
		}
	})

	t.Run("all dead", func(t *testing.T) {
		res := Check(context.Background(), multiOpts(port, addrs("127.0.0.3", "127.0.0.4")))
		if res.Status != probe.StatusDown || res.ResolvedIP != "127.0.0.3" || len(res.Addresses) != 2 {
			t.Fatalf("got %s via %s, %d addresses (%s)", res.Status, res.ResolvedIP, len(res.Addresses), res.Summary)
		}
	})

	t.Run("cap at four", func(t *testing.T) {
		res := Check(context.Background(), multiOpts(port, addrs("127.0.0.1", "127.0.0.2", "127.0.0.1", "127.0.0.5", "127.0.0.6", "127.0.0.7")))
		if len(res.Addresses) != 4 {
			t.Fatalf("addresses = %+v, want the first 4 distinct", res.Addresses)
		}
		if res.Addresses[3].IP != "127.0.0.6" {
			t.Errorf("4th address = %s, want 127.0.0.6", res.Addresses[3].IP)
		}
	})

	t.Run("single address keeps addresses empty", func(t *testing.T) {
		res := Check(context.Background(), multiOpts(port, addrs("127.0.0.1")))
		if res.Status != probe.StatusHealthy || res.Addresses != nil {
			t.Fatalf("got %s, addresses %+v", res.Status, res.Addresses)
		}
	})
}

func TestMultiAddressOneAuthenticatedAllocate(t *testing.T) {
	ips := []string{"127.0.0.1", "127.0.0.2", "127.0.0.3"}

	t.Run("challenge everywhere", func(t *testing.T) {
		servers, port := fakeServersOnPort(t, ips...)
		for _, s := range servers {
			newFakeRelay(t, s, "127.0.0.1:0")
		}
		opts := multiOpts(port, addrs(ips...))
		opts.Username, opts.Credential = testUser, testPassword
		res := Check(context.Background(), opts)
		if res.Status != probe.StatusHealthy || res.Coverage != probe.CoverageRelay {
			t.Fatalf("got %s/%s (%s): %+v", res.Status, res.Coverage, res.Summary, res.Steps)
		}
		auth := 0
		for i, s := range servers {
			reqs := s.requests(stunMsgAllocateRequest)
			for _, r := range reqs {
				if isAuthenticated(r) {
					auth++
					if i != 0 {
						t.Errorf("authenticated Allocate sent to non-primary %s", ips[i])
					}
				}
			}
			if i != 0 && len(reqs) != 1 {
				t.Errorf("%s: %d Allocate requests, want 1 unauthenticated", ips[i], len(reqs))
			}
			if i != 0 && len(s.requests(stunMsgCreatePermRequest)) != 0 {
				t.Errorf("relay test ran on non-primary %s", ips[i])
			}
		}
		if auth != 1 {
			t.Errorf("authenticated Allocate requests = %d across all servers, want exactly 1", auth)
		}
		if len(res.Addresses) != 3 {
			t.Fatalf("addresses = %+v", res.Addresses)
		}
		for _, a := range res.Addresses {
			if a.Status != probe.StatusHealthy {
				t.Errorf("address %+v not healthy", a)
			}
		}
	})

	t.Run("open relay everywhere", func(t *testing.T) {
		// R7: the primary keeps its unauthenticated allocation for the relay
		// test; the others are released, never tested.
		servers, port := fakeServersOnPort(t, ips...)
		for _, s := range servers {
			f := newFakeRelay(t, s, "127.0.0.1:0")
			f.set(func(f *fakeRelay) { f.openRelay = true })
		}
		opts := multiOpts(port, addrs(ips...))
		opts.Username, opts.Credential = testUser, testPassword
		res := Check(context.Background(), opts)
		if res.Status != probe.StatusWarn || res.Coverage != probe.CoverageRelay {
			t.Fatalf("got %s/%s (%s): %+v", res.Status, res.Coverage, res.Summary, res.Steps)
		}
		for i, s := range servers {
			if n := len(s.requests(stunMsgAllocateRequest)); n != 1 {
				t.Errorf("%s: %d Allocate requests, want 1", ips[i], n)
			}
			if n := len(s.requests(stunMsgRefreshRequest)); n != 1 {
				t.Errorf("%s: %d Refresh requests, want 1 release", ips[i], n)
			}
			perms := len(s.requests(stunMsgCreatePermRequest))
			if (i == 0) != (perms > 0) {
				t.Errorf("%s: %d CreatePermission requests", ips[i], perms)
			}
		}
	})
}

func TestIPv6NoRouteSkipped(t *testing.T) {
	t.Run("AAAA only", func(t *testing.T) {
		stubRoute(t, false)
		res := Check(context.Background(), multiOpts(3478, addrs("2001:db8::1")))
		if res.Status != probe.StatusUnknown {
			t.Fatalf("AAAA-only target without an IPv6 route: status %s (%s), want unknown", res.Status, res.Summary)
		}
		if !strings.Contains(res.Summary, "IPv6 not tested") {
			t.Errorf("summary %q lacks the IPv6 note", res.Summary)
		}
		if res.Coverage != "" {
			t.Errorf("nothing was tested, yet coverage = %q", res.Coverage)
		}
		want := []probe.AddressResult{{IP: "2001:db8::1", Status: probe.StatusUnknown, Message: "IPv6 not tested (no IPv6 route from this probe)"}}
		if len(res.Addresses) != 1 || res.Addresses[0] != want[0] {
			t.Errorf("addresses = %+v, want %+v", res.Addresses, want)
		}
	})

	servers, port := fakeServersOnPort(t, "127.0.0.1")
	challengeOnly(servers[0])

	t.Run("mixed, no IPv6 route", func(t *testing.T) {
		stubRoute(t, false)
		res := Check(context.Background(), multiOpts(port, addrs("2001:db8::1", "127.0.0.1")))
		if res.Status != probe.StatusHealthy || res.ResolvedIP != "127.0.0.1" {
			t.Fatalf("got %s via %s (%s)", res.Status, res.ResolvedIP, res.Summary)
		}
		if !strings.Contains(res.Summary, "IPv6 not tested") {
			t.Errorf("summary %q lacks the IPv6 note", res.Summary)
		}
		// Skipped addresses are listed (unknown) but never make the result warn.
		if len(res.Addresses) != 2 || res.Addresses[0].IP != "127.0.0.1" || res.Addresses[0].Status != probe.StatusHealthy ||
			res.Addresses[1].IP != "2001:db8::1" || res.Addresses[1].Status != probe.StatusUnknown {
			t.Errorf("addresses = %+v", res.Addresses)
		}
	})

	t.Run("mixed, only IPv6 fails", func(t *testing.T) {
		stubRoute(t, true)
		// Nothing listens on [::1]:port.
		res := Check(context.Background(), multiOpts(port, addrs("::1", "127.0.0.1")))
		if res.Status != probe.StatusWarn || !strings.Contains(res.Summary, "1 of 2 addresses failing: ::1") {
			t.Fatalf("got %s (%s), want warn naming ::1", res.Status, res.Summary)
		}
	})
}

func TestSilentTargetsWithinBudget(t *testing.T) {
	ips := []string{"127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4"}
	const budget = 2*time.Second + 250*time.Millisecond
	cases := []struct {
		name    string
		script  func(s *fakeServer)
		release bool // every server must see a release attempt
		blind   bool // the primary (first) server must see a blind release
	}{
		{"silent everywhere", func(*fakeServer) {}, false, false},
		{"silent after Binding", func(s *fakeServer) { s.handle(stunMsgBindingRequest, bindingEcho) }, false, false},
		{"silent on authenticated Allocate", func(s *fakeServer) {
			s.handle(stunMsgBindingRequest, bindingEcho)
			s.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply {
				if isAuthenticated(r) {
					return nil
				}
				return challengeFor(r, "nonce-1")
			})
		}, false, true},
		{"silent after allocation", func(s *fakeServer) {
			s.handle(stunMsgBindingRequest, bindingEcho)
			s.handle(stunMsgAllocateRequest, allocSuccessFor) // open relay; then nothing answers
		}, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			servers, port := fakeServersOnPort(t, ips...)
			for _, s := range servers {
				tc.script(s)
			}
			opts := multiOpts(port, addrs(ips...))
			opts.Username, opts.Credential = testUser, testPassword
			start := time.Now()
			res := Check(context.Background(), opts)
			if took := time.Since(start); took > budget {
				t.Errorf("check took %v, want ≤ %v", took, budget)
			}
			if len(res.Addresses) != 4 {
				t.Errorf("addresses = %+v", res.Addresses)
			}
			if tc.name == "silent everywhere" && res.TotalRTTMs != 0 {
				t.Errorf("TotalRTTMs = %d, want 0 when no Binding was answered", res.TotalRTTMs)
			}
			if tc.release {
				for i, s := range servers {
					if len(s.requests(stunMsgRefreshRequest)) == 0 {
						t.Errorf("%s: no release attempt", ips[i])
					}
				}
			}
			if tc.blind {
				// Only the primary sends an authenticated Allocate; its lost
				// answer may hide a created allocation, so one blind
				// authenticated Refresh LIFETIME=0 frees it.
				time.Sleep(50 * time.Millisecond) // the blind Refresh is not awaited
				refs := servers[0].requests(stunMsgRefreshRequest)
				if len(refs) != 1 || !refreshLifetimeZero(refs[0]) || !isAuthenticated(refs[0]) || string(refs[0].Attrs[attrNonce]) != "nonce-1" {
					t.Errorf("primary blind Refresh = %d, want 1 authenticated LIFETIME 0 with the challenge nonce", len(refs))
				}
				for i, s := range servers[1:] {
					if n := len(s.requests(stunMsgRefreshRequest)); n != 0 {
						t.Errorf("%s: %d Refresh, want 0", ips[i+1], n)
					}
				}
			}
		})
	}
}

func TestPhase2SkippedWithoutBudget(t *testing.T) {
	// The first address answers Binding but never Allocate, so the primary
	// (second) is only known at the deadline: no time for the authenticated
	// test, which must not turn into a false down.
	servers, port := fakeServersOnPort(t, "127.0.0.1", "127.0.0.2")
	servers[0].handle(stunMsgBindingRequest, bindingEcho)
	newFakeRelay(t, servers[1], "127.0.0.1:0")
	opts := multiOpts(port, addrs("127.0.0.1", "127.0.0.2"))
	opts.Username, opts.Credential = testUser, testPassword
	res := Check(context.Background(), opts)
	if res.Status != probe.StatusWarn || res.ResolvedIP != "127.0.0.2" {
		t.Fatalf("got %s via %s (%s): %+v", res.Status, res.ResolvedIP, res.Summary, res.Steps)
	}
	for _, r := range servers[1].requests(stunMsgAllocateRequest) {
		if isAuthenticated(r) {
			t.Error("authenticated Allocate sent with no budget left")
		}
	}
	const want = "401 challenge received — auth active; relay test skipped: no time left after waiting on other addresses"
	if st, ok := findStep(res.Steps, stepAllocate); !ok || st.Status != probe.StatusHealthy || st.Message != want {
		t.Errorf("Allocate step = %+v, want message %q", st, want)
	}

	t.Run("open relay released via the single release path", func(t *testing.T) {
		servers, port := fakeServersOnPort(t, "127.0.0.1", "127.0.0.2")
		servers[0].handle(stunMsgBindingRequest, bindingEcho)
		f := newFakeRelay(t, servers[1], "127.0.0.1:0")
		f.set(func(f *fakeRelay) { f.openRelay = true })
		opts := multiOpts(port, addrs("127.0.0.1", "127.0.0.2"))
		opts.Username, opts.Credential = testUser, testPassword
		res := Check(context.Background(), opts)
		if n := len(servers[1].requests(stunMsgRefreshRequest)); n != 1 {
			t.Errorf("Refresh requests = %d, want 1", n)
		}
		if res.RelayIP == "" || !hasStep(res.Steps, stepRelease, probe.StatusHealthy, "released") {
			t.Errorf("relay IP %q, steps %+v", res.RelayIP, res.Steps)
		}
		if !hasStep(res.Steps, stepAllocate, probe.StatusWarn, "open relay") {
			t.Errorf("open-relay reason lost: %+v", res.Steps)
		}
	})
}

func TestFailingSummaryKeepsPrimaryNote(t *testing.T) {
	// Primary is an open relay (warn) and another address is dead: the
	// summary names the dead address and still says why the primary warns.
	servers, port := fakeServersOnPort(t, "127.0.0.1")
	servers[0].handle(stunMsgBindingRequest, bindingEcho)
	servers[0].handle(stunMsgAllocateRequest, allocSuccessFor)
	servers[0].handle(stunMsgRefreshRequest, refreshOK)
	res := Check(context.Background(), multiOpts(port, addrs("127.0.0.1", "127.0.0.3")))
	if res.Status != probe.StatusWarn || !strings.Contains(res.Summary, "1 of 2 addresses failing: 127.0.0.3") {
		t.Fatalf("got %s (%s)", res.Status, res.Summary)
	}
	if !strings.Contains(res.Summary, "open relay") {
		t.Errorf("summary %q drops the primary's open-relay warning", res.Summary)
	}

	t.Run("redirect note", func(t *testing.T) {
		alt := newFakeUDPServerAt(t, "127.0.0.1:0")
		challengeOnly(alt)
		altAP := netip.MustParseAddrPort(alt.addr())
		servers, port := fakeServersOnPort(t, "127.0.0.1")
		servers[0].handle(stunMsgBindingRequest, bindingEcho)
		servers[0].handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply {
			return allocErrorFor(r, 300, "Try Alternate", alternateAttr(altAP))
		})
		res := Check(context.Background(), multiOpts(port, addrs("127.0.0.1", "127.0.0.3")))
		if !strings.Contains(res.Summary, "1 of 2 addresses failing: 127.0.0.3") || !strings.Contains(res.Summary, "(redirected to "+altAP.String()+")") {
			t.Errorf("summary %q", res.Summary)
		}
	})
}

func TestAuthenticatedAllocateRTTOwnStart(t *testing.T) {
	s := newFakeUDPServer(t)
	s.handle(stunMsgAllocateRequest, func(r fakeRequest) []fakeReply {
		if !isAuthenticated(r) {
			rep := challengeFor(r, "nonce-1")
			rep[0].Delay = 300 * time.Millisecond
			return rep
		}
		return allocSuccessFor(r)
	})
	_, step, _, _ := allocate(newTxn(t, s, 2*time.Second), 0x01, testCreds())
	if step.Status != probe.StatusHealthy {
		t.Fatalf("step %+v", step)
	}
	if step.RTTMs >= 200 {
		t.Errorf("authenticated Allocate RTT = %d ms, includes the challenge round trip", step.RTTMs)
	}
}

func TestDownSummaryWhenServerAnswered(t *testing.T) {
	s := newFakeUDPServer(t)
	s.handle(stunMsgBindingRequest, bindingEcho)
	s.handle(stunMsgAllocateRequest, authFlow(func(r fakeRequest, _ int) []fakeReply {
		return allocErrorFor(r, 441, "Wrong Credentials")
	}))
	res := Check(context.Background(), relayOpts(s))
	if res.Status != probe.StatusDown {
		t.Fatalf("status = %s", res.Status)
	}
	if strings.Contains(res.Summary, "unreachable") || !strings.Contains(res.Summary, "answered but failed: credentials rejected") {
		t.Errorf("summary %q", res.Summary)
	}
	if strings.Contains(res.Summary, testPassword) {
		t.Error("summary leaks the password")
	}

	silent := newFakeUDPServer(t)
	silent.handle(stunMsgBindingRequest, bindingEcho)
	res = Check(context.Background(), relayOpts(silent))
	if res.Status != probe.StatusDown || !strings.Contains(res.Summary, "unreachable") {
		t.Errorf("no Allocate response: got %s (%s), want down/unreachable", res.Status, res.Summary)
	}
}

func TestOpenRelayReleasedImmediatelyWithoutCredentials(t *testing.T) {
	// The first address never answers Allocate, so the primary is only known
	// at the deadline; the second's open-relay allocation must not wait for it.
	servers, port := fakeServersOnPort(t, "127.0.0.1", "127.0.0.2")
	servers[0].handle(stunMsgBindingRequest, bindingEcho)
	servers[1].handle(stunMsgBindingRequest, bindingEcho)
	servers[1].handle(stunMsgAllocateRequest, allocSuccessFor)
	servers[1].handle(stunMsgRefreshRequest, refreshOK)
	start := time.Now()
	res := Check(context.Background(), multiOpts(port, addrs("127.0.0.1", "127.0.0.2")))
	refresh := servers[1].requests(stunMsgRefreshRequest)
	if len(refresh) != 1 {
		t.Fatalf("Refresh requests = %d, want 1", len(refresh))
	}
	if held := refresh[0].At.Sub(start); held > time.Second {
		t.Errorf("open-relay allocation held %v before release", held)
	}
	if res.Status != probe.StatusWarn || res.ResolvedIP != "127.0.0.2" || res.Coverage != probe.CoverageAllocation {
		t.Errorf("got %s via %s, %s (%s)", res.Status, res.ResolvedIP, res.Coverage, res.Summary)
	}
}

func TestPrimaryDownCountsAsFailing(t *testing.T) {
	servers, port := fakeServersOnPort(t, "127.0.0.1", "127.0.0.2")
	servers[0].handle(stunMsgBindingRequest, bindingEcho)
	servers[0].handle(stunMsgAllocateRequest, authFlow(func(r fakeRequest, _ int) []fakeReply {
		return allocErrorFor(r, 441, "Wrong Credentials")
	}))
	challengeOnly(servers[1])
	opts := multiOpts(port, addrs("127.0.0.1", "127.0.0.2", "127.0.0.3"))
	opts.Username, opts.Credential = testUser, testPassword
	res := Check(context.Background(), opts)
	if res.Status != probe.StatusDown {
		t.Fatalf("status = %s (%s)", res.Status, res.Summary)
	}
	if !strings.Contains(res.Summary, "answered but failed: credentials rejected") ||
		!strings.Contains(res.Summary, "2 of 3 addresses failing: 127.0.0.1, 127.0.0.3") {
		t.Errorf("summary %q", res.Summary)
	}

	// Primary down alone: the verdict speaks for itself, no address count.
	opts.Resolver = addrs("127.0.0.1", "127.0.0.2")
	res = Check(context.Background(), opts)
	if res.Status != probe.StatusDown || strings.Contains(res.Summary, "addresses failing") {
		t.Errorf("got %s (%s)", res.Status, res.Summary)
	}
}
