//go:build coturn

package turn

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/relayprobe/probe/probe"
)

// Integration tests against a real coturn (see testdata/turnserver.conf and
// the "coturn" CI job). COTURN_ADDR is host:port, default 127.0.0.1:3478.

const (
	coturnUser = "probe"
	coturnPass = "probepass"

	coturnReleaseLag = 2500 * time.Millisecond
)

func coturnAddr(t *testing.T) string {
	t.Helper()
	addr := os.Getenv("COTURN_ADDR")
	if addr == "" {
		addr = "127.0.0.1:3478"
	}
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("coturn not reachable at %s: %v", addr, err)
	}
	_ = c.Close()
	return addr
}

// lastCredentialed is when the previous credentialed check finished; with
// user-quota=1 the next one must wait out coturn's release lag.
var lastCredentialed time.Time

func coturnCheck(t *testing.T, transport, user, pass string) probe.CheckResult {
	t.Helper()
	if user != "" {
		if wait := coturnReleaseLag - time.Since(lastCredentialed); wait > 0 {
			time.Sleep(wait)
		}
		defer func() { lastCredentialed = time.Now() }()
	}
	opts := Options{
		URL:          fmt.Sprintf("turn:%s?transport=%s", coturnAddr(t), transport),
		Username:     user,
		Credential:   pass,
		Timeout:      10 * time.Second,
		AllowPrivate: true,
	}
	return Check(context.Background(), opts)
}

func stepByName(res probe.CheckResult, name string) *probe.StepResult {
	for i := range res.Steps {
		if res.Steps[i].Name == name {
			return &res.Steps[i]
		}
	}
	return nil
}

func TestCoturnRelayRoundTrip(t *testing.T) {
	for _, transport := range []string{"udp", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			res := coturnCheck(t, transport, coturnUser, coturnPass)
			if res.Status != probe.StatusHealthy || res.Coverage != probe.CoverageRelay {
				t.Fatalf("status=%s coverage=%s summary=%q steps=%+v", res.Status, res.Coverage, res.Summary, res.Steps)
			}
			if res.RelayRTTMs == nil || *res.RelayRTTMs <= 0 {
				t.Fatalf("relay_rtt_ms = %v, want > 0", res.RelayRTTMs)
			}
		})
	}
}

func TestCoturnWrongPasswordIsDown(t *testing.T) {
	res := coturnCheck(t, "udp", coturnUser, "wrong-password")
	if res.Status != probe.StatusDown {
		t.Fatalf("status=%s summary=%q steps=%+v", res.Status, res.Summary, res.Steps)
	}
	if st := stepByName(res, stepAllocate); st == nil || st.Status != probe.StatusDown || !strings.Contains(st.Message, "credentials rejected") {
		t.Fatalf("want a down %q step blaming rejected credentials, got %+v", stepAllocate, res.Steps)
	}
	if strings.Contains(fmt.Sprint(res), "wrong-password") {
		t.Fatal("credential leaked into result")
	}
}

func TestCoturnNoCredentialsIsReachability(t *testing.T) {
	res := coturnCheck(t, "udp", "", "")
	if res.Status != probe.StatusHealthy || res.Coverage != probe.CoverageReachability {
		t.Fatalf("status=%s coverage=%s summary=%q steps=%+v", res.Status, res.Coverage, res.Summary, res.Steps)
	}
}

// With user-quota=1 a stranded allocation makes the next credentialed check
// fail with 486 (default lifetime is 10 minutes), so three successes in a row
// prove each one was released. coturn frees a refreshed-to-zero allocation (and
// its quota slot) on its ~1 s cleanup timer rather than synchronously, so the
// credentialed checks are spaced by coturnReleaseLag (see coturnCheck); an
// immediate retry would get a transient 486 even though the Refresh
// LIFETIME=0 succeeded.
func TestCoturnReleaseFreesQuota(t *testing.T) {
	for i := 1; i <= 3; i++ {
		res := coturnCheck(t, "udp", coturnUser, coturnPass)
		if res.Status != probe.StatusHealthy || res.Coverage == probe.CoverageReachability {
			t.Fatalf("check %d: status=%s coverage=%s summary=%q steps=%+v", i, res.Status, res.Coverage, res.Summary, res.Steps)
		}
		if st := stepByName(res, stepRelease); st == nil || st.Status != probe.StatusHealthy {
			t.Fatalf("check %d: %q step = %+v, want healthy", i, stepRelease, st)
		}
	}
}
