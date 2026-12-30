package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"time"

	"github.com/alecthomas/kong"

	"github.com/relayprobe/probe/probe"
	"github.com/relayprobe/probe/probe/sip"
	"github.com/relayprobe/probe/probe/turn"
)

// version may be set at build time with -ldflags "-X main.version=v1.2.3".
// Otherwise it is taken from the module version embedded by `go install ...@vX.Y.Z`.
var version = ""

func resolveVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

// CLI exposes synthetic STUN/TURN and SIP probes for local dev and CI.
type CLI struct {
	Turn    TurnCmd    `cmd:"" help:"Run a STUN/TURN Binding & Allocate check."`
	Sip     SipCmd     `cmd:"" help:"Run a SIP OPTIONS & TLS check."`
	Version VersionCmd `cmd:"" help:"Print version."`
}

type TurnCmd struct {
	URL          string        `arg:"" help:"STUN/TURN URI (e.g. stun:stun.l.google.com:19302 or turns:turn.example.com:5349)."`
	Username     string        `help:"Optional TURN username."`
	Credential   string        `help:"Optional TURN credential."`
	Timeout      time.Duration `default:"10s" help:"Probe timeout."`
	JSON         bool          `help:"Emit machine-readable JSON output."`
	AllowPrivate bool          `default:"true" negatable:"" help:"Allow private/loopback targets."`
	TrustNetwork bool          `help:"This host has unrestricted UDP (public IP or 1:1 NAT): report a failed relay round-trip as down, not inconclusive."`
}

func (c *TurnCmd) options() turn.Options {
	return turn.Options{
		URL:              c.URL,
		Username:         c.Username,
		Credential:       c.Credential,
		Timeout:          c.Timeout,
		AllowPrivate:     c.AllowPrivate,
		TrustPeerNetwork: c.TrustNetwork,
		Region:           "cli-local",
	}
}

func (c *TurnCmd) Run() error {
	res := turn.Check(context.Background(), c.options())
	return printResult(res, c.JSON, c.Username != "" || c.Credential != "")
}

type SipCmd struct {
	Host         string        `arg:"" help:"SIP host or host:port (e.g. sip.example.com:5061)."`
	Transport    string        `default:"tls" enum:"udp,tcp,tls" help:"SIP transport protocol."`
	Timeout      time.Duration `default:"10s" help:"Probe timeout."`
	JSON         bool          `help:"Emit machine-readable JSON output."`
	AllowPrivate bool          `default:"true" negatable:"" help:"Allow private/loopback targets."`
}

func (c *SipCmd) Run() error {
	res := sip.Check(context.Background(), sip.Options{
		Host:         c.Host,
		Transport:    c.Transport,
		Timeout:      c.Timeout,
		AllowPrivate: c.AllowPrivate,
		Region:       "cli-local",
	})
	return printResult(res, c.JSON, false)
}

type VersionCmd struct{}

func (c *VersionCmd) Run() error {
	fmt.Printf("relayprobe %s\n", resolveVersion())
	return nil
}

func printResult(res probe.CheckResult, jsonOut, credentialsGiven bool) error {
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return err
		}
	} else {
		renderHuman(os.Stdout, res, credentialsGiven)
	}
	if code := exitCode(res.Status); code != 0 {
		os.Exit(code)
	}
	return nil
}

// exitCode is the process exit status for a verdict: non-zero only on down
// (warn and unknown are not failures).
func exitCode(s probe.Status) int {
	if s == probe.StatusDown {
		return 1
	}
	return 0
}

// renderHuman prints res for a terminal. credentialsGiven is whether the user
// passed --username/--credential (decides the "add credentials" hint).
func renderHuman(w io.Writer, res probe.CheckResult, credentialsGiven bool) {
	// Results can carry server-supplied text: strip terminal control characters.
	c := func(s string) string { return probe.CleanText(s, 0) }
	_, _ = fmt.Fprintf(w, "[%s] %s (%s) — %s (%d ms)\n", res.Status, c(res.Target), c(res.Transport), c(res.Summary), res.DurationMs)
	for _, s := range res.Steps {
		_, _ = fmt.Fprintf(w, "  - %-16s [%-7s] %s (%d ms)\n", c(s.Name), s.Status, c(s.Message), s.RTTMs)
	}
	for _, a := range res.Addresses {
		_, _ = fmt.Fprintf(w, "  * %-39s [%-7s] %s\n", c(a.IP), a.Status, c(a.Message))
	}
	switch res.Coverage {
	case probe.CoverageRelay:
		line := "relay verified"
		if res.RelayRTTMs != nil {
			line += fmt.Sprintf(" — relay RTT %d ms", *res.RelayRTTMs)
		}
		_, _ = fmt.Fprintln(w, "coverage:", line)
		return
	case probe.CoverageReachability:
		if res.Kind == "turn" && (res.Status == probe.StatusHealthy || res.Status == probe.StatusWarn) && !credentialsGiven {
			_, _ = fmt.Fprintln(w, "coverage: reachability only — add --username/--credential to test the relay")
			return
		}
	}
	if res.Coverage != "" {
		_, _ = fmt.Fprintln(w, "coverage:", res.Coverage)
	}
	if res.RelayRTTMs != nil {
		_, _ = fmt.Fprintf(w, "relay RTT %d ms\n", *res.RelayRTTMs)
	}
}

func main() {
	var cli CLI
	kctx := kong.Parse(&cli,
		kong.Name("relayprobe"),
		kong.Description("Fast, zero-bloat STUN/TURN & SIP synthetic probe CLI."),
		kong.UsageOnError(),
	)
	kctx.FatalIfErrorf(kctx.Run())
}
