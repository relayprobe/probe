package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/alecthomas/kong"

	"github.com/tempophone/probe/probe"
	"github.com/tempophone/probe/probe/sip"
	"github.com/tempophone/probe/probe/turn"
)

var version = "0.1.0"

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
	Timeout      time.Duration `default:"5s" help:"Probe timeout."`
	JSON         bool          `help:"Emit machine-readable JSON output."`
	AllowPrivate bool          `default:"true" negatable:"" help:"Allow private/loopback targets."`
}

func (c *TurnCmd) Run() error {
	res := turn.Check(context.Background(), turn.Options{
		URL:          c.URL,
		Username:     c.Username,
		Credential:   c.Credential,
		Timeout:      c.Timeout,
		AllowPrivate: c.AllowPrivate,
		Region:       "cli-local",
	})
	return printResult(res, c.JSON)
}

type SipCmd struct {
	Host         string        `arg:"" help:"SIP host or host:port (e.g. sip.example.com:5061)."`
	Transport    string        `default:"tls" enum:"udp,tcp,tls" help:"SIP transport protocol."`
	Timeout      time.Duration `default:"5s" help:"Probe timeout."`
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
	return printResult(res, c.JSON)
}

type VersionCmd struct{}

func (c *VersionCmd) Run() error {
	fmt.Printf("tempophone-probe %s\n", version)
	return nil
}

func printResult(res probe.CheckResult, jsonOut bool) error {
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return err
		}
	} else {
		fmt.Printf("[%s] %s (%s) — %s (%d ms)\n", res.Status, res.Target, res.Transport, res.Summary, res.TotalRTTMs)
		for _, s := range res.Steps {
			fmt.Printf("  - %-16s [%-7s] %s (%d ms)\n", s.Name, s.Status, s.Message, s.RTTMs)
		}
	}
	if res.Status == probe.StatusDown {
		os.Exit(1)
	}
	return nil
}

func main() {
	var cli CLI
	kctx := kong.Parse(&cli,
		kong.Name("tempophone-probe"),
		kong.Description("Fast, zero-bloat STUN/TURN & SIP synthetic probe CLI."),
		kong.UsageOnError(),
	)
	kctx.FatalIfErrorf(kctx.Run())
}
