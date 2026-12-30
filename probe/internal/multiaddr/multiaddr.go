// Package multiaddr holds the multi-address logic shared by the STUN/TURN and
// SIP checks (spec "Addresses"): which resolved addresses to probe, and how
// per-address outcomes combine into one verdict.
package multiaddr

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/relayprobe/probe/probe"
)

// MaxProbed caps how many resolved addresses one check probes.
const MaxProbed = 4

// SkippedIPv6Message is the Addresses entry message for an unroutable IPv6.
const SkippedIPv6Message = "IPv6 not tested (no IPv6 route from this probe)"

// HasRoute connects a UDP socket to a (nothing is sent): false when the
// connect fails for any reason (no route, no IPv6 stack or address; errno
// values differ per OS).
func HasRoute(a netip.Addr) bool {
	network := "udp4"
	if a.Is6() {
		network = "udp6"
	}
	c, err := net.DialUDP(network, nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(a, 9)))
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// Join renders addresses as "a, b, c".
func Join(as []netip.Addr) string {
	s := make([]string, len(as))
	for i, a := range as {
		s[i] = a.String()
	}
	return strings.Join(s, ", ")
}

// Split caps resolved at MaxProbed and separates the IPv6 addresses route
// reports unroutable (skipped) from those to probe. It returns the capped list.
func Split(resolved []netip.Addr, route func(netip.Addr) bool) (capped, probed, skipped []netip.Addr) {
	if len(resolved) > MaxProbed {
		resolved = resolved[:MaxProbed]
	}
	for _, a := range resolved {
		if a.Is6() && !route(a) {
			skipped = append(skipped, a)
			continue
		}
		probed = append(probed, a)
	}
	return resolved, probed, skipped
}

// SkipNote describes skipped addresses ("" when none).
func SkipNote(skipped []netip.Addr) string {
	if len(skipped) == 0 {
		return ""
	}
	return "IPv6 not tested: no IPv6 route from this probe (" + Join(skipped) + ")"
}

// SkippedResults are the unknown Addresses entries for skipped addresses.
func SkippedResults(skipped []netip.Addr) []probe.AddressResult {
	var out []probe.AddressResult
	for _, a := range skipped {
		out = append(out, probe.AddressResult{IP: a.String(), Status: probe.StatusUnknown, Message: SkippedIPv6Message})
	}
	return out
}

// Outcome is one probed address's own result.
type Outcome struct {
	IP      string
	Status  probe.Status
	Message string // one-line outcome for CheckResult.Addresses
}

// Primary is the verdict of the address the top-level result describes (the
// primary, or the first address when every address failed).
type Primary struct {
	Status     probe.Status
	Summary    string // already includes Note, if any
	WarnReason string // why it warns; kept when the summary is rewritten
	Note       string // e.g. "redirected to X"; kept when the summary is rewritten
}

// Aggregate combines the outcomes of every probed address (in probe order)
// and the skipped ones into the check's status, summary and Addresses.
// primary is the index of the first address that passed, or -1.
//
// All failing → down ("all N addresses failing — …"); some failing → warn
// ("K of N addresses failing: …", keeping the primary's warn reason and
// note); a primary downed after passing counts as failing but keeps its own
// summary. Skipped (unknown) entries are listed but never change the status.
func Aggregate(target string, outs []Outcome, primary int, p Primary, skipped []netip.Addr) (probe.Status, string, []probe.AddressResult) {
	status, summary := p.Status, p.Summary
	var list []probe.AddressResult
	if len(outs) > 1 {
		var failing []string
		others := probe.StatusHealthy
		for i, o := range outs {
			list = append(list, probe.AddressResult{IP: o.IP, Status: o.Status, Message: o.Message})
			if o.Status == probe.StatusDown {
				failing = append(failing, o.IP)
			}
			if i != primary && o.Status != probe.StatusHealthy {
				others = probe.StatusWarn
			}
		}
		switch {
		case primary < 0:
			summary = fmt.Sprintf("all %d addresses failing — %s", len(outs), summary)
		case len(failing) > 1 || (len(failing) == 1 && status != probe.StatusDown):
			fail := fmt.Sprintf("%d of %d addresses failing: %s", len(failing), len(outs), strings.Join(failing, ", "))
			if status == probe.StatusDown {
				summary += "; " + fail
			} else {
				summary = fmt.Sprintf("%s: %s", target, fail)
				if p.WarnReason != "" {
					summary += "; " + p.WarnReason
				}
				if p.Note != "" {
					summary += " (" + p.Note + ")"
				}
			}
		case others != probe.StatusHealthy && status == probe.StatusHealthy:
			summary = fmt.Sprintf("%s reachable with warnings on other addresses — review addresses below", target)
		}
		if primary >= 0 {
			status = probe.WorstStatus(status, others)
		}
	}
	if note := SkipNote(skipped); note != "" {
		if len(outs) == 1 {
			list = []probe.AddressResult{{IP: outs[0].IP, Status: status, Message: outs[0].Message}}
		}
		list = append(list, SkippedResults(skipped)...)
		summary += " (" + note + ")"
	}
	return status, summary, list
}
