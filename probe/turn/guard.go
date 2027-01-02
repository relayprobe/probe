package turn

import (
	"errors"
	"net/netip"
	"slices"

	"github.com/relayprobe/probe/probe/netguard"
)

// errRefusedByPolicy: the caller's policy (Options.AlternatePorts,
// Options.ServerSuppliedGuard) refused a server-supplied address. It never
// carries the guard's own error text, which may describe the caller's
// internals.
var errRefusedByPolicy = errors.New("refused by the probe's policy")

// vetServerSupplied decides whether the probe may contact dst, an address a
// server told it to use, while probing original (the target's vetted IP).
// netguard.AllowServerSupplied runs first and its error is returned as is
// (wrapping netguard.ErrBlockedIP); then ports (empty: any), then
// opts.ServerSuppliedGuard on dst (unmapped, zone-free). A policy
// refusal is errRefusedByPolicy.
func vetServerSupplied(dst netip.AddrPort, original netip.Addr, opts Options, ports []uint16) error {
	ip := dst.Addr().WithZone("").Unmap()
	dst = netip.AddrPortFrom(ip, dst.Port())
	if err := netguard.AllowServerSupplied(ip, original, opts.AllowPrivate); err != nil {
		return err
	}
	if len(ports) > 0 && !slices.Contains(ports, dst.Port()) {
		return errRefusedByPolicy
	}
	if opts.ServerSuppliedGuard == nil {
		return nil
	}
	// IPv6 transition addresses embedding an IPv4 (6to4, NAT64,
	// IPv4-compatible) never get here — netguard refuses them — so the guard
	// sees the real destination.
	if opts.ServerSuppliedGuard(dst) != nil {
		return errRefusedByPolicy
	}
	return nil
}
