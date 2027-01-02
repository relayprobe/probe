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
// (wrapping netguard.ErrBlockedIP); then ports (empty: any), then the
// caller's guard (guardRefuses). A policy refusal is errRefusedByPolicy.
func vetServerSupplied(dst netip.AddrPort, original netip.Addr, opts Options, ports []uint16) error {
	ip := dst.Addr().WithZone("").Unmap()
	dst = netip.AddrPortFrom(ip, dst.Port())
	if err := netguard.AllowServerSupplied(ip, original, opts.AllowPrivate); err != nil {
		return err
	}
	if len(ports) > 0 && !slices.Contains(ports, dst.Port()) {
		return errRefusedByPolicy
	}
	if guardRefuses(dst, opts) {
		return errRefusedByPolicy
	}
	return nil
}

// guardRefuses reports whether opts.ServerSuppliedGuard refuses dst. The guard
// sees dst unmapped and zone-free and, when dst is an IPv6 transition address
// embedding an IPv4 (6to4, NAT64, IPv4-compatible — netguard lets these
// through for a private target with AllowPrivate), also the embedded IPv4
// with the same port: a refusal of either refuses dst. A nil guard refuses
// nothing.
func guardRefuses(dst netip.AddrPort, opts Options) bool {
	if opts.ServerSuppliedGuard == nil {
		return false
	}
	ip := dst.Addr().WithZone("").Unmap()
	if opts.ServerSuppliedGuard(netip.AddrPortFrom(ip, dst.Port())) != nil {
		return true
	}
	if v4 := netguard.EmbeddedIPv4(ip); v4 != ip {
		return opts.ServerSuppliedGuard(netip.AddrPortFrom(v4, dst.Port())) != nil
	}
	return false
}
