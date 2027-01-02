package turn

import (
	"context"
	"errors"
	"net/netip"
	"slices"

	"github.com/relayprobe/probe/probe/netguard"
)

var (
	// errInvalidPort: the server named port 0 — malformed, the server's fault.
	errInvalidPort = errors.New("invalid port 0")
	// errPortNotAllowed: Options.AlternatePorts does not list the port.
	errPortNotAllowed = errors.New("port not allowed by the probe's policy")
	// errRefusedByPolicy: Options.ServerSuppliedGuard refused the address. It
	// never carries the guard's own error text, which may describe the
	// caller's internals.
	errRefusedByPolicy = errors.New("address refused by the probe's policy")
)

// isPolicyRefusal reports a refusal by the caller's own policy (as opposed
// to netguard or a malformed address): the probing side's choice, not
// evidence that the server is broken, so it never grades down.
func isPolicyRefusal(err error) bool {
	return errors.Is(err, errPortNotAllowed) || errors.Is(err, errRefusedByPolicy)
}

// vetServerSupplied decides whether the probe may contact dst, an address a
// server told it to use, while probing original (the target's vetted IP).
// netguard.AllowServerSupplied runs first and its error is returned as is
// (wrapping netguard.ErrBlockedIP); then port 0 (errInvalidPort), then ports
// (empty: any; errPortNotAllowed), then the caller's guard (guardRefuses;
// errRefusedByPolicy).
func vetServerSupplied(ctx context.Context, dst netip.AddrPort, original netip.Addr, opts Options, ports []uint16) error {
	ip := dst.Addr().WithZone("").Unmap()
	dst = netip.AddrPortFrom(ip, dst.Port())
	if err := netguard.AllowServerSupplied(ip, original, opts.AllowPrivate); err != nil {
		return err
	}
	if dst.Port() == 0 {
		return errInvalidPort
	}
	if len(ports) > 0 && !slices.Contains(ports, dst.Port()) {
		return errPortNotAllowed
	}
	if guardRefuses(ctx, dst, opts) {
		return errRefusedByPolicy
	}
	return nil
}

// guardRefuses reports whether opts.ServerSuppliedGuard refuses dst. The guard
// sees dst unmapped and zone-free and, when dst is an IPv6 transition address
// netguard decodes (6to4, NAT64 64:ff9b::/96, IPv4-compatible — netguard lets
// these through for a private target with AllowPrivate), also the embedded
// IPv4 with the same port: a refusal of either refuses dst. A nil guard
// refuses nothing.
func guardRefuses(ctx context.Context, dst netip.AddrPort, opts Options) bool {
	if opts.ServerSuppliedGuard == nil {
		return false
	}
	ip := dst.Addr().WithZone("").Unmap()
	if opts.ServerSuppliedGuard(ctx, netip.AddrPortFrom(ip, dst.Port())) != nil {
		return true
	}
	if v4 := netguard.EmbeddedIPv4(ip); v4 != ip {
		return opts.ServerSuppliedGuard(ctx, netip.AddrPortFrom(v4, dst.Port())) != nil
	}
	return false
}
