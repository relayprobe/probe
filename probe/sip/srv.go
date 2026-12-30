package sip

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/relayprobe/probe/probe"
	"github.com/relayprobe/probe/probe/netguard"
)

// SRVResolver is implemented by resolvers that answer SRV queries
// (*net.Resolver does). An Options.Resolver without it disables SRV lookups.
type SRVResolver interface {
	LookupSRV(ctx context.Context, service, proto, name string) (cname string, addrs []*net.SRV, err error)
}

// maxNameRunes caps server-supplied DNS names quoted in messages.
const maxNameRunes = 253

// errServiceNotOffered: the domain's SRV answer is the single "." target
// (RFC 2782: the service is decidedly not available).
var errServiceNotOffered = errors.New("service not offered")

// srvService is the SRV service and protocol for a SIP transport
// (RFC 3263 §4.1).
func srvService(transport string) (service, proto string) {
	switch transport {
	case "tls":
		return "sips", "tcp"
	case "udp":
		return "sip", "udp"
	default:
		return "sip", "tcp"
	}
}

// srvTarget is the chosen SRV record: target host (no trailing dot) and port.
type srvTarget struct {
	host string
	port int
}

// pickSRV returns the record with the lowest priority and, among those, the
// highest weight (first wins ties). Records with target "." or port 0 are
// unusable; if every record is "." the service is not offered.
func pickSRV(recs []*net.SRV) (srvTarget, error) {
	var best *net.SRV
	unavailable := 0
	for _, r := range recs {
		if r == nil {
			continue
		}
		if r.Target == "." || r.Target == "" {
			unavailable++
			continue
		}
		if r.Port == 0 {
			continue
		}
		if best == nil || r.Priority < best.Priority || (r.Priority == best.Priority && r.Weight > best.Weight) {
			best = r
		}
	}
	if best == nil {
		if unavailable > 0 && unavailable == len(recs) {
			return srvTarget{}, errServiceNotOffered
		}
		return srvTarget{}, errors.New("no usable SRV record")
	}
	return srvTarget{host: strings.TrimSuffix(best.Target, "."), port: int(best.Port)}, nil
}

// lookupSRV queries the SIP SRV record for domain. found is false when there
// is no usable record (fall back to the default port); err is set only when
// the service is declared unavailable. The step describes the outcome.
func lookupSRV(ctx context.Context, r netguard.Resolver, domain, transport string) (t srvTarget, found bool, step probe.StepResult, err error) {
	var sr SRVResolver = net.DefaultResolver
	if r != nil {
		var ok bool
		if sr, ok = r.(SRVResolver); !ok {
			return srvTarget{}, false, probe.StepResult{}, nil
		}
	}
	service, proto := srvService(transport)
	qname := "_" + service + "._" + proto + "." + domain
	start := time.Now()
	_, recs, lerr := sr.LookupSRV(ctx, service, proto, domain)
	step = probe.StepResult{Name: "SRV Lookup", Status: probe.StatusHealthy, RTTMs: time.Since(start).Milliseconds()}
	if lerr == nil {
		t, err = pickSRV(recs)
	} else {
		err = lerr
	}
	switch {
	case err == nil:
		step.Code = "OK"
		step.Message = fmt.Sprintf("%s → %s", qname, net.JoinHostPort(probe.CleanText(t.host, maxNameRunes), strconv.Itoa(t.port)))
		return t, true, step, nil
	case errors.Is(err, errServiceNotOffered):
		step.Status = probe.StatusDown
		step.Code = "UNAVAILABLE"
		step.Message = fmt.Sprintf("%s: SIP over %s not offered (SRV target \".\")", qname, strings.ToUpper(transport))
		return srvTarget{}, false, step, err
	case lerr == nil || isNotFound(lerr):
		step.Code = "NONE"
		step.Message = fmt.Sprintf("no SRV record for %s; using default port", qname)
		return srvTarget{}, false, step, nil
	default:
		step.Code = "ERROR"
		step.Message = fmt.Sprintf("SRV lookup failed (%s); using default port", probe.CleanText(lerr.Error(), 2*maxNameRunes))
		return srvTarget{}, false, step, nil
	}
}

// isNotFound reports a DNS answer saying the name has no SRV record.
func isNotFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

// resolveSRVTarget resolves a server-supplied SRV target host through
// netguard: private/reserved addresses are refused unless allowPrivate, and
// link-local/metadata (netguard.IsAlwaysRefused) always.
func resolveSRVTarget(ctx context.Context, host string, r netguard.Resolver, allowPrivate bool) ([]netip.Addr, error) {
	addrs, err := netguard.ResolvePublicIPs(ctx, host, r, allowPrivate)
	if err != nil {
		return nil, fmt.Errorf("SRV target %s: %s", probe.CleanText(host, maxNameRunes), probe.CleanText(err.Error(), 2*maxNameRunes))
	}
	for _, a := range addrs {
		if netguard.IsAlwaysRefused(a) {
			return nil, fmt.Errorf("SRV target %s: %w: %s (server-supplied)", probe.CleanText(host, maxNameRunes), netguard.ErrBlockedIP, a)
		}
	}
	return addrs, nil
}
