package turn

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/relayprobe/probe/probe"
)

const (
	stepAllocate  = "TURN Allocate"
	stepRelease   = "Release Allocation"
	stepAlternate = "Try Alternate"

	// releaseGrace lets the Refresh(LIFETIME=0) that ends a check run slightly
	// past the check deadline (spec: every check ends within Timeout + 250 ms).
	releaseGrace = 200 * time.Millisecond
)

// allocation is a TURN allocation the server holds until it is released.
type allocation struct {
	relayed  netip.AddrPort // invalid when the success response lacked XOR-RELAYED-ADDRESS
	creds    *creds         // nil when the allocation was made without authentication
	lifetime uint32         // seconds, from LIFETIME
	rtt      time.Duration  // round-trip of the Allocate request that created it
}

// allocate requests a UDP relay on t (RFC 8656 §7) and grades the outcome.
// family is 0x01 (IPv4, attribute omitted) or 0x02 (IPv6, REQUESTED-ADDRESS-FAMILY).
// c carries the username and password only; nil means no credentials.
//
// The first request is unauthenticated (allocateOpen). A 401 challenge with
// credentials is answered by one authenticated request (allocateAuth).
// A non-nil alloc means the server holds an allocation: the caller must
// release it, even when step is down (malformed success). A non-nil alt
// means 300 Try Alternate: the caller may follow it on a new connection.
func allocate(t *txn, family byte, c *creds) (alloc *allocation, step probe.StepResult, cov probe.Coverage, alt *netip.AddrPort) {
	var password string
	if c != nil {
		password = c.password
	}
	return allocateAuth(t, allocateOpen(t, family, password), c)
}

// openAllocation is the graded outcome of the unauthenticated Allocate.
type openAllocation struct {
	alloc *allocation // non-nil: the server holds an (open-relay) allocation
	step  probe.StepResult
	cov   probe.Coverage
	alt   *netip.AddrPort // 300 Try Alternate

	challenged   bool       // 401: an authenticated request may follow
	realm, nonce string     // from the 401 (either may be empty: malformed)
	attrs        []stunAttr // request attributes after any 440 fallback
	start        time.Time
}

func (o openAllocation) mk(status probe.Status, code, msg string) probe.StepResult {
	return probe.StepResult{Name: stepAllocate, Status: status, Code: code, Message: msg, RTTMs: time.Since(o.start).Milliseconds()}
}

// allocateOpen sends the unauthenticated Allocate. A 440 for the IPv6 family
// is retried once without it (IPv4 relay). password only redacts server text.
func allocateOpen(t *txn, family byte, password string) openAllocation {
	o := openAllocation{start: time.Now(), cov: probe.CoverageReachability}
	o.attrs = []stunAttr{{typ: attrRequestedTransport, val: []byte{17, 0, 0, 0}}}
	if family == 0x02 {
		o.attrs = append(o.attrs, stunAttr{typ: attrRequestedAddressFamily, val: []byte{0x02, 0, 0, 0}})
	}
	retried := false
	for {
		sent := time.Now()
		msgType, resp, txID, err := doAllocate(t, o.attrs, nil)
		if err != nil {
			o.step = o.mk(notAnswering(err, password))
			return o
		}
		if msgType == stunMsgAllocateSuccess {
			a, ok := newAllocation(resp, txID, nil)
			a.rtt = time.Since(sent)
			o.alloc = a
			if !ok {
				o.step = o.mk(probe.StatusDown, "MALFORMED", "malformed Allocate success (no XOR-RELAYED-ADDRESS)")
				return o
			}
			o.step = o.mk(probe.StatusWarn, "OK", fmt.Sprintf("relay accepts unauthenticated allocations — open relay (%s)", a.relayed))
			o.cov = probe.CoverageAllocation
			return o
		}
		code, reason := parseErrorCode(resp[attrErrorCode])
		reason = serverText(reason, password)
		// RFC 8656 §7.2: 440 for an IPv6 REQUESTED-ADDRESS-FAMILY → one retry
		// without the attribute (an IPv4 relay is still a relay to test).
		if familyRefused(code, resp) && len(o.attrs) > 1 && !retried {
			retried, o.attrs = true, o.attrs[:1]
			continue
		}
		if code != 401 {
			st, c, msg, alt := gradeAllocateError(code, reason, resp)
			o.step, o.alt = o.mk(st, c, msg), alt
			return o
		}
		o.challenged = true
		o.realm, o.nonce = string(resp[attrRealm]), string(resp[attrNonce])
		o.step = o.mk(probe.StatusHealthy, "401 AUTH", "401 challenge received — auth active; relay not verified (add credentials)")
		return o
	}
}

// allocateAuth answers o's 401 challenge with credentials c (retried once on
// 438 Stale Nonce, once without the IPv6 family on 440). Without a challenge
// or without credentials it returns o's own outcome.
func allocateAuth(t *txn, o openAllocation, c *creds) (alloc *allocation, step probe.StepResult, cov probe.Coverage, alt *netip.AddrPort) {
	if !o.challenged || c == nil {
		return o.alloc, o.step, o.cov, o.alt
	}
	reach := probe.CoverageReachability
	if o.realm == "" || o.nonce == "" {
		return nil, o.mk(probe.StatusDown, "401", "malformed 401 challenge (missing REALM/NONCE)"), reach, nil
	}
	attrs := o.attrs
	authStart := time.Now() // the step's RTT is this request's, not the challenge's
	mk := func(status probe.Status, code, msg string) probe.StepResult {
		return probe.StepResult{Name: stepAllocate, Status: status, Code: code, Message: msg, RTTMs: time.Since(authStart).Milliseconds()}
	}
	ac := &creds{username: c.username, password: c.password, realm: o.realm, nonce: o.nonce}
	staleRetried, familyRetried := false, false
	for {
		sent := time.Now()
		msgType, resp, txID, err := doAllocate(t, attrs, ac)
		if err != nil {
			if t.udp && isTimeout(err) && !errors.Is(err, errNoBudget) {
				// The answer may be lost while the allocation exists: free it.
				blindRelease(t, ac)
			}
			return nil, mk(notAnswering(err, c.password)), reach, nil
		}
		if msgType == stunMsgAllocateSuccess {
			a, ok := newAllocation(resp, txID, ac)
			a.rtt = time.Since(sent)
			if !ok {
				return a, mk(probe.StatusDown, "MALFORMED", "malformed Allocate success (no XOR-RELAYED-ADDRESS)"), reach, nil
			}
			return a, mk(probe.StatusHealthy, "OK", fmt.Sprintf("Authenticated relay allocated (%s)", a.relayed)), probe.CoverageAllocation, nil
		}
		code, reason := parseErrorCode(resp[attrErrorCode])
		reason = serverText(reason, c.password)
		if code == 438 && !staleRetried {
			staleRetried = true
			refreshChallenge(ac, resp)
			continue
		}
		if familyRefused(code, resp) && len(attrs) > 1 && !familyRetried {
			familyRetried, attrs = true, attrs[:1]
			continue
		}
		if code == 401 || code == 441 {
			return nil, mk(probe.StatusDown, strconv.Itoa(code), fmt.Sprintf("credentials rejected (%d %s)", code, reason)), reach, nil
		}
		st, errCode, msg, alt := gradeAllocateError(code, reason, resp)
		return nil, mk(st, errCode, msg), reach, alt
	}
}

// familyRefused reports an Allocate error that refuses the IPv6
// REQUESTED-ADDRESS-FAMILY: 440, or 420 Unknown Attribute listing it.
func familyRefused(code int, resp map[uint16][]byte) bool {
	if code == 440 {
		return true
	}
	if code != 420 {
		return false
	}
	list := resp[attrUnknownAttributes]
	for i := 0; i+2 <= len(list); i += 2 {
		if binary.BigEndian.Uint16(list[i:]) == attrRequestedAddressFamily {
			return true
		}
	}
	return false
}

// blindRelease sends one Refresh LIFETIME=0 with c, past the deadline within
// releaseGrace, and does not wait: after an unanswered authenticated Allocate
// on UDP, the allocation may exist even though its success response was lost
// (a 437 for one that does not exist is equally ignored).
func blindRelease(t *txn, c *creds) {
	req, _ := buildRequest(stunMsgRefreshRequest, []stunAttr{{typ: attrLifetime, val: []byte{0, 0, 0, 0}}}, c)
	_ = t.conn.SetWriteDeadline(time.Now().Add(releaseGrace))
	_, _ = t.conn.Write(req)
}

// doAllocate sends one Allocate request and returns the matching response.
func doAllocate(t *txn, attrs []stunAttr, c *creds) (uint16, map[uint16][]byte, [12]byte, error) {
	req, txID := buildRequest(stunMsgAllocateRequest, attrs, c)
	msgType, resp, err := t.do(req, txID)
	return msgType, resp, txID, err
}

// newAllocation builds the allocation from a success response. ok is false
// when XOR-RELAYED-ADDRESS is missing or malformed; the allocation is still
// returned so it can be released.
func newAllocation(resp map[uint16][]byte, txID [12]byte, c *creds) (*allocation, bool) {
	a := &allocation{creds: c}
	if v := resp[attrLifetime]; len(v) == 4 {
		a.lifetime = binary.BigEndian.Uint32(v)
	}
	relayed, ok := parseXORAddrPort(resp[attrXORRelayedAddress], txID)
	if ok {
		a.relayed = netip.AddrPortFrom(relayed.Addr().Unmap(), relayed.Port())
	}
	return a, ok
}

// gradeAllocateError grades an Allocate error other than an auth failure.
func gradeAllocateError(code int, reason string, resp map[uint16][]byte) (probe.Status, string, string, *netip.AddrPort) {
	switch code {
	case 0:
		return probe.StatusDown, "MALFORMED", "malformed Allocate error response (no ERROR-CODE)", nil
	case 300:
		alt, ok := parseAddrPort(resp[attrAlternateServer])
		if !ok {
			return probe.StatusDown, "300", "malformed 300 Try Alternate (no ALTERNATE-SERVER)", nil
		}
		alt = netip.AddrPortFrom(alt.Addr().Unmap(), alt.Port())
		return probe.StatusHealthy, "300", fmt.Sprintf("300 Try Alternate — redirected to %s", alt), &alt
	case 486:
		return probe.StatusWarn, "486", fmt.Sprintf("quota reached for this user (486 %s)", reason), nil
	}
	return probe.StatusDown, strconv.Itoa(code), fmt.Sprintf("Allocate rejected (%d %s)", code, reason), nil
}

func notAnswering(err error, password string) (probe.Status, string, string) {
	if isTimeout(err) {
		return probe.StatusDown, "TIMEOUT", "TURN service not answering (no Allocate response before deadline)"
	}
	return probe.StatusDown, "ERROR", fmt.Sprintf("TURN service not answering (%s)", redact(err.Error(), password))
}

// refreshChallenge applies the NONCE (and REALM, if sent) of a 438 response.
func refreshChallenge(c *creds, resp map[uint16][]byte) {
	if v := resp[attrNonce]; len(v) > 0 {
		c.nonce = string(v)
	}
	if v := resp[attrRealm]; len(v) > 0 {
		c.realm = string(v)
	}
}

// release deletes a by sending Refresh with LIFETIME=0 (RFC 8656 §7.5),
// authenticated when a was, retried once on 438. It is best effort: failures
// are warn, never down, and Check leaves the step out of the verdict. It may
// run up to releaseGrace past t's deadline.
func release(t *txn, a *allocation) probe.StepResult {
	start := time.Now()
	saved := t.deadline
	t.deadline = saved.Add(releaseGrace)
	defer func() { t.deadline = saved }()

	var password string
	if a.creds != nil {
		password = a.creds.password
	}
	mk := func(status probe.Status, code, msg string) probe.StepResult {
		return probe.StepResult{Name: stepRelease, Status: status, Code: code, Message: msg, RTTMs: time.Since(start).Milliseconds()}
	}
	expiry := fmt.Sprintf("the server frees it when its lifetime (%d s) expires", a.lifetime)

	attrs := []stunAttr{{typ: attrLifetime, val: []byte{0, 0, 0, 0}}}
	for attempt := 0; ; attempt++ {
		req, txID := buildRequest(stunMsgRefreshRequest, attrs, a.creds)
		msgType, resp, err := t.do(req, txID)
		if err != nil {
			code := "ERROR"
			if isTimeout(err) {
				code = "TIMEOUT"
			}
			return mk(probe.StatusWarn, code, fmt.Sprintf("release not confirmed (%s); %s", redact(err.Error(), password), expiry))
		}
		if msgType == stunMsgRefreshSuccess {
			return mk(probe.StatusHealthy, "OK", "Allocation released")
		}
		code, reason := parseErrorCode(resp[attrErrorCode])
		reason = serverText(reason, password)
		if code == 438 && attempt == 0 && a.creds != nil {
			refreshChallenge(a.creds, resp)
			continue
		}
		return mk(probe.StatusWarn, strconv.Itoa(code), fmt.Sprintf("release rejected (%d %s); %s", code, reason, expiry))
	}
}

// dialAlternate opens a connection to a 300 Try Alternate server. The address
// must pass vetServerSupplied against original (the target IP) — the
// private/reserved check, then opts.AlternatePorts and opts.ServerSuppliedGuard
// — before it is dialled; TLS verifies parsed.Host (the original hostname),
// not the alternate's IP. On failure tx is nil and steps explain: a netguard
// refusal is BLOCKED (down), port 0 MALFORMED (down), and a refusal by the
// caller's policy INCONCLUSIVE (healthy — the probe's choice, not the
// server's failure).
func dialAlternate(ctx context.Context, parsed ParsedURL, original netip.Addr, alt netip.AddrPort, opts Options) (*txn, []probe.StepResult) {
	ip := alt.Addr().WithZone("").Unmap()
	alt = netip.AddrPortFrom(ip, alt.Port())
	if err := vetServerSupplied(ctx, alt, original, opts, opts.AlternatePorts); err != nil {
		step := probe.StepResult{Name: stepAlternate, Status: probe.StatusDown, Code: "BLOCKED",
			Message: fmt.Sprintf("alternate server %s is not allowed (private or reserved range)", alt)}
		switch {
		case errors.Is(err, errInvalidPort):
			step.Code, step.Message = "MALFORMED", fmt.Sprintf("alternate server %s has invalid port 0", alt)
		case errors.Is(err, errPortNotAllowed):
			// Our policy, not the server's failure: never down.
			step.Status, step.Code = probe.StatusHealthy, "INCONCLUSIVE"
			step.Message = fmt.Sprintf("redirect not followed: this probe's policy does not allow port %d (alternate server %s)", alt.Port(), alt)
		case errors.Is(err, errRefusedByPolicy):
			step.Status, step.Code = probe.StatusHealthy, "INCONCLUSIVE"
			step.Message = fmt.Sprintf("redirect not followed: this probe's policy does not allow contacting alternate server %s", alt)
		}
		return nil, []probe.StepResult{step}
	}
	conn, tlsStep, _, err := dialTransport(ctx, parsed, alt.String(), opts.Timeout)
	var steps []probe.StepResult
	if tlsStep != nil {
		tlsStep.Message = fmt.Sprintf("alternate %s: %s", alt, probe.CleanText(tlsStep.Message, maxTLSTextRunes))
		steps = append(steps, *tlsStep)
	}
	if err != nil {
		if tlsStep == nil {
			steps = append(steps, probe.StepResult{Name: stepAlternate, Status: probe.StatusDown, Message: fmt.Sprintf("cannot connect to alternate server %s: %s", alt, probe.CleanText(err.Error(), maxTLSTextRunes))})
		}
		return nil, steps
	}
	deadline, _ := ctx.Deadline()
	return &txn{conn: conn, udp: parsed.Transport == "udp", deadline: deadline}, steps
}

const (
	// maxReasonRunes caps a server-supplied reason phrase (RFC 8489 §14.8: < 128 characters).
	maxReasonRunes = 127
	// maxTLSTextRunes caps TLS messages that quote certificate fields.
	maxTLSTextRunes = 256
)

// serverText makes a server-supplied string (e.g. an ERROR-CODE reason) safe
// for a message: password removed, control and invisible runes dropped,
// length capped. Redaction runs before and after cleaning (a password split
// by control runes reassembles when they are dropped) and before the cap (so
// the cap cannot leave a password prefix behind).
func serverText(s, password string) string {
	s = redact(s, password)
	s = probe.CleanText(s, 0)
	s = redact(s, probe.CleanText(password, 0))
	return probe.CleanText(s, maxReasonRunes)
}

// redact removes the password from text that did not come from us (reason
// phrases, errors). Our own wording is never redacted.
func redact(text, password string) string {
	if password == "" {
		return text
	}
	return strings.ReplaceAll(text, password, "[redacted]")
}
