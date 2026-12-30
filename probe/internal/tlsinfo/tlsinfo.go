// Package tlsinfo dials TLS with manual certificate verification so that a
// verification failure still reports the leaf certificate's expiry and issuer
// together with the reason (expired, unknown authority, hostname mismatch).
package tlsinfo

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"net"
	"time"

	"github.com/relayprobe/probe/probe"
)

// Verification failure reasons.
var (
	ErrExpired          = errors.New("expired")
	ErrUnknownAuthority = errors.New("unknown authority")
	ErrHostnameMismatch = errors.New("hostname mismatch")
	ErrNotYetValid      = errors.New("not yet valid")
	ErrChainExpired     = errors.New("chain expired") // leaf in date, an intermediate (or the root) is not
)

const (
	warnDays   = 14
	maxIssuer  = 64
	maxErrText = 256
)

// Info describes the leaf certificate a server presented.
type Info struct {
	Days        *int   // whole days until NotAfter (negative once expired); nil when no certificate was seen
	Issuer      string // issuer common name, as presented (cleaned by Step)
	MatchedName string // the requested name the certificate matched
	VerifyErr   error  // non-nil when verification failed

	primary string // names[0]
}

// Dial connects to addr over TCP and completes a TLS handshake. The chain is
// verified against roots (nil = system roots) and the leaf must match any of
// names; names[0] is also sent as SNI. When verification fails, Dial returns a
// nil conn, an Info with Days/Issuer filled and VerifyErr set, and a non-nil
// error. Other failures (network, protocol) return a zero Info.
func Dial(ctx context.Context, d *net.Dialer, addr string, names []string, roots *x509.CertPool) (*tls.Conn, Info, error) {
	var info Info
	if len(names) == 0 {
		return nil, info, errors.New("tlsinfo: no server names")
	}
	info.primary = names[0]
	cfg := &tls.Config{
		ServerName:         names[0],
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // verification is done in VerifyConnection
		VerifyConnection: func(cs tls.ConnectionState) error {
			return inspect(cs, names, roots, &info)
		},
	}
	c, err := (&tls.Dialer{NetDialer: d, Config: cfg}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, info, err
	}
	return c.(*tls.Conn), info, nil
}

func inspect(cs tls.ConnectionState, names []string, roots *x509.CertPool, info *Info) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("server presented no certificate")
	}
	leaf := cs.PeerCertificates[0]
	now := time.Now()
	days := int(math.Floor(leaf.NotAfter.Sub(now).Hours() / 24))
	info.Days = &days
	info.Issuer = leaf.Issuer.CommonName

	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: now})
	if err != nil {
		var inv x509.CertificateInvalidError
		var ua x509.UnknownAuthorityError
		switch {
		case errors.As(err, &inv) && inv.Reason == x509.Expired:
			switch {
			case now.Before(leaf.NotBefore):
				info.VerifyErr = ErrNotYetValid
			case now.After(leaf.NotAfter):
				info.VerifyErr = ErrExpired
			default:
				info.VerifyErr = ErrChainExpired
			}
		case errors.As(err, &ua):
			info.VerifyErr = ErrUnknownAuthority
		default:
			info.VerifyErr = fmt.Errorf("certificate invalid: %w", err)
		}
		return info.VerifyErr
	}
	for _, n := range names {
		if leaf.VerifyHostname(n) == nil {
			info.MatchedName = n
			return nil
		}
	}
	info.VerifyErr = ErrHostnameMismatch
	return info.VerifyErr
}

// Step renders the "TLS Certificate" step for info. Server-supplied text is
// cleaned.
func Step(info Info, rttMs int64) probe.StepResult {
	st := probe.StepResult{Name: "TLS Certificate", RTTMs: rttMs}
	issuer := probe.CleanText(info.Issuer, maxIssuer)
	if info.VerifyErr != nil {
		st.Status = probe.StatusDown
		st.Code = "INVALID"
		msg := "Certificate " + probe.CleanText(info.VerifyErr.Error(), maxErrText) // e.g. "Certificate expired"
		if info.Days != nil {
			switch d := *info.Days; {
			case errors.Is(info.VerifyErr, ErrExpired) && d < -1:
				msg += fmt.Sprintf(" · %d days ago", -d)
			case errors.Is(info.VerifyErr, ErrExpired) && d == -1:
				msg += " · 1 day ago"
			case errors.Is(info.VerifyErr, ErrExpired):
				msg += " · today"
			case d >= 0:
				msg += fmt.Sprintf(" · leaf has %d days left", d)
			}
		}
		st.Message = fmt.Sprintf("%s (%s)", msg, issuer)
		return st
	}
	st.Code = "VALID"
	switch {
	case info.Days == nil:
		st.Status = probe.StatusHealthy
		st.Message = fmt.Sprintf("Valid (%s)", issuer)
	case *info.Days < warnDays:
		st.Status = probe.StatusWarn
		st.Message = fmt.Sprintf("Expiring soon · %d days left (%s)", *info.Days, issuer)
	default:
		st.Status = probe.StatusHealthy
		st.Message = fmt.Sprintf("Valid · expires in %d days (%s)", *info.Days, issuer)
	}
	if info.MatchedName != "" && info.MatchedName != info.primary {
		st.Message += fmt.Sprintf(" · matched %s", probe.CleanText(info.MatchedName, maxErrText))
	}
	return st
}
