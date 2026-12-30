package sip

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/relayprobe/probe/probe"
)

const (
	// Non-INVITE retransmission, RFC 3261 §17.1.2.2 (Timer E; the spec calls
	// it "Timer A"): T1 doubling up to T2; once a provisional arrives, every
	// further interval is T2.
	timerT1 = 500 * time.Millisecond
	timerT2 = 4 * time.Second

	maxHeaderBlock = 16 * 1024 // stream: status line + headers of one response
	maxBody        = 64 * 1024 // stream: body of a skipped response
	udpBufSize     = 64 * 1024

	maxReasonRunes = 128
	maxServerRunes = 128
)

// errMalformed: the server sent something that is not a bounded SIP message.
var errMalformed = errors.New("malformed response")

// request is one OPTIONS request and the identifiers a response must echo.
type request struct {
	raw    []byte
	branch string
	callID string
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// newRequest builds OPTIONS for uri (e.g. "sip:example.com"), with a Via
// sent-by of the socket's real local address.
func newRequest(uri, toHost, transport string, local net.Addr) request {
	sentBy := "probe.invalid"
	if local != nil {
		sentBy = local.String()
	}
	r := request{branch: "z9hG4bK-" + randomHex(8), callID: randomHex(12) + "@probe.relayprobe.net"}
	r.raw = []byte(fmt.Sprintf(
		"OPTIONS %s SIP/2.0\r\n"+
			"Via: SIP/2.0/%s %s;branch=%s;rport\r\n"+
			"Max-Forwards: 70\r\n"+
			"To: <sip:%s>\r\n"+
			"From: <sip:probe@probe.relayprobe.net>;tag=%s\r\n"+
			"Call-ID: %s\r\n"+
			"CSeq: 1 OPTIONS\r\n"+
			"User-Agent: RelayProbe/0.4 (+https://relayprobe.com/probes)\r\n"+
			"Accept: application/sdp\r\n"+
			"Content-Length: 0\r\n\r\n",
		uri, strings.ToUpper(transport), sentBy, r.branch, toHost, randomHex(6), r.callID,
	))
	return r
}

// response is a parsed SIP response head.
type response struct {
	code    int
	reason  string // cleaned
	server  string // Server or User-Agent, cleaned
	branch  string // top Via branch
	callID  string
	cseq    string // normalised "1 OPTIONS"
	bodyLen int
}

func (r response) statusText() string {
	if r.reason == "" {
		return strconv.Itoa(r.code)
	}
	return fmt.Sprintf("%d %s", r.code, r.reason)
}

func (r response) matches(req request) bool {
	return r.branch == req.branch && r.callID == req.callID && r.cseq == "1 OPTIONS"
}

// parseStatusLine parses "SIP/2.0 <code> <reason>" with code 100–699.
func parseStatusLine(line string) (code int, reason string, ok bool) {
	rest, found := strings.CutPrefix(line, "SIP/2.0 ")
	if !found {
		return 0, "", false
	}
	codeStr, reason, _ := strings.Cut(rest, " ")
	if len(codeStr) != 3 {
		return 0, "", false
	}
	code, err := strconv.Atoi(codeStr)
	if err != nil || code < 100 || code > 699 {
		return 0, "", false
	}
	return code, probe.CleanText(strings.TrimSpace(reason), maxReasonRunes), true
}

// isRequestLine reports a request ("METHOD uri SIP/2.0") the server sent us.
func isRequestLine(line string) bool {
	return strings.HasSuffix(line, " SIP/2.0") && strings.Count(line, " ") >= 2
}

// parseHead parses a message head (start line + header lines, no CRLFs).
// isReq is true for a server-sent request, which callers skip.
func parseHead(lines []string) (r response, isReq bool, err error) {
	if len(lines) == 0 {
		return r, false, errMalformed
	}
	var ok bool
	if r.code, r.reason, ok = parseStatusLine(lines[0]); !ok {
		if isRequestLine(lines[0]) {
			isReq = true
		} else {
			return r, false, errMalformed
		}
	}
	gotVia := false
	for _, l := range lines[1:] {
		name, val, found := strings.Cut(l, ":")
		if !found {
			continue // folded or junk line: ignored
		}
		val = strings.TrimSpace(val)
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "via", "v":
			if !gotVia {
				gotVia = true
				r.branch = viaBranch(val)
			}
		case "call-id", "i":
			r.callID = val
		case "cseq":
			r.cseq = strings.Join(strings.Fields(strings.ToUpper(val)), " ")
		case "content-length", "l":
			n, err := strconv.Atoi(val)
			if err != nil || n < 0 {
				return r, isReq, errMalformed
			}
			r.bodyLen = n
		case "server":
			r.server = probe.CleanText(val, maxServerRunes)
		case "user-agent":
			if r.server == "" {
				r.server = probe.CleanText(val, maxServerRunes)
			}
		}
	}
	return r, isReq, nil
}

// viaBranch returns the branch parameter of the first Via value in v.
func viaBranch(v string) string {
	first, _, _ := strings.Cut(v, ",")
	for _, p := range strings.Split(first, ";")[1:] {
		k, val, _ := strings.Cut(strings.TrimSpace(p), "=")
		if strings.EqualFold(k, "branch") {
			return strings.TrimSpace(val)
		}
	}
	return ""
}

// noFinalError: the deadline passed without a matching final response.
type noFinalError struct {
	provisional *response // last matching 1xx, if any
	discarded   int       // unmatched or unparsable messages dropped
}

func (e *noFinalError) Error() string {
	msg := "no final response before deadline"
	if e.provisional != nil {
		msg += " (last provisional: " + e.provisional.statusText() + ")"
	}
	if e.discarded > 0 {
		msg += fmt.Sprintf("; %d unmatched message(s) discarded", e.discarded)
	}
	return msg
}

func (e *noFinalError) Unwrap() error { return os.ErrDeadlineExceeded }

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

// transact sends req on conn and returns the first matching final response
// before deadline. 1xx and unmatched messages are skipped. On UDP the request
// is retransmitted per Timer E (500 ms doubling, capped at T2; T2 after a
// provisional), never past the deadline; unparsable datagrams are dropped. On
// streams each response head is bounded to maxHeaderBlock, a skipped
// message's body to maxBody, and anything unparsable is errMalformed; the
// accepted response's body is never read.
func transact(conn net.Conn, udp bool, deadline time.Time, req request) (response, error) {
	_ = conn.SetWriteDeadline(deadline)
	if _, err := conn.Write(req.raw); err != nil {
		return response{}, err
	}
	nf := &noFinalError{}
	accept := func(r response) bool {
		if !r.matches(req) {
			nf.discarded++
			return false
		}
		if r.code < 200 {
			p := r
			nf.provisional = &p
			return false
		}
		return true
	}
	if udp {
		return transactUDP(conn, deadline, req, nf, accept)
	}
	br := bufio.NewReaderSize(conn, maxHeaderBlock)
	_ = conn.SetReadDeadline(deadline)
	for {
		r, isReq, err := readStreamHead(br)
		if err == nil && (isReq || !accept(r)) {
			if isReq {
				nf.discarded++
			}
			err = discardBody(br, r.bodyLen)
			if err == nil {
				continue
			}
		}
		if err != nil {
			if isTimeout(err) {
				return response{}, nf
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return response{}, errors.New("connection closed before a final response")
			}
			return response{}, err
		}
		return r, nil
	}
}

func transactUDP(conn net.Conn, deadline time.Time, req request, nf *noFinalError, accept func(response) bool) (response, error) {
	buf := make([]byte, udpBufSize)
	interval := timerT1
	nextSend := time.Now().Add(interval)
	for {
		until := deadline
		if nextSend.Before(until) {
			until = nextSend
		}
		_ = conn.SetReadDeadline(until)
		n, err := conn.Read(buf)
		if err == nil {
			r, isReq, perr := parseDatagram(buf[:n])
			if perr != nil || isReq {
				nf.discarded++
				continue
			}
			if accept(r) {
				return r, nil
			}
			if nf.provisional != nil {
				interval = timerT2 // Proceeding: the running timer stays, later ones are T2
			}
			continue
		}
		if !isTimeout(err) {
			return response{}, err // e.g. ICMP port unreachable
		}
		now := time.Now()
		if !now.Before(deadline) {
			return response{}, nf
		}
		if !now.Before(nextSend) {
			if _, err := conn.Write(req.raw); err != nil {
				return response{}, err
			}
			interval = min(2*interval, timerT2)
			nextSend = now.Add(interval)
		}
	}
}

// parseDatagram parses the head of one datagram; like streams, lines may end
// in CRLF or bare LF.
func parseDatagram(b []byte) (response, bool, error) {
	var lines []string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSuffix(l, "\r")
		if l == "" {
			if len(lines) == 0 {
				continue // leading keep-alive
			}
			break // end of head
		}
		lines = append(lines, l)
	}
	return parseHead(lines)
}

// readStreamHead reads one message head, bounded to maxHeaderBlock (CRLF
// keep-alives before it included). The body is left unread.
func readStreamHead(br *bufio.Reader) (response, bool, error) {
	var lines []string
	total := 0
	for {
		line, err := br.ReadSlice('\n')
		total += len(line)
		if errors.Is(err, bufio.ErrBufferFull) || total > maxHeaderBlock {
			return response{}, false, errMalformed
		}
		if err != nil {
			return response{}, false, err
		}
		l := strings.TrimRight(string(line), "\r\n")
		if l == "" {
			if len(lines) == 0 {
				continue // keep-alive CRLF between messages
			}
			break
		}
		lines = append(lines, l)
	}
	return parseHead(lines)
}

// discardBody skips the body of a message the caller is not accepting,
// bounded to maxBody.
func discardBody(br *bufio.Reader, n int) error {
	if n > maxBody {
		return errMalformed
	}
	_, err := br.Discard(n)
	return err
}
