package monitor

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

const (
	// mailMaxLineBytes bounds a single protocol line, mailMaxResponseBytes the
	// whole reply and mailMaxResponseLines its line count. A hostile or broken
	// server must not be able to exhaust the single process's memory.
	mailMaxLineBytes     = 8 << 10
	mailMaxResponseBytes = 64 << 10
	mailMaxResponseLines = 64

	// mailDefaultTimeout is used when a monitor has no timeout configured.
	mailDefaultTimeout = 10 * time.Second
)

// mailTargetUsesHostname reports whether the target is a DNS name, so a dual
// stack (IPv4 + IPv6) check applies. Literal addresses, including scoped IPv6
// literals such as fe80::1%en0, are dialled on their own family only.
func mailTargetUsesHostname(target string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(target))
	if err != nil {
		return false
	}
	host = normalizeMailHost(host)
	return host != "" && !isMailLiteralAddress(host)
}

// normalizeMailHost trims a host once: surrounding spaces, brackets and one
// trailing dot. The same value is then used for dialling, TLS SNI and
// certificate verification.
func normalizeMailHost(host string) string {
	host = strings.TrimSpace(host)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	return strings.TrimSuffix(host, ".")
}

// isMailLiteralAddress reports whether host is an IP literal. netip handles
// scoped IPv6 literals (fe80::1%en0), which net.ParseIP rejects.
func isMailLiteralAddress(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}

// normalizeMailTarget normalises a host:port target once and returns the
// target to dial plus the bare host.
func normalizeMailTarget(target string) (dialTarget, host string, err error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(target))
	if err != nil {
		return "", "", err
	}
	host = asciiHost(normalizeMailHost(host))
	if host == "" {
		return "", "", errors.New("missing host")
	}
	return net.JoinHostPort(host, port), host, nil
}

// mailDialNetwork picks the dial network for a normalised host and family.
func mailDialNetwork(host string, family TCPAddressFamily) (string, error) {
	family = NormalizeTCPAddressFamily(string(family))

	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Unmap().Is4() {
			if family == TCPAddressFamilyIPv6 {
				return "", fmt.Errorf("ip family is IPv6 but target is IPv4")
			}
			return "tcp4", nil
		}
		if family == TCPAddressFamilyIPv4 {
			return "", fmt.Errorf("ip family is IPv4 but target is IPv6")
		}
		return "tcp6", nil
	}

	switch family {
	case TCPAddressFamilyIPv4:
		return "tcp4", nil
	case TCPAddressFamilyIPv6:
		return "tcp6", nil
	default:
		return "tcp", nil
	}
}

// mailCheckDeadline returns the single absolute deadline of one check: the
// start of the check plus the configured timeout (10s when unset), clamped to
// the context deadline. Every dial, handshake, read and write of the check
// derives from it.
func mailCheckDeadline(ctx context.Context, startedAt time.Time, timeout time.Duration) time.Time {
	if timeout <= 0 {
		timeout = mailDefaultTimeout
	}
	deadline := startedAt.Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	return deadline
}

// mailDialContext dials one address family. It is a variable so tests can
// exercise resolver-shaped dial errors without a live resolver.
var mailDialContext = func(ctx context.Context, timeout time.Duration, network, target string) (net.Conn, error) {
	return newMonitorDialer(timeout).DialContext(ctx, network, target)
}

// mailDialConn dials through the guarded monitor dialer, applies the absolute
// deadline and closes the connection when the context is cancelled, so a
// check never outlives its budget. The returned stop function must be
// deferred by the caller.
func mailDialConn(ctx context.Context, deadline time.Time, network, target string) (net.Conn, func(), error) {
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return nil, func() {}, context.DeadlineExceeded
	}

	conn, err := mailDialContext(ctx, remaining, network, target)
	if err != nil {
		return nil, func() {}, err
	}
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return nil, func() {}, err
	}

	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	return conn, func() { stop() }, nil
}

// mailFamilyUnavailable reports whether err means that an address family is
// simply not available here: no A/AAAA record for that family, the resolver's
// family filter finding no suitable address, or a socket family the host does
// not support. Such an attempt is neither up nor a connectivity failure.
func mailFamilyUnavailable(err error) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.IsNotFound && !dnsErr.IsTimeout && !dnsErr.IsTemporary
	}
	if tcpNoSuitableAddress(err) {
		return true
	}
	var unknownNetwork net.UnknownNetworkError
	if errors.As(err, &unknownNetwork) {
		return true
	}
	return errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EPROTONOSUPPORT)
}

// mailAttempt is one address family's attempt within a mail check.
type mailAttempt struct {
	family TCPAddressFamily
	result Result
	// neutral marks a family that could not be judged: it has no address of
	// its own, its socket family is unsupported, the caller cancelled the
	// check, or lookup alone exhausted the budget.
	neutral bool
	reason  string
}

func (a mailAttempt) up() bool {
	return a.result.Status == StatusUp || a.result.Status == StatusDegraded
}

// newMailAttempt classifies one family result for the dual-stack aggregation.
func newMailAttempt(parentCtx, ctx context.Context, family TCPAddressFamily, result Result, dialErr error) mailAttempt {
	attempt := mailAttempt{family: family, result: result}
	if attempt.up() {
		return attempt
	}

	switch {
	case callerContextCut(parentCtx, ctx):
		// Cancellation from the caller says nothing about the family's health.
		attempt.neutral = true
		attempt.reason = neutralReasonBudget
	case ctx.Err() != nil && mailLookupTimeout(dialErr):
		// A lookup that consumed the whole budget never reached the family.
		attempt.neutral = true
		attempt.reason = neutralReasonBudget
	case mailFamilyUnavailable(dialErr):
		attempt.neutral = true
		attempt.reason = neutralReasonNoAddress
	}
	return attempt
}

func mailLookupTimeout(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsTimeout
}

func mailAttemptLabel(label string, attempt mailAttempt) string {
	if attempt.neutral {
		if attempt.reason == "" {
			return label + " n/a"
		}
		return label + " n/a (" + attempt.reason + ")"
	}
	return formatAttemptLabel(label, attempt.result)
}

// aggregateMailDualStackResult merges the two family attempts of a mail check:
// at least one family up and none failed is Up (the message notes a missing
// family), one up next to a failed family is Degraded, and nothing up is Down.
//
// A family that could not be judged is neutral: no address of its own, caller
// cancellation, or lookup-only budget exhaustion. A resolved family's own
// timeout is a failure. Neutral only decides the wording of an all-neutral result.
//
// Accepted limitations: an attempt whose error lands within a few milliseconds
// of the deadline is classified by whichever of the two happens first, so that
// borderline is inherently scheduling dependent; neutral semantics only exist
// inside this aggregation, a single-family check returns its raw result.
func aggregateMailDualStackResult(monitorID int64, checkedAt time.Time, startedAt time.Time, protocol string, v4Attempt mailAttempt, v6Attempt mailAttempt) Result {
	result := Result{MonitorID: monitorID, CheckedAt: checkedAt, Status: StatusDown}
	// The check runs the two families concurrently: its latency is the wall
	// time of the whole check.
	result.Latency = time.Since(startedAt)

	v4Label := mailAttemptLabel("IPv4", v4Attempt)
	v6Label := mailAttemptLabel("IPv6", v6Attempt)
	details := v4Label + " · " + v6Label
	// Certificate metadata always describes the earliest expiry across all
	// attempts, including failed ones: an expired certificate of one family
	// must not be hidden by a healthy certificate of the other.
	adoptMailAttemptMetadata(&result, v4Attempt, v6Attempt)

	switch {
	case v4Attempt.up() && v6Attempt.up():
		result.Status = StatusUp
		if v4Attempt.result.Status == StatusDegraded || v6Attempt.result.Status == StatusDegraded {
			result.Status = StatusDegraded
		}
		state := "ok"
		if result.Status == StatusDegraded {
			state = "degraded"
		}
		result.Message = protocol + " dual stack " + state + " · " + details
	case v4Attempt.up() || v6Attempt.up():
		up, other := v4Attempt, v6Attempt
		if !v4Attempt.up() {
			up, other = v6Attempt, v4Attempt
		}
		result.Status = StatusDegraded
		if other.neutral {
			// A family without addresses (or cut short by the budget) is not
			// a failure: the monitor is healthy through the family that works.
			result.Status = StatusUp
			if up.result.Status == StatusDegraded {
				result.Status = StatusDegraded
			}
		}
		state := "ok"
		if result.Status == StatusDegraded {
			state = "degraded"
		}
		result.Message = protocol + " dual stack " + state + " · " + details
	default:
		result.Status = StatusDown
		state := "failed"
		if v4Attempt.neutral && v6Attempt.neutral {
			// Neither family could be judged at all: only now may the wording
			// name the budget, and a pure lack of addresses names the missing
			// addresses instead.
			if mailAttemptCutShort(v4Attempt) || mailAttemptCutShort(v6Attempt) {
				state = neutralReasonBudget
			} else {
				state = "failed: no addresses found"
			}
		}
		result.Message = protocol + " dual stack " + state + " · " + details
	}
	return result
}

// mailAttemptCutShort reports whether the check budget ended an attempt before
// it could be judged.
func mailAttemptCutShort(attempt mailAttempt) bool {
	return attempt.neutral && attempt.reason == neutralReasonBudget
}

// adoptMailAttemptMetadata copies certificate metadata from the attempt with
// the earliest certificate expiry, comparing the actual NotAfter timestamps so
// that certificates within the same day are ordered correctly. It runs over
// failed and neutral attempts too, so an expired certificate on one family is
// never hidden by a healthy one on the other.
func adoptMailAttemptMetadata(target *Result, attempts ...mailAttempt) {
	chosen := -1
	for i := range attempts {
		if attempts[i].result.TLSNotAfter == nil && attempts[i].result.TLSDaysRemaining == nil {
			continue
		}
		if chosen < 0 || mailCertificateExpiresBefore(attempts[i].result, attempts[chosen].result) {
			chosen = i
		}
	}
	if chosen < 0 {
		for i := range attempts {
			if attempts[i].result.TLSValid != nil {
				chosen = i
				break
			}
		}
	}
	if chosen < 0 {
		return
	}
	target.TLSValid = attempts[chosen].result.TLSValid
	target.TLSNotAfter = attempts[chosen].result.TLSNotAfter
	target.TLSDaysRemaining = attempts[chosen].result.TLSDaysRemaining
}

// mailCertificateExpiresBefore reports whether a expires before b, preferring
// the absolute NotAfter timestamp and falling back to the floored day count.
func mailCertificateExpiresBefore(a Result, b Result) bool {
	if a.TLSNotAfter != nil && b.TLSNotAfter != nil {
		return a.TLSNotAfter.Before(*b.TLSNotAfter)
	}
	if a.TLSDaysRemaining != nil && b.TLSDaysRemaining != nil {
		return *a.TLSDaysRemaining < *b.TLSDaysRemaining
	}
	return a.TLSNotAfter != nil && b.TLSNotAfter == nil
}

// markMailCertificateVerification records whether the peer certificate was
// actually verified. In insecure modes nothing was checked, so the result must
// not claim a valid certificate.
func markMailCertificateVerification(result *Result, verifyCertificate bool) {
	if verifyCertificate || result.TLSValid == nil {
		return
	}
	verified := false
	result.TLSValid = &verified
}

// mailTLSVerifySuffix marks success messages of modes that skip certificate
// verification.
func mailTLSVerifySuffix(verifyCertificate bool) string {
	if verifyCertificate {
		return ""
	}
	return " (certificate not verified)"
}

// finalizeMailTLSResult finalizes status and message and keeps the
// unverified-certificate marker on every message, including the expiry
// messages that replace okMessage.
func finalizeMailTLSResult(result *Result, okMessage string, warningDays int, verifyCertificate bool) {
	result.Status, result.Message = finalizeTLSResult(result, okMessage, warningDays)
	result.Message += mailTLSVerifySuffix(verifyCertificate)
}

// mailLineReader reads protocol lines with hard limits, so a hostile server
// cannot exhaust memory with an endless line or an endless reply.
type mailLineReader struct {
	reader *bufio.Reader
	total  int
	lines  int
}

func newMailLineReader(reader *bufio.Reader) *mailLineReader {
	return &mailLineReader{reader: reader}
}

// ReadLine returns the next line without its CRLF terminator.
func (l *mailLineReader) ReadLine() (string, error) {
	if l.lines >= mailMaxResponseLines {
		return "", fmt.Errorf("response exceeds %d lines", mailMaxResponseLines)
	}
	l.lines++

	var line []byte
	for {
		chunk, err := l.reader.ReadSlice('\n')
		line = append(line, chunk...)
		if len(line) > mailMaxLineBytes {
			return "", fmt.Errorf("response line exceeds %d bytes", mailMaxLineBytes)
		}
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return "", err
	}

	l.total += len(line)
	if l.total > mailMaxResponseBytes {
		return "", fmt.Errorf("response exceeds %d bytes", mailMaxResponseBytes)
	}
	return strings.TrimRight(string(line), "\r\n"), nil
}
