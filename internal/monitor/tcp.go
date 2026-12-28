package monitor

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Dual-stack attempts that could not be judged, and the labels they carry.
// Shared by every dual-stack checker.
const (
	neutralReasonNoAddress = "no address"
	neutralReasonBudget    = "check budget exhausted"
)

// callerContextCut reports cancellation by the caller, including the small
// scheduling window where a child deadline fires before the parent's Err is set.
func callerContextCut(parentCtx, checkCtx context.Context) bool {
	if parentCtx.Err() != nil {
		return true
	}
	if checkCtx.Err() == nil {
		return false
	}
	parentDeadline, parentOK := parentCtx.Deadline()
	checkDeadline, checkOK := checkCtx.Deadline()
	return parentOK && checkOK && parentDeadline.Equal(checkDeadline) && !time.Now().Before(parentDeadline)
}

type TCPChecker struct {
	lookupIP    func(context.Context, string, string) ([]net.IP, error)
	dialContext func(context.Context, string, string, time.Duration) (net.Conn, error)
}

func (c TCPChecker) Check(ctx context.Context, item Monitor) (result Result) {
	startedAt := time.Now()
	checkedAt := startedAt.UTC()
	defer func() {
		result.Latency = time.Since(startedAt)
	}()
	result = Result{
		MonitorID: item.ID,
		CheckedAt: checkedAt,
		Status:    StatusDown,
	}

	securityMode, verifyCertificate, family, ok := ParseTCPTLSMode(item.TLSMode)
	if !ok {
		result.Message = fmt.Sprintf("invalid tcp tls mode: %q", item.TLSMode)
		return result
	}
	target, host, port, err := normalizeTCPTarget(item.Target)
	if err != nil {
		result.Message = fmt.Sprintf("invalid tcp target: %v", err)
		return result
	}

	item.Timeout = effectiveTCPTimeout(item.Timeout)
	checkCtx, cancel := context.WithTimeout(ctx, item.Timeout)
	defer cancel()

	literalFamily, literal := tcpLiteralFamily(host)
	if family == TCPAddressFamilyDual && !literal {
		var v4Attempt, v6Attempt Result
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			v4Attempt = c.checkDualStackTarget(ctx, checkCtx, item, checkedAt, "tcp4", "ip4", target, host, securityMode, verifyCertificate)
		}()
		go func() {
			defer wg.Done()
			v6Attempt = c.checkDualStackTarget(ctx, checkCtx, item, checkedAt, "tcp6", "ip6", target, host, securityMode, verifyCertificate)
		}()
		wg.Wait()
		return aggregateTCPDualStack(startedAt, checkedAt, item.ID, v4Attempt, v6Attempt)
	}

	network, err := tcpDialNetwork(target, family)
	if err != nil {
		result.Message = fmt.Sprintf("invalid tcp target: %v", err)
		return result
	}
	if literal && family != TCPAddressFamilyDual && family != literalFamily {
		result.Message = fmt.Sprintf("invalid tcp target: address family is %s but target is %s", family, literalFamily)
		return result
	}

	dialTarget := canonicalTCPDialTarget(host, port)
	serverName := tcpTLSServerName(host)
	result = c.checkTarget(checkCtx, item, checkedAt, network, dialTarget, serverName, securityMode, verifyCertificate)
	if result.Status == StatusUnknown {
		// Neutral absence only exists inside the dual-stack aggregation: a
		// single-family check reports the missing address as its outcome.
		result.Status = StatusDown
		result.Message = "tcp connect failed: no address for the selected family"
	}
	return result
}

func effectiveTCPTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return 10 * time.Second
	}
	return timeout
}

// tcpDialTimeout derives a dial timeout from the one absolute deadline of the
// check that the context carries.
func tcpDialTimeout(ctx context.Context) time.Duration {
	deadline, ok := ctx.Deadline()
	if !ok {
		return 0
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return 0
	}
	return remaining
}

func normalizeTCPTarget(raw string) (target string, host string, port string, err error) {
	target = strings.TrimSpace(raw)
	host, port, err = net.SplitHostPort(target)
	if err != nil {
		return "", "", "", err
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return "", "", "", fmt.Errorf("missing host")
	}
	if port == "" {
		return "", "", "", fmt.Errorf("missing port")
	}
	for _, digit := range port {
		if digit < '0' || digit > '9' {
			return "", "", "", fmt.Errorf("port must be numeric and between 1 and 65535")
		}
	}
	portNumber, parseErr := strconv.Atoi(port)
	if parseErr != nil || portNumber < 1 || portNumber > 65535 {
		return "", "", "", fmt.Errorf("port must be numeric and between 1 and 65535")
	}
	port = strconv.Itoa(portNumber)
	host = asciiHost(host)
	return net.JoinHostPort(host, port), host, port, nil
}

func tcpLiteralFamily(host string) (TCPAddressFamily, bool) {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return TCPAddressFamilyDual, false
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	if addr.Is4() {
		return TCPAddressFamilyIPv4, true
	}
	return TCPAddressFamilyIPv6, true
}

func canonicalTCPDialTarget(host string, port string) string {
	if addr, err := netip.ParseAddr(host); err == nil && addr.Is4In6() {
		host = addr.Unmap().WithZone("").String()
	}
	return net.JoinHostPort(host, port)
}

func tcpTLSServerName(host string) string {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	return addr.Unmap().WithZone("").String()
}

func (c TCPChecker) checkDualStackTarget(parentCtx, ctx context.Context, item Monitor, checkedAt time.Time, network string, lookupNetwork string, target string, host string, securityMode TLSMode, verifyCertificate bool) Result {
	startedAt := time.Now()
	addresses, err := c.lookupHostIP(ctx, lookupNetwork, host)
	if len(addresses) == 0 && tcpFamilyUnavailable(err) {
		return Result{
			MonitorID: item.ID,
			CheckedAt: checkedAt,
			Status:    StatusUnknown,
			Latency:   time.Since(startedAt),
			Message:   neutralReasonNoAddress,
		}
	}
	if err != nil {
		return neutralTCPAttemptAfterCut(ctx.Err() != nil, Result{
			MonitorID: item.ID,
			CheckedAt: checkedAt,
			Status:    StatusDown,
			Latency:   time.Since(startedAt),
			Message:   fmt.Sprintf("tcp %s resolution failed: %v", lookupNetwork, err),
		})
	}
	return neutralTCPAttemptAfterCut(callerContextCut(parentCtx, ctx), c.checkTarget(ctx, item, checkedAt, network, target, host, securityMode, verifyCertificate))
}

func (c TCPChecker) lookupHostIP(ctx context.Context, network, host string) ([]net.IP, error) {
	if c.lookupIP != nil {
		return c.lookupIP(ctx, network, host)
	}
	return net.DefaultResolver.LookupIP(ctx, network, host)
}

// dialTCPContext dials one attempt through the guarded monitor dialer. It is a
// method field so tests can exercise resolver-shaped dial errors (a family
// filter fails the dial itself, not only the lookup).
func (c TCPChecker) dialTCPContext(ctx context.Context, network, target string) (net.Conn, error) {
	timeout := tcpDialTimeout(ctx)
	if c.dialContext != nil {
		return c.dialContext(ctx, network, target, timeout)
	}
	return newMonitorDialer(timeout).DialContext(ctx, network, target)
}

// applyTCPDialFailure classifies a dial error. A dial that fails because the
// selected family has no address here (Go's family filter returns
// *net.AddrError "no suitable address found", or the host lacks the socket
// family) is a neutral absent family, not an unreachable one, so a healthy
// result of the other family stays Up.
func applyTCPDialFailure(result *Result, securityMode TLSMode, err error) {
	if tcpFamilyUnavailable(err) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		result.Status = StatusUnknown
		result.Message = neutralReasonNoAddress
		return
	}
	if securityMode == TLSModeNone {
		result.Message = fmt.Sprintf("tcp connect failed: %v", err)
		return
	}
	result.Message = fmt.Sprintf("tcp tls handshake failed: %v", err)
}

// tcpFamilyUnavailable reports whether a family lookup found nothing usable:
// an empty address list (nil error), no record of that family, the resolver's
// family filter finding no suitable address, or a socket family the host does
// not support. Such an attempt is neither up nor a connectivity failure. An
// operational resolver error (timeout, SERVFAIL, refused) is a real failure.
func tcpFamilyUnavailable(err error) bool {
	if err == nil {
		return true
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

// tcpNoSuitableAddress matches Go's family filter error: a lookup or dial for
// one family of a name that only resolves to the other family fails with
// *net.AddrError "no suitable address found" instead of a not-found DNS error.
func tcpNoSuitableAddress(err error) bool {
	var addrErr *net.AddrError
	if errors.As(err, &addrErr) {
		return strings.Contains(addrErr.Err, "no suitable address found")
	}
	return false
}

// neutralTCPAttemptAfterCut applies the cutoff classification to an attempt.
// Lookup uses check-context expiration; resolved attempts use callerContextCut
// so the monitor's own earlier timeout remains a family failure.
//
// Accepted limitations: an attempt whose error lands within a few milliseconds
// of the deadline is classified by whichever of the two happens first, so such
// a borderline outcome is inherently scheduling dependent. Neutral semantics
// also only exist inside the dual-stack aggregation; a single-family check
// returns the raw result of its one attempt.
func neutralTCPAttemptAfterCut(cut bool, attempt Result) Result {
	if !cut || attempt.Status == StatusUp || attempt.Status == StatusDegraded || attempt.Status == StatusUnknown {
		return attempt
	}
	attempt.Status = StatusUnknown
	attempt.Message = neutralReasonBudget
	return attempt
}

func aggregateTCPDualStack(startedAt time.Time, checkedAt time.Time, monitorID int64, v4Attempt Result, v6Attempt Result) Result {
	result := Result{
		MonitorID: monitorID,
		CheckedAt: checkedAt,
		Status:    StatusDown,
		Latency:   time.Since(startedAt),
	}
	attempts := []Result{v4Attempt, v6Attempt}
	successes := 0
	failures := 0
	degraded := false
	for _, attempt := range attempts {
		switch attempt.Status {
		case StatusUp:
			successes++
		case StatusDegraded:
			successes++
			degraded = true
		case StatusUnknown:
		default:
			failures++
		}
	}
	adoptEarliestTCPAttemptMetadata(&result, attempts...)

	state := "ok"
	switch {
	case successes == 0 && failures == 0:
		result.Status = StatusDown
		state = tcpAllNeutralState(attempts)
	case successes == 0:
		result.Status = StatusDown
		state = "failed"
	case failures > 0:
		result.Status = StatusDegraded
		state = "degraded"
	case degraded:
		result.Status = StatusDegraded
		state = "degraded"
	default:
		result.Status = StatusUp
	}
	result.Message = "TCP dual stack " + state + " · " + formatTCPFamilyAttemptLabel("IPv4", v4Attempt) + " · " + formatTCPFamilyAttemptLabel("IPv6", v6Attempt)
	return result
}

// tcpAllNeutralState describes a check in which neither family could be judged
// at all. Only a check budget that cut both attempts may name the budget; a
// pure lack of addresses names the missing addresses instead. A failed family
// is never overridden by such wording: it reports "failed" on its own.
func tcpAllNeutralState(attempts []Result) string {
	for _, attempt := range attempts {
		if attempt.Status == StatusUnknown && attempt.Message == neutralReasonBudget {
			return neutralReasonBudget
		}
	}
	return "failed: no addresses found"
}

func formatTCPFamilyAttemptLabel(label string, attempt Result) string {
	if attempt.Status == StatusUnknown {
		reason := strings.TrimSpace(attempt.Message)
		if reason == "" || reason == "n/a" {
			return label + " n/a"
		}
		return label + " n/a (" + reason + ")"
	}
	return formatAttemptLabel(label, attempt)
}

// adoptEarliestTCPAttemptMetadata copies the certificate metadata of the
// attempt with the earliest TLS expiry, failed attempts included, so an
// expired certificate of one family is never hidden by a healthy one.
func adoptEarliestTCPAttemptMetadata(target *Result, attempts ...Result) {
	for _, attempt := range attempts {
		if attempt.TLSNotAfter == nil {
			continue
		}
		if target.TLSNotAfter == nil || attempt.TLSNotAfter.Before(*target.TLSNotAfter) {
			adoptTCPAttemptMetadata(target, attempt)
		}
	}
	if target.TLSNotAfter != nil {
		return
	}
	for _, attempt := range attempts {
		if attempt.TLSValid != nil {
			adoptTCPAttemptMetadata(target, attempt)
			return
		}
	}
}

func (c TCPChecker) checkTarget(ctx context.Context, item Monitor, checkedAt time.Time, network string, target string, serverName string, securityMode TLSMode, verifyCertificate bool) (result Result) {
	attemptStartedAt := time.Now()
	defer func() {
		result.Latency = time.Since(attemptStartedAt)
	}()
	result = Result{
		MonitorID: item.ID,
		CheckedAt: checkedAt,
		Status:    StatusDown,
	}

	// Plain and TLS attempts dial through the same seam, so a family-filtered
	// dial error (*net.AddrError "no suitable address found") is classified as
	// a neutral absent family on either path.
	conn, err := c.dialTCPContext(ctx, network, target)
	result.Latency = time.Since(attemptStartedAt)
	if err != nil {
		applyTCPDialFailure(&result, securityMode, err)
		return result
	}
	defer conn.Close()

	if securityMode == TLSModeNone {
		result.Status = StatusUp
		result.Message = fmt.Sprintf("TCP connect ok in %s", formatLatency(result.Latency))
		return result
	}

	// TCP starttls modes are legacy immediate-TLS aliases, not STARTTLS negotiation.
	tlsConn := tls.Client(conn, &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         serverName,
		InsecureSkipVerify: !verifyCertificate,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		result.Latency = time.Since(attemptStartedAt)
		result.Message = fmt.Sprintf("tcp tls handshake failed: %v", err)
		return result
	}

	result.Latency = time.Since(attemptStartedAt)
	state := tlsConn.ConnectionState()
	applyTLSMetadata(&result, state)
	status, message := finalizeTLSResult(&result, fmt.Sprintf("TCP TLS handshake ok in %s", formatLatency(result.Latency)), item.EffectiveCertWarningDays())
	if !verifyCertificate {
		message = appendInsecureTLSNote(message, state)
	}
	result.Status = status
	result.Message = message
	return result
}

func appendInsecureTLSNote(message string, state tls.ConnectionState) string {
	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		if leaf.CheckSignatureFrom(leaf) == nil {
			message += " (self-signed cert)"
		}
	}
	return message + " (certificate not verified)"
}

func adoptTCPAttemptMetadata(target *Result, from Result) {
	if target == nil {
		return
	}
	target.TLSValid = from.TLSValid
	target.TLSNotAfter = from.TLSNotAfter
	target.TLSDaysRemaining = from.TLSDaysRemaining
}

func tcpDialNetwork(target string, family TCPAddressFamily) (string, error) {
	host, _, err := net.SplitHostPort(strings.TrimSpace(target))
	if err != nil {
		return "", err
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return "", fmt.Errorf("missing host")
	}

	literalFamily, literal := tcpLiteralFamily(host)
	family = NormalizeTCPAddressFamily(string(family))
	if literal {
		if family != TCPAddressFamilyDual && family != literalFamily {
			return "", fmt.Errorf("address family is %s but target is %s", family, literalFamily)
		}
		if literalFamily == TCPAddressFamilyIPv4 {
			return "tcp4", nil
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
