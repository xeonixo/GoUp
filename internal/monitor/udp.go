package monitor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
)

type UDPChecker struct {
	lookupIP    func(context.Context, string, string) ([]net.IP, error)
	dialContext func(context.Context, string, string, time.Duration) (net.Conn, error)
}

type udpFamilyAttempt struct {
	result  Result
	neutral bool
	// reason labels a neutral attempt: the family has no address, the caller
	// cancelled the check, or lookup alone exhausted the budget.
	reason string
}

// markNeutral records an attempt that could not be judged.
func (a *udpFamilyAttempt) markNeutral(reason string) {
	a.neutral = true
	a.reason = reason
	a.result.Status = StatusUnknown
	a.result.Message = reason
}

const udpProbeWait = 2 * time.Second

func effectiveUDPTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return 10 * time.Second
	}
	return timeout
}

func (c UDPChecker) Check(ctx context.Context, item Monitor) (result Result) {
	startedAt := time.Now()
	defer func() {
		result.Latency = time.Since(startedAt)
	}()
	checkedAt := startedAt.UTC()
	item.Timeout = effectiveUDPTimeout(item.Timeout)
	checkCtx, cancel := udpContextWithTimeout(ctx, item.Timeout)
	defer cancel()

	mode, family, err := ParseUDPModeStrict(item.TLSMode)
	if err != nil {
		return Result{
			MonitorID: item.ID,
			CheckedAt: checkedAt,
			Status:    StatusDown,
			Message:   fmt.Sprintf("invalid udp mode: %v", err),
		}
	}

	host, port, err := net.SplitHostPort(strings.TrimSpace(item.Target))
	if err != nil {
		return Result{
			MonitorID: item.ID,
			CheckedAt: checkedAt,
			Status:    StatusDown,
			Message:   fmt.Sprintf("invalid udp target: %v", err),
		}
	}
	host = asciiHost(strings.TrimSpace(strings.Trim(host, "[]")))
	if host == "" {
		return Result{
			MonitorID: item.ID,
			CheckedAt: checkedAt,
			Status:    StatusDown,
			Message:   "invalid udp target: missing host",
		}
	}

	if family == TCPAddressFamilyDual && !udpHostIsLiteral(host) {
		baseTarget := net.JoinHostPort(host, port)
		var v4Attempt, v6Attempt udpFamilyAttempt
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			v4Attempt = c.checkTargetAttempt(ctx, checkCtx, item, checkedAt, mode, "udp4", baseTarget)
		}()
		go func() {
			defer wg.Done()
			v6Attempt = c.checkTargetAttempt(ctx, checkCtx, item, checkedAt, mode, "udp6", baseTarget)
		}()
		wg.Wait()
		return aggregateUDPDualStack(item.ID, checkedAt, startedAt, mode, v4Attempt, v6Attempt)
	}

	network, err := udpDialNetwork(host, family)
	if err != nil {
		return Result{
			MonitorID: item.ID,
			CheckedAt: checkedAt,
			Status:    StatusDown,
			Message:   fmt.Sprintf("invalid udp target: %v", err),
		}
	}

	target := net.JoinHostPort(host, port)
	attempt := c.checkTargetAttempt(ctx, checkCtx, item, checkedAt, mode, network, target)
	if udpAttemptIsNeutral(attempt) && attempt.result.Status == StatusUnknown {
		// Neutral absence only exists inside the dual-stack aggregation; a
		// single-family check reports the missing address as its own failure.
		attempt.result.Status = StatusDown
		if attempt.reason != neutralReasonBudget {
			attempt.result.Message = "no address for the selected family"
		}
	}
	return attempt.result
}

func (c UDPChecker) checkTarget(ctx context.Context, item Monitor, checkedAt time.Time, mode UDPProbeKind, network string, target string) Result {
	return c.checkTargetAttempt(ctx, ctx, item, checkedAt, mode, network, target).result
}

func (c UDPChecker) checkTargetAttempt(parentCtx, ctx context.Context, item Monitor, checkedAt time.Time, mode UDPProbeKind, network string, target string) (attempt udpFamilyAttempt) {
	sharedBudget := false
	cancel := func() {}
	if parentDeadline, ok := ctx.Deadline(); ok && time.Until(parentDeadline) <= effectiveUDPTimeout(item.Timeout) {
		sharedBudget = true
	} else {
		ctx, cancel = udpContextWithTimeout(ctx, item.Timeout)
	}
	defer cancel()
	startedAt := time.Now()
	attempt.result = Result{MonitorID: item.ID, CheckedAt: checkedAt, Status: StatusDown}
	defer func() {
		attempt.result.Latency = time.Since(startedAt)
	}()

	host, _, err := net.SplitHostPort(target)
	if err != nil {
		attempt.result.Message = fmt.Sprintf("invalid udp target: %v", err)
		return attempt
	}
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if !udpHostIsLiteral(host) {
		lookupNetwork := "ip"
		switch network {
		case "udp4":
			lookupNetwork = "ip4"
		case "udp6":
			lookupNetwork = "ip6"
		}
		addresses, lookupErr := c.lookupUDPIPs(ctx, lookupNetwork, host)
		if lookupErr != nil {
			switch {
			case udpContextCut(ctx, lookupErr):
				attempt.markNeutral(neutralReasonBudget)
			case len(addresses) == 0 && udpFamilyLookupIsNeutral(lookupErr):
				attempt.markNeutral(neutralReasonNoAddress)
			default:
				attempt.result.Message = fmt.Sprintf("udp resolve failed: %v", lookupErr)
			}
			return attempt
		}
		if len(addresses) == 0 {
			attempt.markNeutral(neutralReasonNoAddress)
			return attempt
		}
	}

	markBudgetCut := func() {
		if callerContextCut(parentCtx, ctx) {
			attempt.markNeutral(neutralReasonBudget)
			return
		}
		attempt.result.Status = StatusDown
		attempt.result.Message = neutralReasonBudget
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		markBudgetCut()
		return attempt
	}
	budget := time.Until(deadline)
	if budget <= 0 {
		markBudgetCut()
		return attempt
	}
	conn, err := c.dialUDPContext(ctx, network, target, budget)
	if err != nil {
		switch {
		case udpContextCut(parentCtx, err):
			attempt.markNeutral(neutralReasonBudget)
		case udpFamilyLookupIsNeutral(err):
			// Go's family filter fails the dial itself with *net.AddrError
			// "no suitable address found": that family is simply absent.
			attempt.markNeutral(neutralReasonNoAddress)
		default:
			attempt.result.Message = fmt.Sprintf("udp dial failed: %v", err)
		}
		return attempt
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stop()

	udpConn, ok := conn.(*net.UDPConn)
	if !ok {
		attempt.result.Message = "udp connection type mismatch"
		return attempt
	}
	// The WireGuard probe installs the one socket deadline of its own wait (it
	// has to end its read before the tunnel probe starts), so setting a second
	// deadline here would race two timers against the check context.
	if mode != UDPProbeKindWireGuard {
		socketDeadline := deadline
		if sharedBudget {
			// The parent deadline governs the check: leave the socket without a
			// deadline, so the AfterFunc close ends a blocked read only after
			// the context is done and a read at the deadline can never be
			// mistaken for a probe failure.
			socketDeadline = time.Time{}
		}
		if err := udpConn.SetDeadline(socketDeadline); err != nil {
			if udpContextCut(parentCtx, err) {
				attempt.markNeutral(neutralReasonBudget)
			} else {
				attempt.result.Message = fmt.Sprintf("udp deadline failed: %v", err)
			}
			return attempt
		}
	}

	switch mode {
	case UDPProbeKindDNS:
		attempt.result = checkUDPDNS(ctx, item.ID, checkedAt, udpConn, startedAt)
	case UDPProbeKindNTP:
		attempt.result = checkUDPNTP(ctx, item.ID, checkedAt, udpConn, startedAt)
	case UDPProbeKindWireGuard:
		attempt.result = checkUDPWireGuardLike(ctx, item.ID, checkedAt, udpConn, startedAt, item.Timeout, item.ExpectedText)
	default:
		attempt.result.Message = fmt.Sprintf("unsupported udp probe kind %q", mode)
	}
	if attempt.result.Status == StatusDown && udpContextCut(parentCtx, context.DeadlineExceeded) {
		attempt.markNeutral(neutralReasonBudget)
	}
	return attempt
}

func (c UDPChecker) lookupUDPIPs(ctx context.Context, network, host string) ([]net.IP, error) {
	if c.lookupIP != nil {
		return c.lookupIP(ctx, network, host)
	}
	return net.DefaultResolver.LookupIP(ctx, network, host)
}

func (c UDPChecker) dialUDPContext(ctx context.Context, network, target string, timeout time.Duration) (net.Conn, error) {
	if c.dialContext != nil {
		return c.dialContext(ctx, network, target, timeout)
	}
	return newMonitorDialer(timeout).DialContext(ctx, network, target)
}

func udpContextWithTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	timeout = effectiveUDPTimeout(timeout)
	deadline := time.Now().Add(timeout)
	if parentDeadline, ok := ctx.Deadline(); ok && parentDeadline.Before(deadline) {
		deadline = parentDeadline
	}
	return context.WithDeadline(ctx, deadline)
}

func udpRemainingBudget(ctx context.Context, timeout time.Duration) time.Duration {
	timeout = effectiveUDPTimeout(timeout)
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return 0
		}
		if remaining < timeout {
			return remaining
		}
	}
	return timeout
}

func udpContextCut(ctx context.Context, err error) bool {
	ctxErr := ctx.Err()
	if ctxErr == nil {
		deadline, ok := ctx.Deadline()
		if !ok || time.Now().Before(deadline) {
			return false
		}
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			var netErr net.Error
			if !errors.As(err, &netErr) || !netErr.Timeout() {
				return false
			}
		}
		ctxErr = context.DeadlineExceeded
	}
	if err == nil || errors.Is(err, ctxErr) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// aggregateUDPDualStack merges the two family attempts: at least one family up
// and none failed is Up, one up next to a failed family is Degraded, and
// nothing up is Down. A family that could not be judged (no address of its own,
// caller cancellation, or lookup-only budget exhaustion) is neutral. Once a
// family resolved, its own monitor timeout is a real failure.
//
// Accepted limitations: a result whose error lands within a few milliseconds of
// the check deadline is classified by whichever happens first, so that
// borderline is inherently scheduling dependent; neutral semantics only exist
// inside this aggregation, a single-family check returns its raw result.
func aggregateUDPDualStack(monitorID int64, checkedAt time.Time, startedAt time.Time, mode UDPProbeKind, v4Attempt, v6Attempt udpFamilyAttempt) Result {
	result := Result{MonitorID: monitorID, CheckedAt: checkedAt, Status: StatusDown, Latency: time.Since(startedAt)}
	v4Neutral := udpAttemptIsNeutral(v4Attempt)
	v6Neutral := udpAttemptIsNeutral(v6Attempt)
	v4Up := !v4Neutral && (v4Attempt.result.Status == StatusUp || v4Attempt.result.Status == StatusDegraded)
	v6Up := !v6Neutral && (v6Attempt.result.Status == StatusUp || v6Attempt.result.Status == StatusDegraded)
	v4Failed := !v4Neutral && v4Attempt.result.Status == StatusDown
	v6Failed := !v6Neutral && v6Attempt.result.Status == StatusDown
	v4Label := udpAttemptLabel("IPv4", v4Attempt)
	v6Label := udpAttemptLabel("IPv6", v6Attempt)

	switch {
	case (v4Up || v6Up) && !v4Failed && !v6Failed:
		result.Status = StatusUp
		state := "ok"
		if (v4Up && v4Attempt.result.Status == StatusDegraded) || (v6Up && v6Attempt.result.Status == StatusDegraded) {
			result.Status = StatusDegraded
			state = "degraded"
		}
		result.Message = fmt.Sprintf("UDP %s %s · %s · %s", string(mode), state, v4Label, v6Label)
	case v4Up || v6Up:
		result.Status = StatusDegraded
		result.Message = fmt.Sprintf("UDP %s degraded · %s · %s", string(mode), v4Label, v6Label)
	default:
		result.Status = StatusDown
		state := "failed"
		if v4Neutral && v6Neutral {
			// Neither family could be judged. Only a budget that cut an attempt
			// may name the budget; a pure lack of addresses names the missing
			// addresses. A failed family is never hidden by this wording.
			if udpAttemptCutShort(v4Attempt) || udpAttemptCutShort(v6Attempt) {
				state = neutralReasonBudget
			} else {
				state = "failed: no addresses found"
			}
		}
		result.Message = fmt.Sprintf("UDP %s %s · %s · %s", string(mode), state, v4Label, v6Label)
	}
	return result
}

// udpAttemptCutShort reports whether the check budget ended an attempt before it
// could be judged.
func udpAttemptCutShort(attempt udpFamilyAttempt) bool {
	return udpAttemptIsNeutral(attempt) && attempt.reason == neutralReasonBudget
}

func udpAttemptIsNeutral(attempt udpFamilyAttempt) bool {
	return attempt.neutral || attempt.result.Status == StatusUnknown
}

func udpAttemptLabel(label string, attempt udpFamilyAttempt) string {
	if udpAttemptIsNeutral(attempt) {
		reason := attempt.reason
		if reason == "" {
			reason = strings.TrimSpace(attempt.result.Message)
		}
		if reason == "" {
			return label + " n/a"
		}
		return fmt.Sprintf("%s n/a (%s)", label, reason)
	}
	return formatAttemptLabel(label, attempt.result)
}

func udpFamilyLookupIsNeutral(err error) bool {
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

func udpHostIsLiteral(host string) bool {
	_, err := netip.ParseAddr(strings.TrimSpace(strings.Trim(host, "[]")))
	return err == nil
}

func isConnRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

func udpDialNetwork(host string, family TCPAddressFamily) (string, error) {
	family = NormalizeTCPAddressFamily(string(family))
	addr, err := netip.ParseAddr(strings.TrimSpace(strings.Trim(host, "[]")))
	if err == nil {
		if addr.Unmap().Is4() {
			if family == TCPAddressFamilyIPv6 {
				return "", fmt.Errorf("ip family is IPv6 but target is IPv4")
			}
			return "udp4", nil
		}
		if family == TCPAddressFamilyIPv4 {
			return "", fmt.Errorf("ip family is IPv4 but target is IPv6")
		}
		return "udp6", nil
	}

	switch family {
	case TCPAddressFamilyIPv4:
		return "udp4", nil
	case TCPAddressFamilyIPv6:
		return "udp6", nil
	default:
		return "udp", nil
	}
}
