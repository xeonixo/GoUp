package monitor

import (
	"context"
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/icmp"
)

const (
	// icmpDefaultTimeout is used when a monitor row carries no timeout.
	icmpDefaultTimeout = 10 * time.Second
	// icmpProbeCount is the number of echo requests sent per address.
	icmpProbeCount = 3
	// icmpReplyGracePeriod bounds the wait for additional replies after the first.
	icmpReplyGracePeriod = 100 * time.Millisecond
)

type ICMPChecker struct{}

type icmpAddressFamily int

const (
	icmpAddressFamilyAuto icmpAddressFamily = iota
	icmpAddressFamilyIPv4
	icmpAddressFamilyIPv6
)

// icmpConn is the subset of *icmp.PacketConn the checker uses. It is an
// interface so tests can substitute a fake socket.
type icmpConn interface {
	Close() error
	SetDeadline(t time.Time) error
	ReadFrom(b []byte) (int, net.Addr, error)
	WriteTo(b []byte, addr net.Addr) (int, error)
}

// icmpOpenConn opens a raw (or, as a fallback, unprivileged) ICMP socket.
var icmpOpenConn = func(network string) (icmpConn, error) {
	return icmp.ListenPacket(network, "")
}

// icmpAttempt is the outcome of one address family (or one single-family check).
// Neutral attempts mean "this family is not available/there are no addresses":
// they must not turn a reachable host into a degraded one.
type icmpAttempt struct {
	Result  Result
	Neutral bool
	Reason  string
}

func (c ICMPChecker) Check(ctx context.Context, item Monitor) Result {
	startedAt := time.Now()
	checkedAt := startedAt.UTC()
	deadline := icmpDeadline(ctx, startedAt, icmpEffectiveTimeout(item))
	checkCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	finish := func(result Result) Result {
		if result.MonitorID == 0 {
			result.MonitorID = item.ID
		}
		if result.CheckedAt.IsZero() {
			result.CheckedAt = checkedAt
		}
		// Wall-clock latency on every return path (never 0).
		if result.Latency <= 0 {
			result.Latency = time.Since(startedAt)
		}
		return result
	}

	literal := isLiteralICMPTarget(item.Target)
	family := icmpAddressFamilyFromTLSMode(item.TLSMode)
	if literal && family != icmpAddressFamilyAuto {
		// A literal address carries its own family; a configured family
		// (tls_mode overloaded by the UI for ICMP) must not produce a
		// permanently failing monitor.
		family = icmpAddressFamilyAuto
	}

	if family == icmpAddressFamilyAuto && !literal {
		// Both families are probed concurrently under the single check
		// deadline, so a black-holed IPv4 cannot starve IPv6.
		var v4, v6 icmpAttempt
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			v4 = c.checkFamily(ctx, checkCtx, item, checkedAt, icmpAddressFamilyIPv4, deadline)
		}()
		go func() {
			defer wg.Done()
			v6 = c.checkFamily(ctx, checkCtx, item, checkedAt, icmpAddressFamilyIPv6, deadline)
		}()
		wg.Wait()
		return finish(aggregateICMPDualStack(item.ID, checkedAt, startedAt, v4, v6))
	}

	targets, err := resolveICMPTargets(checkCtx, item.Target, family)
	if err != nil {
		message := fmt.Sprintf("icmp resolve failed: %v", err)
		if checkCtx.Err() != nil {
			message = "icmp check budget exhausted"
		} else if errors.Is(err, errICMPFamilyUnavailable) || icmpFamilyLookupIsNeutral(err) {
			message = icmpNeutralMessage("no addresses")
		}
		return finish(Result{
			MonitorID: item.ID,
			CheckedAt: checkedAt,
			Status:    StatusDown,
			Message:   message,
		})
	}
	attempt := c.checkTargets(checkCtx, item, checkedAt, targets, deadline)
	if attempt.Neutral {
		attempt.Result.Status = StatusDown
		if attempt.Reason == "check budget exhausted" {
			attempt.Result.Message = "icmp check budget exhausted"
		}
	}
	return finish(attempt.Result)
}

// checkFamily probes one address family. Family absence, caller cancellation,
// and lookup-only budget exhaustion are neutral; a resolved family's own
// timeout and operational resolver errors fail it.
func (c ICMPChecker) checkFamily(parentCtx, ctx context.Context, item Monitor, checkedAt time.Time, family icmpAddressFamily, deadline time.Time) icmpAttempt {
	started := time.Now()
	targets, err := resolveICMPTargets(ctx, item.Target, family)
	if err != nil {
		message := fmt.Sprintf("icmp resolve failed: %v", err)
		if errors.Is(err, errICMPTargetBlocked) {
			return icmpAttempt{Result: Result{
				MonitorID: item.ID, CheckedAt: checkedAt, Status: StatusDown,
				Latency: time.Since(started), Message: message,
			}}
		}
		if ctx.Err() != nil {
			return icmpAttempt{
				Neutral: true,
				Reason:  "check budget exhausted",
				Result: Result{
					MonitorID: item.ID, CheckedAt: checkedAt, Status: StatusUnknown,
					Latency: time.Since(started), Message: "icmp check budget exhausted",
				},
			}
		}
		if errors.Is(err, errICMPFamilyUnavailable) || icmpFamilyLookupIsNeutral(err) {
			return icmpAttempt{
				Neutral: true,
				Reason:  "no addresses",
				Result: Result{
					MonitorID: item.ID, CheckedAt: checkedAt, Status: StatusUnknown,
					Latency: time.Since(started), Message: icmpNeutralMessage("no addresses"),
				},
			}
		}
		return icmpAttempt{Result: Result{
			MonitorID: item.ID, CheckedAt: checkedAt, Status: StatusDown,
			Latency: time.Since(started), Message: message,
		}}
	}
	attempt := c.checkTargets(ctx, item, checkedAt, targets, deadline)
	if attempt.Neutral && attempt.Reason == neutralReasonBudget && !callerContextCut(parentCtx, ctx) {
		attempt.Neutral = false
		attempt.Result.Status = StatusDown
	}
	return attempt
}

// checkTargets probes all addresses concurrently under one absolute deadline.
// A single reply makes the family up; blackholed addresses cannot starve a
// responsive address of the check budget.
func (c ICMPChecker) checkTargets(ctx context.Context, item Monitor, checkedAt time.Time, targets []resolvedICMPTarget, deadline time.Time) icmpAttempt {
	started := time.Now()
	if len(targets) == 0 {
		return icmpAttempt{
			Neutral: true,
			Reason:  "no addresses",
			Result: Result{
				MonitorID: item.ID, CheckedAt: checkedAt, Status: StatusUnknown,
				Latency: time.Since(started), Message: icmpNeutralMessage("no addresses"),
			},
		}
	}

	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type indexedAttempt struct {
		index   int
		attempt icmpAttempt
	}
	results := make(chan indexedAttempt, len(targets))
	for i, target := range targets {
		go func() {
			results <- indexedAttempt{index: i, attempt: c.checkTarget(probeCtx, item, checkedAt, target, deadline)}
		}()
	}

	attempts := make([]icmpAttempt, len(targets))
	upIndex := -1
	for range targets {
		indexed := <-results
		attempts[indexed.index] = indexed.attempt
		if upIndex == -1 && !indexed.attempt.Neutral && indexed.attempt.Result.Status == StatusUp {
			upIndex = indexed.index
			cancel()
		}
	}
	if upIndex >= 0 {
		return attempts[upIndex]
	}

	latency := time.Since(started)
	failures := make([]string, 0, len(targets))
	neutralReason := ""
	failed := false
	for i, attempt := range attempts {
		if attempt.Neutral {
			if neutralReason == "" || attempt.Reason == "check budget exhausted" {
				neutralReason = attempt.Reason
			}
			continue
		}
		failed = true
		if attempt.Result.Message != "" {
			failures = append(failures, fmt.Sprintf("%s (%s): %s", targets[i].address(), targets[i].network, attempt.Result.Message))
		}
	}
	if failed {
		message := "icmp check failed"
		if len(failures) > 0 {
			message += ": " + strings.Join(failures, " | ")
		}
		return icmpAttempt{Result: Result{
			MonitorID: item.ID, CheckedAt: checkedAt, Status: StatusDown,
			Latency: latency, Message: message,
		}}
	}
	if neutralReason == "" {
		neutralReason = "no addresses"
	}
	return icmpAttempt{
		Neutral: true,
		Reason:  neutralReason,
		Result: Result{
			MonitorID: item.ID, CheckedAt: checkedAt, Status: StatusUnknown,
			Latency: latency, Message: icmpNeutralMessage(neutralReason),
		},
	}
}

func icmpNeutralMessage(reason string) string {
	switch reason {
	case "no addresses":
		return "icmp check unavailable: no addresses for this address family"
	case "family unsupported":
		return "icmp check unavailable: address family not supported on this host"
	case "check budget exhausted":
		return "icmp check budget exhausted"
	default:
		return "icmp check unavailable: " + reason
	}
}

// checkTarget sends all echo requests back-to-back and collects replies until
// the shared per-address deadline. At least one reply makes the target up.
func (c ICMPChecker) checkTarget(ctx context.Context, item Monitor, checkedAt time.Time, target resolvedICMPTarget, deadline time.Time) icmpAttempt {
	attemptStartedAt := time.Now()
	down := func(message string) icmpAttempt {
		return icmpAttempt{Result: Result{
			MonitorID: item.ID, CheckedAt: checkedAt, Status: StatusDown,
			Latency: time.Since(attemptStartedAt), Message: message,
		}}
	}
	neutral := func(reason, message string) icmpAttempt {
		return icmpAttempt{Neutral: true, Reason: reason, Result: Result{
			MonitorID: item.ID, CheckedAt: checkedAt, Status: StatusUnknown,
			Latency: time.Since(attemptStartedAt), Message: message,
		}}
	}
	budgetExhausted := func() icmpAttempt {
		return neutral("check budget exhausted", "icmp check budget exhausted")
	}

	if ctx.Err() != nil {
		return budgetExhausted()
	}
	if !monitorAllowsIP(target.ip) {
		return down(fmt.Sprintf("target address is blocked: %s is refused by the monitor network policy", target.address()))
	}
	if !deadline.After(time.Now()) {
		if ctx.Err() != nil {
			return budgetExhausted()
		}
		return down("icmp check deadline exceeded before probing the target")
	}

	conn, unprivileged, err := openICMPConn(target.network)
	if err != nil {
		message := formatICMPError("icmp socket failed", err)
		if icmpFamilyUnsupported(err) {
			return neutral("family unsupported", message)
		}
		return down(message)
	}
	// The cancellation watcher and the deferred close can race when the check
	// context fires while the probe loop is unwinding. Close through one
	// idempotent guard and stop the watcher before closing, so the socket is
	// never closed twice (icmpConn does not promise a concurrent-safe Close).
	var closeOnce sync.Once
	closeConn := func() { closeOnce.Do(func() { _ = conn.Close() }) }
	stopWatcher := context.AfterFunc(ctx, closeConn)
	defer func() {
		stopWatcher()
		closeConn()
	}()

	var destination net.Addr = &net.IPAddr{IP: target.ip, Zone: target.zone}
	if unprivileged {
		destination = &net.UDPAddr{IP: target.ip, Zone: target.zone}
	}
	socketDeadline := deadline
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Equal(deadline) {
		socketDeadline = time.Time{}
	}
	if err := conn.SetDeadline(socketDeadline); err != nil {
		if ctx.Err() != nil {
			return budgetExhausted()
		}
		return down(fmt.Sprintf("icmp deadline failed: %v", err))
	}

	id := int(randomUint16())
	seqBase := randomUint16()
	probeData := append([]byte("goup:"), randomNonce(8)...)
	sentSequences := make(map[int]struct{}, icmpProbeCount)
	sent := 0
	for probe := 0; probe < icmpProbeCount; probe++ {
		if ctx.Err() != nil {
			return budgetExhausted()
		}
		if !deadline.After(time.Now()) {
			break
		}
		seq := int(uint16(int(seqBase) + probe))
		body := &icmp.Echo{ID: id, Seq: seq, Data: probeData}
		message := icmp.Message{Type: target.protocol.requestType, Code: 0, Body: body}
		payload, err := message.Marshal(nil)
		if err != nil {
			return down(fmt.Sprintf("icmp marshal failed: %v", err))
		}
		if _, err := conn.WriteTo(payload, destination); err != nil {
			if ctx.Err() != nil {
				return budgetExhausted()
			}
			return down(formatICMPError("icmp send failed", err))
		}
		sentSequences[seq] = struct{}{}
		sent++
	}
	if sent == 0 {
		if ctx.Err() != nil {
			return budgetExhausted()
		}
		return down("icmp check timed out before a probe could be sent")
	}

	replies := 0
	var firstReplyLatency time.Duration
	repliedSequences := make(map[int]bool, icmpProbeCount)
	buffer := make([]byte, 1500)
	for replies < sent {
		n, peer, err := conn.ReadFrom(buffer)
		if err != nil {
			if replies == 0 {
				if ctx.Err() != nil {
					return budgetExhausted()
				}
				if !isICMPTimeout(err) {
					return down(formatICMPError("icmp read failed", err))
				}
			}
			break
		}

		reply, err := icmp.ParseMessage(target.replyProtocol, buffer[:n])
		if err != nil {
			continue
		}
		echo, ok := reply.Body.(*icmp.Echo)
		if !ok || !unprivileged && echo.ID != id {
			continue
		}
		if _, ok := sentSequences[echo.Seq]; !ok || repliedSequences[echo.Seq] {
			continue
		}
		if !equalProbeData(echo.Data, probeData) || !sameHostIP(peer, target.ip) || reply.Type != target.protocol.replyType {
			continue
		}
		repliedSequences[echo.Seq] = true
		replies++
		if replies == 1 {
			firstReplyLatency = time.Since(attemptStartedAt)
			graceDeadline := time.Now().Add(icmpReplyGracePeriod)
			if deadline.Before(graceDeadline) {
				graceDeadline = deadline
			}
			if err := conn.SetDeadline(graceDeadline); err != nil {
				break
			}
		}
	}

	if replies > 0 {
		latency := firstReplyLatency
		return icmpAttempt{Result: Result{
			MonitorID: item.ID, CheckedAt: checkedAt, Status: StatusUp, Latency: latency,
			Message: fmt.Sprintf("ICMP echo ok from %s in %s (%d/%d replies)",
				target.address(), formatLatency(latency), replies, icmpProbeCount),
		}}
	}
	if ctx.Err() != nil {
		return budgetExhausted()
	}
	return down(fmt.Sprintf("icmp no reply from %s (%d/%d replies)", target.address(), replies, icmpProbeCount))
}

// aggregateICMPDualStack combines both family attempts:
//
//	both up                     -> Up
//	one up, one neutral (n/a)   -> Up (the message names the missing family)
//	one up, one failed          -> Degraded
//	one up, one degraded        -> Degraded (Degraded counts as up-equivalent)
//	none up                     -> Down; all-neutral names the budget only when
//	                               the budget really cut an attempt, otherwise
//	                               it names the missing addresses.
func aggregateICMPDualStack(monitorID int64, checkedAt, startedAt time.Time, v4, v6 icmpAttempt) Result {
	label := func(name string, attempt icmpAttempt) string {
		if attempt.Neutral {
			if attempt.Reason != "" {
				return fmt.Sprintf("%s n/a (%s)", name, attempt.Reason)
			}
			return name + " n/a"
		}
		if attempt.Result.Status == StatusUp || attempt.Result.Status == StatusDegraded {
			return name + " " + formatLatency(attempt.Result.Latency)
		}
		return name + " down"
	}
	v4Label, v6Label := label("IPv4", v4), label("IPv6", v6)
	up4 := !v4.Neutral && (v4.Result.Status == StatusUp || v4.Result.Status == StatusDegraded)
	up6 := !v6.Neutral && (v6.Result.Status == StatusUp || v6.Result.Status == StatusDegraded)
	degraded := (up4 && v4.Result.Status == StatusDegraded) || (up6 && v6.Result.Status == StatusDegraded)

	result := Result{MonitorID: monitorID, CheckedAt: checkedAt, Status: StatusDown, Latency: time.Since(startedAt)}
	switch {
	case up4 && up6:
		result.Status = StatusUp
		state := "ok"
		if degraded {
			result.Status = StatusDegraded
			state = "degraded"
		}
		result.Message = "ICMP dual stack " + state + " · " + v4Label + " · " + v6Label
	case up4 || up6:
		missingFamily := (up4 && v6.Neutral) || (up6 && v4.Neutral)
		if missingFamily && !degraded {
			result.Status = StatusUp
		} else {
			result.Status = StatusDegraded
		}
		state := "ok"
		if result.Status == StatusDegraded {
			state = "degraded"
		}
		result.Message = "ICMP dual stack " + state + " · " + v4Label + " · " + v6Label
	default:
		result.Status = StatusDown
		state := "failed"
		if v4.Neutral && v6.Neutral {
			state = icmpAllNeutralState(v4, v6)
		}
		result.Message = "ICMP dual stack " + state + " · " + v4Label + " · " + v6Label
	}
	return result
}

// icmpAllNeutralState describes a check in which neither family could be probed
// at all. Only a budget that really cut an attempt may name the budget; a pure
// absence of addresses (or an unsupported family) names the missing addresses.
func icmpAllNeutralState(attempts ...icmpAttempt) string {
	for _, attempt := range attempts {
		if attempt.Reason == neutralReasonBudget {
			return neutralReasonBudget
		}
	}
	return "failed: no addresses found"
}

// icmpEffectiveTimeout returns the check budget: the monitor timeout, or the
// default when the row carries none.
func icmpEffectiveTimeout(item Monitor) time.Duration {
	if item.Timeout <= 0 {
		return icmpDefaultTimeout
	}
	return item.Timeout
}

// icmpDeadline clamps the check budget to the context deadline, so the checker
// can never outlive the runner's budget.
func icmpDeadline(ctx context.Context, startedAt time.Time, timeout time.Duration) time.Time {
	deadline := startedAt.Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		return ctxDeadline
	}
	return deadline
}

func icmpUnprivilegedNetwork(network string) string {
	switch network {
	case "ip4:icmp":
		return "udp4"
	case "ip6:ipv6-icmp":
		return "udp6"
	default:
		return ""
	}
}

// openICMPConn opens a raw ICMP socket and retries once with the unprivileged
// datagram variant when the host lacks raw-socket privileges.
func openICMPConn(network string) (icmpConn, bool, error) {
	conn, err := icmpOpenConn(network)
	if err == nil {
		return conn, false, nil
	}
	if !isICMPPermissionError(err) {
		return nil, false, err
	}
	unprivilegedNetwork := icmpUnprivilegedNetwork(network)
	if unprivilegedNetwork == "" {
		return nil, false, err
	}
	retryConn, retryErr := icmpOpenConn(unprivilegedNetwork)
	if retryErr != nil {
		return nil, false, fmt.Errorf("%v (unprivileged %s also failed: %v)", err, unprivilegedNetwork, retryErr)
	}
	return retryConn, true, nil
}

type icmpProtocol struct {
	requestType icmp.Type
	replyType   icmp.Type
}

func formatICMPError(prefix string, err error) string {
	if err == nil {
		return prefix
	}
	if isICMPPermissionError(err) {
		return fmt.Sprintf("%s: %v (raw socket permission missing; run as root or grant NET_RAW/cap_net_raw; on macOS and bare-metal installs run the service as root)", prefix, err)
	}
	return fmt.Sprintf("%s: %v", prefix, err)
}

func isICMPPermissionError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrPermission) {
		return true
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "operation not permitted") ||
		strings.Contains(message, "permission denied") ||
		strings.Contains(message, "must be run as root")
}

// icmpFamilyUnsupported classifies errors that mean "this family is not
// available here". Accepted limitation: "cannot assign requested address" is
// treated as neutral family absence although it can also signal local
// source-address exhaustion; the other family still decides the result.
func icmpFamilyUnsupported(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "address family not supported") ||
		strings.Contains(message, "protocol not supported") ||
		strings.Contains(message, "cannot assign requested address")
}

func isICMPTimeout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func sameHostIP(addr net.Addr, ip net.IP) bool {
	switch value := addr.(type) {
	case *net.IPAddr:
		return value.IP.Equal(ip)
	case *net.UDPAddr:
		return value.IP.Equal(ip)
	default:
		return false
	}
}

func randomUint16() uint16 {
	var buf [2]byte
	if _, err := crand.Read(buf[:]); err == nil {
		return binary.BigEndian.Uint16(buf[:])
	}
	return uint16(time.Now().UnixNano())
}

func randomNonce(length int) []byte {
	if length <= 0 {
		return nil
	}
	buf := make([]byte, length)
	if _, err := crand.Read(buf); err == nil {
		return buf
	}
	now := uint64(time.Now().UnixNano())
	for i := range buf {
		buf[i] = byte(now >> ((i % 8) * 8))
	}
	return buf
}

func equalProbeData(got []byte, want []byte) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}
