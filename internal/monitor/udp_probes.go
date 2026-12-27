package monitor

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/miekg/dns"
)

func checkUDPDNS(ctx context.Context, monitorID int64, checkedAt time.Time, conn *net.UDPConn, startedAt time.Time) (result Result) {
	result = Result{MonitorID: monitorID, CheckedAt: checkedAt, Status: StatusDown}
	defer func() {
		result.Latency = time.Since(startedAt)
	}()

	query, id, err := buildDNSProbeQuery()
	if err != nil {
		result.Message = fmt.Sprintf("dns probe query failed: %v", err)
		return result
	}
	if ctx.Err() != nil {
		result.Message = neutralReasonBudget
		return result
	}
	if _, err := conn.Write(query); err != nil {
		result = udpProbeErrorResult(ctx, monitorID, checkedAt, "dns", err)
		return result
	}

	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		result = udpProbeErrorResult(ctx, monitorID, checkedAt, "dns", err)
		return result
	}

	var response dns.Msg
	if err := response.Unpack(buf[:n]); err != nil {
		result.Message = fmt.Sprintf("dns response malformed: %v", err)
		return result
	}
	if response.Id != id {
		result.Message = "dns response id mismatch"
		return result
	}
	if !response.Response {
		result.Message = "dns response missing QR flag"
		return result
	}
	if response.Opcode != dns.OpcodeQuery {
		result.Message = "dns response opcode mismatch"
		return result
	}
	expectedQuestion := newDNSProbeQuestion()
	if len(response.Question) != 1 || !strings.EqualFold(response.Question[0].Name, expectedQuestion.Name) || response.Question[0].Qtype != expectedQuestion.Qtype || response.Question[0].Qclass != expectedQuestion.Qclass {
		result.Message = "dns response question mismatch"
		return result
	}

	result.Status = StatusUp
	result.Message = fmt.Sprintf("DNS response ok in %s", formatLatency(time.Since(startedAt)))
	return result
}

func checkUDPNTP(ctx context.Context, monitorID int64, checkedAt time.Time, conn *net.UDPConn, startedAt time.Time) (result Result) {
	result = Result{MonitorID: monitorID, CheckedAt: checkedAt, Status: StatusDown}
	defer func() {
		result.Latency = time.Since(startedAt)
	}()

	request, transmitTimestamp, err := buildNTPProbeQuery()
	if err != nil {
		result.Message = fmt.Sprintf("ntp probe query failed: %v", err)
		return result
	}
	if ctx.Err() != nil {
		result.Message = neutralReasonBudget
		return result
	}
	if _, err := conn.Write(request); err != nil {
		result = udpProbeErrorResult(ctx, monitorID, checkedAt, "ntp", err)
		return result
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		result = udpProbeErrorResult(ctx, monitorID, checkedAt, "ntp", err)
		return result
	}
	if n < 48 {
		result.Message = "ntp response too short"
		return result
	}
	mode := buf[0] & 0x07
	if mode != 4 {
		result.Message = fmt.Sprintf("ntp response mode invalid: got %d, want server mode 4", mode)
		return result
	}
	version := (buf[0] >> 3) & 0x07
	if version != 4 {
		result.Message = fmt.Sprintf("ntp response version invalid: got %d, want 4", version)
		return result
	}
	if buf[0]>>6 == 3 {
		result.Message = "ntp response unsynchronized (LI=3)"
		return result
	}
	if buf[1] == 0 {
		result.Message = "ntp response stratum 0 (kiss-o'-death)"
		return result
	}
	if !bytes.Equal(buf[24:32], request[40:48]) {
		result.Message = "ntp response originate timestamp mismatch"
		return result
	}
	if binary.BigEndian.Uint64(buf[40:48]) == 0 {
		result.Message = "ntp response transmit timestamp is zero"
		return result
	}
	if transmitTimestamp == 0 {
		result.Message = "ntp request transmit timestamp is zero"
		return result
	}

	result.Status = StatusUp
	result.Message = fmt.Sprintf("NTP response ok in %s", formatLatency(time.Since(startedAt)))
	return result
}

func checkUDPWireGuardLike(ctx context.Context, monitorID int64, checkedAt time.Time, conn *net.UDPConn, startedAt time.Time, timeout time.Duration, tunnelProbe string) (result Result) {
	result = Result{MonitorID: monitorID, CheckedAt: checkedAt, Status: StatusDown}
	defer func() {
		result.Latency = time.Since(startedAt)
	}()

	probe := []byte{0x01, 0x00, 0x00, 0x00}
	if ctx.Err() != nil {
		result.Message = neutralReasonBudget
		return result
	}
	if _, err := conn.Write(probe); err != nil {
		result = udpProbeErrorResult(ctx, monitorID, checkedAt, "wireguard", err)
		return result
	}

	wait := udpProbeWait
	if timeout > 0 && timeout < wait {
		wait = timeout
	}
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			result.Message = neutralReasonBudget
			return result
		}
		if remaining < wait {
			wait = remaining
		}
	}
	// This is the one socket deadline of the probe: checkTargetAttempt leaves
	// the socket to this probe on purpose, so only this timer and the check
	// context's AfterFunc close can end the wait.
	if err := conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
		result = udpProbeErrorResult(ctx, monitorID, checkedAt, "wireguard", err)
		return result
	}
	buf := make([]byte, 512)
	_, readErr := conn.Read(buf)
	if readErr != nil {
		var netErr net.Error
		timedOut := errors.As(readErr, &netErr) && netErr.Timeout()
		if udpContextCut(ctx, readErr) {
			// The check budget, not the port, ended the wait.
			result.Message = neutralReasonBudget
			return result
		}
		if isConnRefused(readErr) {
			result.Message = "wireguard port unreachable (ICMP connection refused)"
			return result
		}
		if timedOut {
			result.Message = "no UDP response"
			return result
		}
		result.Message = fmt.Sprintf("wireguard probe failed: %v", readErr)
		return result
	}

	result.Status = StatusUp
	result.Message = "generic UDP response received"
	tunnelProbe = strings.TrimSpace(tunnelProbe)
	if tunnelProbe == "" {
		result.Message += "; tunnel unverified (no tunnel probe configured)"
		return result
	}

	probeMessage, probeErr := runWireGuardTunnelProbe(ctx, tunnelProbe, timeout)
	if probeErr != nil {
		if errors.Is(probeErr, errUDPBudgetExhausted) || errors.Is(probeErr, context.DeadlineExceeded) || udpContextCut(ctx, probeErr) {
			// The budget, not the tunnel, ended the verification.
			result.Status = StatusDown
			result.Message = neutralReasonBudget
		} else {
			// The UDP probe answered but the tunnel behind it does not work:
			// the AND of both checks fails, so the attempt is at most degraded
			// and can never keep the check Up.
			result.Status = StatusDegraded
			result.Message = fmt.Sprintf("%s; tunnel probe failed: %v", result.Message, probeErr)
		}
		return result
	}
	result.Status = StatusUp
	result.Message = fmt.Sprintf("%s; %s", result.Message, probeMessage)
	return result
}

func udpProbeErrorResult(ctx context.Context, monitorID int64, checkedAt time.Time, probe string, err error) Result {
	result := Result{MonitorID: monitorID, CheckedAt: checkedAt, Status: StatusDown}
	switch {
	case ctx.Err() != nil:
		result.Message = neutralReasonBudget
	case isConnRefused(err):
		result.Message = fmt.Sprintf("%s port unreachable (ICMP connection refused)", probe)
	default:
		result.Message = fmt.Sprintf("%s probe failed: %v", probe, err)
	}
	return result
}

func newDNSProbeQuestion() dns.Question {
	return dns.Question{Name: ".", Qtype: dns.TypeNS, Qclass: dns.ClassINET}
}

func buildDNSProbeQuery() ([]byte, uint16, error) {
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, 0, fmt.Errorf("random transaction id: %w", err)
	}
	id := binary.BigEndian.Uint16(idBytes[:])
	message := dns.Msg{}
	message.Id = id
	message.RecursionDesired = true
	message.Question = []dns.Question{newDNSProbeQuestion()}
	packed, err := message.Pack()
	if err != nil {
		return nil, 0, fmt.Errorf("pack query: %w", err)
	}
	return packed, id, nil
}

func buildNTPProbeQuery() ([]byte, uint64, error) {
	request := make([]byte, 48)
	request[0] = 0x23
	var timestampBytes [8]byte
	var timestamp uint64
	for timestamp == 0 {
		if _, err := rand.Read(timestampBytes[:]); err != nil {
			return nil, 0, fmt.Errorf("random transmit timestamp: %w", err)
		}
		timestamp = binary.BigEndian.Uint64(timestampBytes[:])
	}
	binary.BigEndian.PutUint64(request[40:48], timestamp)
	return request, timestamp, nil
}

// errUDPBudgetExhausted marks a tunnel probe that never ran because the check
// budget was already spent.
var errUDPBudgetExhausted = errors.New(neutralReasonBudget)

func runWireGuardTunnelProbe(ctx context.Context, rawProbe string, timeout time.Duration) (string, error) {
	probe := strings.TrimSpace(rawProbe)
	if probe == "" {
		return "", nil
	}
	budget := udpRemainingBudget(ctx, timeout)
	if budget <= 0 {
		return "", errUDPBudgetExhausted
	}
	// One deadline for the whole verification, derived from the check budget:
	// the request context carries it, so no second client timeout races it.
	probeCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	if !strings.Contains(probe, "://") {
		if _, _, err := net.SplitHostPort(probe); err == nil {
			probe = "tcp://" + probe
		} else {
			return "", fmt.Errorf("invalid tunnel probe format (use tcp://host:port or http(s)://...)")
		}
	}

	parsed, err := url.Parse(probe)
	if err != nil || parsed == nil {
		return "", fmt.Errorf("invalid tunnel probe: %w", err)
	}

	switch strings.ToLower(strings.TrimSpace(parsed.Scheme)) {
	case "tcp":
		target := asciiHostPort(strings.TrimSpace(parsed.Host))
		if target == "" {
			return "", fmt.Errorf("invalid tcp tunnel probe target")
		}
		conn, err := newMonitorDialer(budget).DialContext(probeCtx, "tcp", target)
		if err != nil {
			return "", err
		}
		defer conn.Close()
		return fmt.Sprintf("tunnel TCP probe ok (%s)", target), nil
	case "http", "https":
		req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, parsed.String(), nil)
		if err != nil {
			return "", err
		}
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.Proxy = nil
		transport.DisableKeepAlives = true
		transport.DialContext = newMonitorDialer(budget).DialContext
		defer transport.CloseIdleConnections()
		// No http.Client.Timeout: the request context is the single deadline.
		client := &http.Client{Transport: transport}
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		_, _ = io.CopyN(io.Discard, resp.Body, 32*1024)
		if resp.StatusCode < 200 || resp.StatusCode >= 400 {
			return "", fmt.Errorf("tunnel HTTP probe unexpected status %d", resp.StatusCode)
		}
		return fmt.Sprintf("tunnel HTTP probe ok (%d)", resp.StatusCode), nil
	default:
		return "", fmt.Errorf("unsupported tunnel probe scheme %q", parsed.Scheme)
	}
}
