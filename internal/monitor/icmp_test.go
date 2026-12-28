package monitor

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func TestNormalizeICMPTarget(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "hostname", input: "example.com", want: "example.com"},
		{name: "ipv4", input: "1.1.1.1", want: "1.1.1.1"},
		{name: "invalid ipv4 literal treated as hostname", input: "999.999.999.999", want: "999.999.999.999"},
		{name: "url host extracted", input: "https://example.com/health", want: "example.com"},
		{name: "host port normalized", input: "example.com:443", want: "example.com"},
		{name: "bracket ipv6", input: "[2001:db8::1]", want: "2001:db8::1"},
		{name: "bracket ipv6 with port", input: "[2001:db8::1]:0", want: "2001:db8::1"},
		{name: "scoped ipv6", input: "fe80::1%en0", want: "fe80::1%en0"},
		{name: "bracket scoped ipv6 with port", input: "[fe80::1%en0]:0", want: "fe80::1%en0"},
		{name: "empty", input: "  ", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := normalizeICMPTarget(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got target %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func stubICMPLookup(t *testing.T, fn func(context.Context, string) ([]net.IPAddr, error)) {
	t.Helper()
	previous := icmpLookupIPAddr
	icmpLookupIPAddr = fn
	t.Cleanup(func() { icmpLookupIPAddr = previous })
}

func stubICMPOpenConn(t *testing.T, fn func(string) (icmpConn, error)) {
	t.Helper()
	previous := icmpOpenConn
	icmpOpenConn = fn
	t.Cleanup(func() { icmpOpenConn = previous })
}

func mustICMPTarget(t *testing.T, raw string) resolvedICMPTarget {
	t.Helper()
	target, err := icmpTargetForIP(net.ParseIP(raw))
	if err != nil {
		t.Fatalf("icmpTargetForIP(%q): %v", raw, err)
	}
	return target
}

func TestResolveICMPTargetsLiteralIgnoresConfiguredFamily(t *testing.T) {
	stubICMPLookup(t, func(context.Context, string) ([]net.IPAddr, error) {
		t.Fatal("literal targets must not be resolved")
		return nil, nil
	})

	v4FromIPv6Preference, err := resolveICMPTargets(context.Background(), "1.1.1.1", icmpAddressFamilyIPv6)
	if err != nil {
		t.Fatalf("IPv4 literal with IPv6 preference: %v", err)
	}
	if len(v4FromIPv6Preference) != 1 || v4FromIPv6Preference[0].network != "ip4:icmp" || v4FromIPv6Preference[0].replyProtocol != 1 {
		t.Fatalf("unexpected IPv4 literal resolution: %+v", v4FromIPv6Preference)
	}

	v6FromIPv4Preference, err := resolveICMPTargets(context.Background(), "::1", icmpAddressFamilyIPv4)
	if err != nil {
		t.Fatalf("IPv6 literal with IPv4 preference: %v", err)
	}
	if len(v6FromIPv4Preference) != 1 || v6FromIPv4Preference[0].network != "ip6:ipv6-icmp" || v6FromIPv4Preference[0].replyProtocol != 58 {
		t.Fatalf("unexpected IPv6 literal resolution: %+v", v6FromIPv4Preference)
	}

	bracketed, err := resolveICMPTargets(context.Background(), "[::1]", icmpAddressFamilyAuto)
	if err != nil || len(bracketed) != 1 || bracketed[0].ip.To4() != nil {
		t.Fatalf("bracketed IPv6 literal: targets=%+v err=%v", bracketed, err)
	}

	scoped, err := resolveICMPTargets(context.Background(), "[fe80::1%en0]:0", icmpAddressFamilyAuto)
	if err != nil || len(scoped) != 1 || scoped[0].zone != "en0" || !scoped[0].ip.Equal(net.ParseIP("fe80::1")) {
		t.Fatalf("scoped IPv6 literal: targets=%+v err=%v", scoped, err)
	}
	if !isLiteralICMPTarget("[::1]:0") || !isLiteralICMPTarget("fe80::1%en0") {
		t.Fatal("bracketed host:port and scoped literals must not enter hostname resolution")
	}
}

func TestResolveICMPTargetsFamilySplit(t *testing.T) {
	stubICMPLookup(t, func(_ context.Context, host string) ([]net.IPAddr, error) {
		if host != "example.com" {
			t.Fatalf("unexpected host %q", host)
		}
		return []net.IPAddr{
			{IP: net.ParseIP("93.184.216.34")},
			{IP: net.ParseIP("93.184.216.35")},
			{IP: net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")},
		}, nil
	})

	all, err := resolveICMPTargets(context.Background(), "example.com", icmpAddressFamilyAuto)
	if err != nil {
		t.Fatalf("auto family: %v", err)
	}
	if len(all) != 3 {
		t.Fatalf("expected 3 targets, got %d", len(all))
	}
	if all[0].ip.To4() == nil || all[1].ip.To4() == nil || all[2].ip.To4() != nil {
		t.Fatalf("targets must be ordered IPv4 first, then IPv6: %+v", all)
	}

	onlyV4, err := resolveICMPTargets(context.Background(), "example.com", icmpAddressFamilyIPv4)
	if err != nil || len(onlyV4) != 2 {
		t.Fatalf("IPv4 family: targets=%d err=%v", len(onlyV4), err)
	}
	onlyV6, err := resolveICMPTargets(context.Background(), "example.com", icmpAddressFamilyIPv6)
	if err != nil || len(onlyV6) != 1 || onlyV6[0].ip.To4() != nil {
		t.Fatalf("IPv6 family: targets=%+v err=%v", onlyV6, err)
	}
}

func TestResolveICMPTargetsFamilyWithoutAddresses(t *testing.T) {
	stubICMPLookup(t, func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	})

	_, err := resolveICMPTargets(context.Background(), "example.com", icmpAddressFamilyIPv6)
	if err == nil {
		t.Fatal("expected an error for a family without addresses")
	}
	if !errors.Is(err, errICMPFamilyUnavailable) {
		t.Fatalf("expected errICMPFamilyUnavailable, got %v", err)
	}
	if !strings.Contains(err.Error(), "no IPv6 addresses") {
		t.Fatalf("message must name the missing family: %v", err)
	}
}

func TestResolveICMPTargetsBlockedByPolicy(t *testing.T) {
	SetAllowPrivateTargets(false)
	t.Cleanup(func() { SetAllowPrivateTargets(true) })

	_, err := resolveICMPTargets(context.Background(), "10.0.0.5", icmpAddressFamilyAuto)
	if err == nil || !errors.Is(err, errICMPTargetBlocked) {
		t.Fatalf("private literal must be blocked, got %v", err)
	}
	if !strings.Contains(err.Error(), "target address is blocked") {
		t.Fatalf("message must contain the blocked sentinel text: %v", err)
	}

	_, err = resolveICMPTargets(context.Background(), "169.254.169.254", icmpAddressFamilyAuto)
	if err == nil || !errors.Is(err, errICMPTargetBlocked) {
		t.Fatalf("metadata address must always be blocked, got %v", err)
	}

	stubICMPLookup(t, func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{
			{IP: net.ParseIP("10.0.0.5")},
			{IP: net.ParseIP("93.184.216.34")},
		}, nil
	})
	targets, err := resolveICMPTargets(context.Background(), "example.com", icmpAddressFamilyAuto)
	if err != nil {
		t.Fatalf("mixed resolution: %v", err)
	}
	if len(targets) != 1 || !targets[0].ip.Equal(net.ParseIP("93.184.216.34")) {
		t.Fatalf("private addresses must be dropped, got %+v", targets)
	}

	stubICMPLookup(t, func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("10.0.0.5")}}, nil
	})
	if _, err := resolveICMPTargets(context.Background(), "internal.example", icmpAddressFamilyAuto); !errors.Is(err, errICMPTargetBlocked) {
		t.Fatalf("all-blocked resolution must report the blocked sentinel, got %v", err)
	}
}

func TestAggregateICMPDualStack(t *testing.T) {
	checkedAt := time.Now().UTC()
	startedAt := time.Now().Add(-80 * time.Millisecond)
	up := func(latency time.Duration) icmpAttempt {
		return icmpAttempt{Result: Result{Status: StatusUp, Latency: latency, Message: "ICMP echo ok"}}
	}
	down := func() icmpAttempt {
		return icmpAttempt{Result: Result{Status: StatusDown, Latency: 50 * time.Millisecond, Message: "icmp no reply"}}
	}
	neutral := func(reason string) icmpAttempt {
		return icmpAttempt{Neutral: true, Reason: reason, Result: Result{Status: StatusDown, Latency: 5 * time.Millisecond}}
	}

	tests := []struct {
		name        string
		v4, v6      icmpAttempt
		wantStatus  Status
		wantParts   int
		wantMessage []string
	}{
		{
			name: "both up", v4: up(10 * time.Millisecond), v6: up(20 * time.Millisecond),
			wantStatus: StatusUp, wantParts: 3,
			wantMessage: []string{"ICMP dual stack ok", "IPv4 10ms", "IPv6 20ms"},
		},
		{
			name: "ipv6 neutral is up", v4: up(10 * time.Millisecond), v6: neutral("no addresses"),
			wantStatus: StatusUp, wantParts: 3,
			wantMessage: []string{"ICMP dual stack ok", "IPv6 n/a (no addresses)"},
		},
		{
			name: "ipv4 neutral is up", v4: neutral("no addresses"), v6: up(12 * time.Millisecond),
			wantStatus: StatusUp, wantParts: 3,
			wantMessage: []string{"ICMP dual stack ok", "IPv4 n/a (no addresses)", "IPv6 12ms"},
		},
		{
			name: "one up one failed is degraded", v4: up(10 * time.Millisecond), v6: down(),
			wantStatus: StatusDegraded, wantParts: 3,
			wantMessage: []string{"ICMP dual stack degraded", "IPv6 down"},
		},
		{
			name: "one failed one neutral is down", v4: down(), v6: neutral("family unsupported"),
			wantStatus: StatusDown, wantParts: 3,
			wantMessage: []string{"ICMP dual stack failed", "IPv6 n/a (family unsupported)"},
		},
		{
			name: "both neutral is down with the missing-address reason", v4: neutral("family unsupported"), v6: neutral("no addresses"),
			wantStatus: StatusDown, wantParts: 3,
			wantMessage: []string{"ICMP dual stack failed: no addresses found", "IPv4 n/a (family unsupported)", "IPv6 n/a (no addresses)"},
		},
		{
			name: "both budget-cut is down with the budget reason", v4: neutral(neutralReasonBudget), v6: neutral(neutralReasonBudget),
			wantStatus: StatusDown, wantParts: 3,
			wantMessage: []string{"ICMP dual stack check budget exhausted", "IPv4 n/a (check budget exhausted)"},
		},
		{
			name:       "two degraded attempts are up-equivalent",
			v4:         icmpAttempt{Result: Result{Status: StatusDegraded, Latency: 10 * time.Millisecond, Message: "slow"}},
			v6:         icmpAttempt{Result: Result{Status: StatusDegraded, Latency: 12 * time.Millisecond, Message: "slow"}},
			wantStatus: StatusDegraded, wantParts: 3,
			wantMessage: []string{"ICMP dual stack degraded", "IPv4 10ms", "IPv6 12ms"},
		},
		{
			name:       "degraded next to up stays degraded",
			v4:         icmpAttempt{Result: Result{Status: StatusDegraded, Latency: 30 * time.Millisecond, Message: "slow"}},
			v6:         up(12 * time.Millisecond),
			wantStatus: StatusDegraded, wantParts: 3,
			wantMessage: []string{"ICMP dual stack degraded"},
		},
		{
			name: "one failed one budget-cut is down", v4: down(), v6: neutral(neutralReasonBudget),
			wantStatus: StatusDown, wantParts: 3,
			wantMessage: []string{"ICMP dual stack failed", "IPv6 n/a (check budget exhausted)"},
		},
		{
			name: "both down", v4: down(), v6: down(),
			wantStatus: StatusDown, wantParts: 3,
			wantMessage: []string{"ICMP dual stack failed", "IPv4 down", "IPv6 down"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := aggregateICMPDualStack(7, checkedAt, startedAt, tc.v4, tc.v6)
			if result.Status != tc.wantStatus {
				t.Fatalf("status = %s, want %s (message %q)", result.Status, tc.wantStatus, result.Message)
			}
			if result.Latency < 70*time.Millisecond {
				t.Fatalf("aggregate latency=%v, want whole-check wall time", result.Latency)
			}
			parts := strings.Split(result.Message, " · ")
			if len(parts) != tc.wantParts {
				t.Fatalf("message %q must keep %d parts for the UI label parser", result.Message, tc.wantParts)
			}
			for _, want := range tc.wantMessage {
				if !strings.Contains(result.Message, want) {
					t.Fatalf("message %q does not contain %q", result.Message, want)
				}
			}
		})
	}
}

func TestICMPDeadlineMath(t *testing.T) {
	if got := icmpEffectiveTimeout(Monitor{}); got != icmpDefaultTimeout {
		t.Fatalf("zero timeout must default to %v, got %v", icmpDefaultTimeout, got)
	}
	if got := icmpEffectiveTimeout(Monitor{Timeout: 3 * time.Second}); got != 3*time.Second {
		t.Fatalf("configured timeout must be used, got %v", got)
	}

	started := time.Now()
	if got := icmpDeadline(context.Background(), started, 10*time.Second); !got.Equal(started.Add(10 * time.Second)) {
		t.Fatalf("deadline without ctx deadline = %v", got)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ctxDeadline, _ := ctx.Deadline()
	if got := icmpDeadline(ctx, started, 10*time.Second); !got.Equal(ctxDeadline) {
		t.Fatalf("deadline must be clamped to the ctx deadline: got %v want %v", got, ctxDeadline)
	}

}

func TestCheckFamilyNeutralWhenFamilyHasNoAddresses(t *testing.T) {
	stubICMPLookup(t, func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	})
	item := Monitor{ID: 3, Target: "example.com", Timeout: time.Second}
	attempt := ICMPChecker{}.checkFamily(context.Background(), context.Background(), item, time.Now().UTC(), icmpAddressFamilyIPv6, time.Now().Add(time.Second))
	if !attempt.Neutral {
		t.Fatalf("missing family must be neutral, got %+v", attempt)
	}
	if attempt.Reason != "no addresses" {
		t.Fatalf("unexpected neutral reason %q", attempt.Reason)
	}
	if attempt.Result.Latency <= 0 {
		t.Fatalf("latency must be set on the neutral path, got %v", attempt.Result.Latency)
	}
}

// fakeICMPConn is a scripted ICMP socket. WriteTo turns the outgoing echo
// request into a scripted reply (or nothing).
type fakeICMPConn struct {
	mu        sync.Mutex
	network   string
	queue     [][]byte
	peer      net.IP
	closed    bool
	writes    int
	deadline  time.Time
	deadlines []time.Time
	// respond returns the packets to enqueue for a request, in order.
	respond func(request []byte, write int) [][]byte
	// failAfter makes ReadFrom return an error once the queue is empty.
	readErr     error
	onRead      func(writes int)
	destination net.Addr
}

func (f *fakeICMPConn) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func (f *fakeICMPConn) SetDeadline(t time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deadline = t
	f.deadlines = append(f.deadlines, t)
	return nil
}

func (f *fakeICMPConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes++
	f.destination = addr
	if f.peer == nil {
		switch peer := addr.(type) {
		case *net.IPAddr:
			f.peer = peer.IP
		case *net.UDPAddr:
			f.peer = peer.IP
		}
	}
	if f.respond != nil {
		f.queue = append(f.queue, f.respond(b, f.writes)...)
	}
	return len(b), nil
}

func (f *fakeICMPConn) ReadFrom(b []byte) (int, net.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.onRead != nil {
		f.onRead(f.writes)
	}
	if len(f.queue) == 0 {
		if f.readErr != nil {
			return 0, nil, f.readErr
		}
		return 0, nil, os.ErrDeadlineExceeded
	}
	next := f.queue[0]
	f.queue = f.queue[1:]
	n := copy(b, next)
	return n, &net.IPAddr{IP: f.peer}, nil
}

func icmpEchoReplyPayload(t *testing.T, request []byte, protocol int, replyType icmp.Type) []byte {
	t.Helper()
	message, err := icmp.ParseMessage(protocol, request)
	if err != nil {
		t.Fatalf("parse request: %v", err)
	}
	echo, ok := message.Body.(*icmp.Echo)
	if !ok {
		t.Fatalf("request body is not *icmp.Echo: %T", message.Body)
	}
	reply := icmp.Message{
		Type: replyType,
		Code: 0,
		Body: &icmp.Echo{ID: echo.ID, Seq: echo.Seq, Data: echo.Data},
	}
	payload, err := reply.Marshal(nil)
	if err != nil {
		t.Fatalf("marshal reply: %v", err)
	}
	return payload
}

func TestCheckTargetReportsReplies(t *testing.T) {
	target := mustICMPTarget(t, "127.0.0.1")
	fake := &fakeICMPConn{peer: target.ip}
	fake.respond = func(request []byte, _ int) [][]byte {
		return [][]byte{icmpEchoReplyPayload(t, request, 1, ipv4.ICMPTypeEchoReply)}
	}
	stubICMPOpenConn(t, func(string) (icmpConn, error) { return fake, nil })

	attempt := ICMPChecker{}.checkTarget(context.Background(), Monitor{ID: 1, Timeout: 3 * time.Second}, time.Now().UTC(), target, time.Now().Add(3*time.Second))
	if attempt.Result.Status != StatusUp {
		t.Fatalf("status = %s, message %q", attempt.Result.Status, attempt.Result.Message)
	}
	if !strings.Contains(attempt.Result.Message, "(3/3 replies)") {
		t.Fatalf("message must report the probe count: %q", attempt.Result.Message)
	}
	if attempt.Result.Latency <= 0 {
		t.Fatalf("latency must be set, got %v", attempt.Result.Latency)
	}
}

func TestCheckTargetSkipsUnparsablePacket(t *testing.T) {
	target := mustICMPTarget(t, "127.0.0.1")
	fake := &fakeICMPConn{peer: target.ip}
	fake.respond = func(request []byte, write int) [][]byte {
		if write != 1 {
			return nil // later probes are lost
		}
		return [][]byte{
			{0xff, 0xff, 0xff}, // malformed ICMP packet from an unrelated sender
			icmpEchoReplyPayload(t, request, 1, ipv4.ICMPTypeEchoReply),
		}
	}
	stubICMPOpenConn(t, func(string) (icmpConn, error) { return fake, nil })

	attempt := ICMPChecker{}.checkTarget(context.Background(), Monitor{ID: 1}, time.Now().UTC(), target, time.Now().Add(3*time.Second))
	if attempt.Result.Status != StatusUp {
		t.Fatalf("a malformed unrelated packet must not fail the check, message %q", attempt.Result.Message)
	}
	if !strings.Contains(attempt.Result.Message, "(1/3 replies)") {
		t.Fatalf("message must report 1/3 replies: %q", attempt.Result.Message)
	}
}

func TestCheckTargetNoReplyIsDown(t *testing.T) {
	target := mustICMPTarget(t, "127.0.0.1")
	fake := &fakeICMPConn{peer: target.ip}
	stubICMPOpenConn(t, func(string) (icmpConn, error) { return fake, nil })

	attempt := ICMPChecker{}.checkTarget(context.Background(), Monitor{ID: 1}, time.Now().UTC(), target, time.Now().Add(300*time.Millisecond))
	if attempt.Result.Status != StatusDown {
		t.Fatalf("status = %s, want down", attempt.Result.Status)
	}
	if !strings.Contains(attempt.Result.Message, "(0/3 replies)") {
		t.Fatalf("message must report 0/3 replies: %q", attempt.Result.Message)
	}
	if fake.writes != icmpProbeCount {
		t.Fatalf("expected %d probes, got %d", icmpProbeCount, fake.writes)
	}
}

func TestCheckTargetUnprivilegedFallback(t *testing.T) {
	target := mustICMPTarget(t, "127.0.0.1")
	fake := &fakeICMPConn{peer: target.ip}
	fake.respond = func(request []byte, _ int) [][]byte {
		return [][]byte{icmpEchoReplyPayload(t, request, 1, ipv4.ICMPTypeEchoReply)}
	}
	var networks []string
	stubICMPOpenConn(t, func(network string) (icmpConn, error) {
		networks = append(networks, network)
		if network == "ip4:icmp" {
			return nil, errors.New("listen ip4:icmp: socket: operation not permitted")
		}
		return fake, nil
	})

	attempt := ICMPChecker{}.checkTarget(context.Background(), Monitor{ID: 1}, time.Now().UTC(), target, time.Now().Add(3*time.Second))
	if attempt.Result.Status != StatusUp {
		t.Fatalf("unprivileged fallback must work, message %q", attempt.Result.Message)
	}
	if len(networks) < 2 || networks[0] != "ip4:icmp" || networks[1] != "udp4" {
		t.Fatalf("unexpected socket attempts: %v", networks)
	}
}

func TestFormatICMPErrorPermissionHint(t *testing.T) {
	message := formatICMPError("icmp socket failed", errors.New("operation not permitted"))
	for _, want := range []string{"NET_RAW", "cap_net_raw", "macOS"} {
		if !strings.Contains(message, want) {
			t.Fatalf("permission hint %q does not mention %q", message, want)
		}
	}
	if strings.Contains(formatICMPError("icmp socket failed", errors.New("boom")), "NET_RAW") {
		t.Fatal("unrelated errors must not carry the permission hint")
	}
}

func TestICMPCheckerCheckLiteralTarget(t *testing.T) {
	target := mustICMPTarget(t, "127.0.0.1")
	fake := &fakeICMPConn{peer: target.ip}
	fake.respond = func(request []byte, _ int) [][]byte {
		return [][]byte{icmpEchoReplyPayload(t, request, 1, ipv4.ICMPTypeEchoReply)}
	}
	stubICMPOpenConn(t, func(string) (icmpConn, error) { return fake, nil })

	result := ICMPChecker{}.Check(context.Background(), Monitor{
		ID:      9,
		Kind:    KindICMP,
		Target:  "127.0.0.1",
		TLSMode: TLSModeSTARTTLS, // mismatched family must be ignored for literals
		Timeout: 3 * time.Second,
	})
	if result.Status != StatusUp {
		t.Fatalf("literal target with mismatched family must be up, got %s: %q", result.Status, result.Message)
	}
	if result.MonitorID != 9 || result.CheckedAt.IsZero() || result.Latency <= 0 {
		t.Fatalf("result fields incomplete: %+v", result)
	}
}

func TestICMPCheckerCheckDualStackNoIPv6IsUp(t *testing.T) {
	target := mustICMPTarget(t, "127.0.0.1")
	fake := &fakeICMPConn{peer: target.ip}
	fake.respond = func(request []byte, _ int) [][]byte {
		return [][]byte{icmpEchoReplyPayload(t, request, 1, ipv4.ICMPTypeEchoReply)}
	}
	stubICMPOpenConn(t, func(string) (icmpConn, error) { return fake, nil })
	stubICMPLookup(t, func(_ context.Context, _ string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	})

	result := ICMPChecker{}.Check(context.Background(), Monitor{
		ID:      4,
		Target:  "localhost.example",
		Timeout: 3 * time.Second,
	})
	if result.Status != StatusUp {
		t.Fatalf("a host without AAAA records must be up, got %s: %q", result.Status, result.Message)
	}
	if !strings.Contains(result.Message, "IPv6 n/a") {
		t.Fatalf("message must note the missing family: %q", result.Message)
	}
	if !strings.HasPrefix(result.Message, "ICMP dual stack ok · ") {
		t.Fatalf("message must keep the UI label prefix: %q", result.Message)
	}
}

func TestICMPCheckerCheckCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	target := mustICMPTarget(t, "127.0.0.1")
	attempt := ICMPChecker{}.checkTarget(ctx, Monitor{ID: 2}, time.Now().UTC(), target, time.Now().Add(time.Second))
	if !attempt.Neutral || attempt.Reason != "check budget exhausted" || attempt.Result.Status != StatusUnknown {
		t.Fatalf("canceled context must be neutral, got %+v", attempt)
	}
	if attempt.Result.Latency <= 0 {
		t.Fatalf("latency must be set on the canceled path, got %v", attempt.Result.Latency)
	}
}

func TestCheckTargetUnsupportedFamilyIsNeutral(t *testing.T) {
	target := resolvedICMPTarget{
		ip:            net.ParseIP("2606:2800:220:1:248:1893:25c8:1946"),
		network:       "ip6:ipv6-icmp",
		protocol:      icmpProtocol{requestType: ipv6.ICMPTypeEchoRequest, replyType: ipv6.ICMPTypeEchoReply},
		replyProtocol: 58,
	}
	stubICMPOpenConn(t, func(string) (icmpConn, error) {
		return nil, errors.New("listen ip6:ipv6-icmp: socket: address family not supported by protocol")
	})

	attempt := ICMPChecker{}.checkTarget(context.Background(), Monitor{ID: 5}, time.Now().UTC(), target, time.Now().Add(time.Second))
	if !attempt.Neutral {
		t.Fatalf("an unsupported socket family must be neutral, got %+v", attempt)
	}
	if attempt.Reason != "family unsupported" {
		t.Fatalf("unexpected neutral reason %q", attempt.Reason)
	}
}

type deadlineICMPConn struct {
	mu        sync.Mutex
	deadline  time.Time
	done      chan struct{}
	closeOnce sync.Once
	writes    int
	peer      net.IP
	replies   chan []byte
	respond   func(request []byte, peer net.IP) ([]byte, error)
}

func newDeadlineICMPConn(respond func([]byte, net.IP) ([]byte, error)) *deadlineICMPConn {
	return &deadlineICMPConn{done: make(chan struct{}), replies: make(chan []byte, icmpProbeCount), respond: respond}
}

func (f *deadlineICMPConn) Close() error {
	f.closeOnce.Do(func() { close(f.done) })
	return nil
}

func (f *deadlineICMPConn) SetDeadline(deadline time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deadline = deadline
	return nil
}

func (f *deadlineICMPConn) WriteTo(request []byte, addr net.Addr) (int, error) {
	var peer net.IP
	switch destination := addr.(type) {
	case *net.IPAddr:
		peer = destination.IP
	case *net.UDPAddr:
		peer = destination.IP
	}
	f.mu.Lock()
	f.writes++
	f.peer = peer
	respond := f.respond
	f.mu.Unlock()
	if respond == nil {
		return len(request), nil
	}
	reply, err := respond(request, peer)
	if err != nil || reply == nil {
		return len(request), err
	}
	f.replies <- reply
	return len(request), nil
}

func (f *deadlineICMPConn) ReadFrom(buffer []byte) (int, net.Addr, error) {
	f.mu.Lock()
	deadline := f.deadline
	peer := f.peer
	f.mu.Unlock()
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return 0, nil, os.ErrDeadlineExceeded
		}
		timer := time.NewTimer(remaining)
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case reply := <-f.replies:
		n := copy(buffer, reply)
		return n, &net.IPAddr{IP: peer}, nil
	case <-f.done:
		return 0, nil, net.ErrClosed
	case <-timeout:
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func icmpDeadlineResponder(protocol int, replyType icmp.Type, wanted net.IP) func([]byte, net.IP) ([]byte, error) {
	return func(request []byte, peer net.IP) ([]byte, error) {
		if wanted != nil && !peer.Equal(wanted) {
			return nil, nil
		}
		message, err := icmp.ParseMessage(protocol, request)
		if err != nil {
			return nil, err
		}
		echo, ok := message.Body.(*icmp.Echo)
		if !ok {
			return nil, errors.New("ICMP request is not an echo")
		}
		reply := icmp.Message{Type: replyType, Code: 0, Body: &icmp.Echo{ID: echo.ID, Seq: echo.Seq, Data: echo.Data}}
		return reply.Marshal(nil)
	}
}

func TestCheckTargetUsesOneSharedDeadlineAndSendsAllProbesFirst(t *testing.T) {
	target := mustICMPTarget(t, "127.0.0.1")
	fake := &fakeICMPConn{peer: target.ip}
	fake.respond = func(request []byte, _ int) [][]byte {
		return [][]byte{icmpEchoReplyPayload(t, request, 1, ipv4.ICMPTypeEchoReply)}
	}
	fake.onRead = func(writes int) {
		if writes != icmpProbeCount {
			t.Errorf("first read happened after %d writes, want all %d probes sent", writes, icmpProbeCount)
		}
	}
	stubICMPOpenConn(t, func(string) (icmpConn, error) { return fake, nil })
	deadline := time.Now().Add(time.Second)
	attempt := ICMPChecker{}.checkTarget(context.Background(), Monitor{ID: 1}, time.Now().UTC(), target, deadline)
	if attempt.Result.Status != StatusUp {
		t.Fatalf("status=%s message=%q", attempt.Result.Status, attempt.Result.Message)
	}
	if len(fake.deadlines) == 0 || !fake.deadlines[0].Equal(deadline) {
		t.Fatalf("initial socket deadline=%v, want shared deadline %v", fake.deadlines, deadline)
	}
}

func TestCheckTargetLostReplyUsesFirstReplyLatencyAndBriefGrace(t *testing.T) {
	target := mustICMPTarget(t, "127.0.0.1")
	respond := icmpDeadlineResponder(1, ipv4.ICMPTypeEchoReply, nil)
	writes := 0
	fake := newDeadlineICMPConn(func(request []byte, peer net.IP) ([]byte, error) {
		writes++
		if writes > 1 {
			return nil, nil
		}
		return respond(request, peer)
	})
	stubICMPOpenConn(t, func(string) (icmpConn, error) { return fake, nil })

	started := time.Now()
	attempt := ICMPChecker{}.checkTarget(context.Background(), Monitor{ID: 1}, time.Now().UTC(), target, started.Add(600*time.Millisecond))
	elapsed := time.Since(started)
	if attempt.Result.Status != StatusUp || !strings.Contains(attempt.Result.Message, "(1/3 replies)") {
		t.Fatalf("one reply must remain up with an accurate count: %+v", attempt.Result)
	}
	if elapsed >= 300*time.Millisecond {
		t.Errorf("one lost reply held the worker for %s, want only a brief grace period", elapsed)
	}
	if attempt.Result.Latency >= 200*time.Millisecond {
		t.Errorf("latency = %s, want the first reply time rather than the full timeout", attempt.Result.Latency)
	}
}

func TestICMPMultiAddressBudgetDoesNotStarveResponsiveTarget(t *testing.T) {
	ips := []net.IP{
		net.ParseIP("8.8.8.1"),
		net.ParseIP("8.8.8.2"),
		net.ParseIP("8.8.8.3"),
		net.ParseIP("8.8.8.4"),
	}
	targets := make([]resolvedICMPTarget, 0, len(ips))
	for _, ip := range ips {
		targets = append(targets, mustICMPTarget(t, ip.String()))
	}
	stubICMPOpenConn(t, func(string) (icmpConn, error) {
		return newDeadlineICMPConn(icmpDeadlineResponder(1, ipv4.ICMPTypeEchoReply, ips[3])), nil
	})
	started := time.Now()
	attempt := ICMPChecker{}.checkTargets(context.Background(), Monitor{ID: 1, Timeout: 400 * time.Millisecond}, time.Now().UTC(), targets, started.Add(400*time.Millisecond))
	if attempt.Result.Status != StatusUp {
		t.Fatalf("fourth address must make the family up: %+v", attempt)
	}
	if elapsed := time.Since(started); elapsed >= 350*time.Millisecond {
		t.Fatalf("responsive address was starved by three blackholes: elapsed=%s", elapsed)
	}
}

func TestICMPFamilyLookupContract(t *testing.T) {
	startedAt := time.Now().Add(-20 * time.Millisecond)
	up := icmpAttempt{Result: Result{Status: StatusUp, Latency: 5 * time.Millisecond}}
	tests := []struct {
		name        string
		addresses   []net.IPAddr
		lookupErr   error
		wantNeutral bool
		wantStatus  Status
	}{
		{name: "AddrError absence", lookupErr: &net.AddrError{Err: "no suitable address found", Addr: "family.test"}, wantNeutral: true, wantStatus: StatusUp},
		{name: "DNS not-found absence", lookupErr: &net.DNSError{Err: "no such host", IsNotFound: true}, wantNeutral: true, wantStatus: StatusUp},
		{name: "empty list absence", wantNeutral: true, wantStatus: StatusUp},
		{name: "DNS timeout is operational", lookupErr: &net.DNSError{Err: "timeout", IsTimeout: true, IsNotFound: true}, wantStatus: StatusDegraded},
		{name: "resolver refusal is operational", lookupErr: &net.DNSError{Err: "refused", IsTemporary: true}, wantStatus: StatusDegraded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stubICMPLookup(t, func(context.Context, string) ([]net.IPAddr, error) {
				return tt.addresses, tt.lookupErr
			})
			attempt := ICMPChecker{}.checkFamily(context.Background(), context.Background(), Monitor{ID: 1, Target: "family.test"}, time.Now().UTC(), icmpAddressFamilyIPv4, time.Now().Add(time.Second))
			if attempt.Neutral != tt.wantNeutral {
				t.Fatalf("neutral=%v, want %v: %+v", attempt.Neutral, tt.wantNeutral, attempt)
			}
			result := aggregateICMPDualStack(1, time.Now().UTC(), startedAt, attempt, up)
			if result.Status != tt.wantStatus {
				t.Fatalf("status=%s, want %s; message=%q", result.Status, tt.wantStatus, result.Message)
			}
		})
	}
}

func TestICMPScopedLiteralCarriesZoneToDial(t *testing.T) {
	target := mustICMPTarget(t, "fe80::1")
	target.zone = "en0"
	fake := &fakeICMPConn{peer: target.ip}
	fake.respond = func(request []byte, _ int) [][]byte {
		return [][]byte{icmpEchoReplyPayload(t, request, 58, ipv6.ICMPTypeEchoReply)}
	}
	stubICMPOpenConn(t, func(string) (icmpConn, error) { return fake, nil })
	attempt := ICMPChecker{}.checkTarget(context.Background(), Monitor{ID: 1}, time.Now().UTC(), target, time.Now().Add(time.Second))
	if attempt.Result.Status != StatusUp {
		t.Fatalf("scoped target failed: %+v", attempt)
	}
	destination, ok := fake.destination.(*net.IPAddr)
	if !ok || destination.Zone != "en0" {
		t.Fatalf("destination=%#v, want IPv6 zone en0", fake.destination)
	}
	if _, err := icmpTargetForIPWithZone(net.ParseIP("192.0.2.1"), "en0"); err == nil || !strings.Contains(err.Error(), "zone") {
		t.Fatalf("IPv4 zone must return a clear error, got %v", err)
	}
}

func TestICMPCheckerDualStackContextCutContract(t *testing.T) {
	stubICMPLookup(t, func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}, {IP: net.ParseIP("2001:4860:4860::8888")}}, nil
	})

	t.Run("mid-dual cut is neutral", func(t *testing.T) {
		stubICMPOpenConn(t, func(network string) (icmpConn, error) {
			if network == "ip4:icmp" {
				return newDeadlineICMPConn(icmpDeadlineResponder(1, ipv4.ICMPTypeEchoReply, nil)), nil
			}
			return newDeadlineICMPConn(icmpDeadlineResponder(58, ipv6.ICMPTypeEchoReply, net.ParseIP("2001:db8::1"))), nil
		})
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()
		result := ICMPChecker{}.Check(ctx, Monitor{ID: 1, Target: "family.test", Timeout: time.Second})
		if result.Status != StatusUp || !strings.Contains(result.Message, "IPv6 n/a (check budget exhausted)") {
			t.Fatalf("mid-dual cut must leave the healthy family up: %s %q", result.Status, result.Message)
		}
	})

	t.Run("own timeout after resolution fails", func(t *testing.T) {
		stubICMPOpenConn(t, func(network string) (icmpConn, error) {
			if network == "ip4:icmp" {
				return newDeadlineICMPConn(icmpDeadlineResponder(1, ipv4.ICMPTypeEchoReply, nil)), nil
			}
			return newDeadlineICMPConn(nil), nil
		})
		result := ICMPChecker{}.Check(context.Background(), Monitor{ID: 1, Target: "family.test", Timeout: 80 * time.Millisecond})
		if result.Status != StatusDegraded || !strings.Contains(result.Message, "IPv6 down") || strings.Contains(result.Message, "IPv6 n/a") {
			t.Fatalf("resolved family that used the monitor timeout must fail: %s %q", result.Status, result.Message)
		}
	})

	t.Run("all cut uses budget wording", func(t *testing.T) {
		stubICMPOpenConn(t, func(string) (icmpConn, error) {
			return newDeadlineICMPConn(nil), nil
		})
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()
		result := ICMPChecker{}.Check(ctx, Monitor{ID: 1, Target: "family.test", Timeout: 2 * time.Second})
		if result.Status != StatusDown || !strings.Contains(result.Message, "check budget exhausted") || strings.Contains(result.Message, "dual stack failed") {
			t.Fatalf("all-cut result must be Down with budget wording: %s %q", result.Status, result.Message)
		}
	})
}

// cancelRaceICMPConn blocks the probe until the test releases it, so the check
// context can fire mid-probe and race the deferred close with the watcher.
type cancelRaceICMPConn struct {
	closes  int32
	started chan struct{}
	release chan struct{}
}

func (c *cancelRaceICMPConn) Close() error {
	atomic.AddInt32(&c.closes, 1)
	return nil
}

func (c *cancelRaceICMPConn) SetDeadline(time.Time) error { return nil }

func (c *cancelRaceICMPConn) WriteTo([]byte, net.Addr) (int, error) {
	select {
	case c.started <- struct{}{}:
	default:
	}
	<-c.release
	return 0, errors.New("socket closed")
}

func (c *cancelRaceICMPConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.release
	return 0, nil, errors.New("socket closed")
}

// TestICMPConnClosesOnceWhenContextFiresMidProbe pins the idempotent cleanup:
// the AfterFunc watcher and the deferred close must not close the socket twice,
// even when cancellation lands while the probe is still writing.
func TestICMPConnClosesOnceWhenContextFiresMidProbe(t *testing.T) {
	conn := &cancelRaceICMPConn{started: make(chan struct{}, 1), release: make(chan struct{})}
	stubICMPOpenConn(t, func(string) (icmpConn, error) { return conn, nil })

	target := mustICMPTarget(t, "127.0.0.1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan icmpAttempt, 1)
	go func() {
		done <- ICMPChecker{}.checkTarget(ctx, Monitor{ID: 9}, time.Now().UTC(), target, time.Now().Add(time.Second))
	}()

	select {
	case <-conn.started:
	case <-time.After(2 * time.Second):
		t.Fatal("probe did not start")
	}
	cancel()
	close(conn.release)

	select {
	case attempt := <-done:
		if !attempt.Neutral || attempt.Reason != neutralReasonBudget {
			t.Fatalf("a cut probe must be neutral, got %+v", attempt)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("checkTarget did not finish")
	}
	if got := atomic.LoadInt32(&conn.closes); got != 1 {
		t.Fatalf("close called %d times, want exactly 1", got)
	}
}
