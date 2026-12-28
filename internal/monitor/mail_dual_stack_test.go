package monitor

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// A host that resolves for no family at all is down, and the message names
// both families as n/a instead of blaming a protocol failure.
func TestSMTPDualStackUnresolvableHostIsDown(t *testing.T) {
	result := SMTPChecker{}.Check(context.Background(), Monitor{
		ID: 1,
		// This name never resolves, so both families report "no address".
		Target:  "goup-mail-check.invalid:25",
		TLSMode: TLSModeTLSInsecure,
		Timeout: 2 * time.Second,
	})
	if result.Status != StatusDown {
		t.Fatalf("status = %q, want %q for an unresolvable host; message=%q", result.Status, StatusDown, result.Message)
	}
	if !strings.Contains(result.Message, "IPv4") || !strings.Contains(result.Message, "IPv6") {
		t.Fatalf("message = %q, want both address families", result.Message)
	}
}

func TestIMAPDualStackStaysUpWhenIPv6HasNoAddress(t *testing.T) {
	now := time.Now()
	v4Up := mailAttempt{
		family: TCPAddressFamilyIPv4,
		result: Result{Status: StatusUp, Latency: 12 * time.Millisecond},
	}
	v6Missing := mailAttempt{
		family:  TCPAddressFamilyIPv6,
		neutral: true,
		reason:  "no address",
		result:  Result{Status: StatusDown},
	}

	result := aggregateMailDualStackResult(1, now, now, "IMAP", v4Up, v6Missing)
	if result.Status != StatusUp {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusUp, result.Message)
	}
	if !strings.Contains(result.Message, "IMAP dual stack ok") {
		t.Fatalf("message = %q, want IMAP dual stack ok details", result.Message)
	}
	if !strings.Contains(result.Message, "IPv6 n/a") {
		t.Fatalf("message = %q, want the missing family noted as n/a", result.Message)
	}
}

func TestSMTPDualStackBothFamiliesUp(t *testing.T) {
	cert := mailTestCertificate(t)
	target := startMailTestDualStack(t, func(conn net.Conn) {
		serveMailTestSMTP(conn, mailTestSMTPOptions{implicitTLS: true, cert: cert})
	})

	result := SMTPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: target, TLSMode: TLSModeTLSInsecure, Timeout: 3 * time.Second,
	})
	if result.Status != StatusUp {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusUp, result.Message)
	}
	if !strings.Contains(result.Message, "SMTP dual stack ok") {
		t.Fatalf("message = %q, want SMTP dual stack ok details", result.Message)
	}
	if !strings.Contains(result.Message, "IPv4") || !strings.Contains(result.Message, "IPv6") {
		t.Fatalf("message = %q, want both address families", result.Message)
	}
}

func TestIMAPDualStackBothFamiliesUp(t *testing.T) {
	cert := mailTestCertificate(t)
	target := startMailTestDualStack(t, func(conn net.Conn) {
		serveMailTestIMAP(conn, mailTestIMAPOptions{implicitTLS: true, cert: cert})
	})

	result := IMAPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: target, TLSMode: TLSModeTLSInsecure, Timeout: 3 * time.Second,
	})
	if result.Status != StatusUp {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusUp, result.Message)
	}
	if !strings.Contains(result.Message, "IMAP dual stack ok") {
		t.Fatalf("message = %q, want IMAP dual stack ok details", result.Message)
	}
}

func TestSMTPDualStackBothFamiliesDown(t *testing.T) {
	result := SMTPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: mailTestClosedTarget(t), TLSMode: TLSModeTLSInsecure, Timeout: 2 * time.Second,
	})
	if result.Status != StatusDown {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
	}
	if !strings.Contains(result.Message, "dual stack failed") {
		t.Fatalf("message = %q, want a dual stack failure", result.Message)
	}
}

func TestIMAPDualStackBothFamiliesDown(t *testing.T) {
	result := IMAPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: mailTestClosedTarget(t), TLSMode: TLSModeTLSInsecure, Timeout: 2 * time.Second,
	})
	if result.Status != StatusDown {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
	}
	if !strings.Contains(result.Message, "dual stack failed") {
		t.Fatalf("message = %q, want a dual stack failure", result.Message)
	}
}

// withMailDial replaces the package dialer for one test, so resolver-shaped
// dial errors can be exercised without a live resolver.
func withMailDial(t *testing.T, dial func(ctx context.Context, timeout time.Duration, network, target string) (net.Conn, error)) {
	t.Helper()
	previous := mailDialContext
	mailDialContext = dial
	t.Cleanup(func() { mailDialContext = previous })
}

func startPlainSMTPTestServer(t *testing.T) string {
	t.Helper()
	server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		serveMailTestSMTP(conn, mailTestSMTPOptions{})
	})
	return server.address()
}

func startPlainIMAPTestServer(t *testing.T) string {
	t.Helper()
	server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		serveMailTestIMAP(conn, mailTestIMAPOptions{})
	})
	return server.address()
}

func TestSMTPDualStackOwnTimeoutAfterResolutionIsDegraded(t *testing.T) {
	target := startMailTestDualStack(t, func(conn net.Conn) {
		if conn.LocalAddr().(*net.TCPAddr).IP.To4() == nil {
			_, _ = io.Copy(io.Discard, conn)
			return
		}
		serveMailTestSMTP(conn, mailTestSMTPOptions{})
	})
	result := SMTPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: target, TLSMode: TLSModeNone, Timeout: 150 * time.Millisecond,
	})
	if result.Status != StatusDegraded || !strings.Contains(result.Message, "IPv6 down") || strings.Contains(result.Message, "IPv6 n/a") {
		t.Fatalf("resolved IPv6 family that stalled until the monitor timeout must fail: %s %q", result.Status, result.Message)
	}
}

func TestIMAPDualStackOwnTimeoutAfterResolutionIsDegraded(t *testing.T) {
	target := startMailTestDualStack(t, func(conn net.Conn) {
		if conn.LocalAddr().(*net.TCPAddr).IP.To4() == nil {
			_, _ = io.Copy(io.Discard, conn)
			return
		}
		serveMailTestIMAP(conn, mailTestIMAPOptions{})
	})
	result := IMAPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: target, TLSMode: TLSModeNone, Timeout: 150 * time.Millisecond,
	})
	if result.Status != StatusDegraded || !strings.Contains(result.Message, "IPv6 down") || strings.Contains(result.Message, "IPv6 n/a") {
		t.Fatalf("resolved IPv6 family that stalled until the monitor timeout must fail: %s %q", result.Status, result.Message)
	}
}

func TestSMTPDualStackLookupBudgetExhaustionStaysNeutral(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	previousResolver := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "udp4", socket.LocalAddr().String())
	}}
	defer func() { net.DefaultResolver = previousResolver }()

	result := SMTPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: "mail.test:25", TLSMode: TLSModeNone, Timeout: 100 * time.Millisecond,
	})
	if result.Status != StatusDown || !strings.Contains(result.Message, neutralReasonBudget) || strings.Count(result.Message, "n/a (check budget exhausted)") != 2 {
		t.Fatalf("lookup-only budget exhaustion must stay neutral: %s %q", result.Status, result.Message)
	}
}

// Go's family filter reports a missing family as *net.AddrError. That family is
// neutral, so a single-stack host is up rather than degraded.
func TestSMTPDualStackMissingFamilyFromAddrErrorIsUp(t *testing.T) {
	address := startPlainSMTPTestServer(t)
	withMailDial(t, func(_ context.Context, _ time.Duration, network, _ string) (net.Conn, error) {
		if network == "tcp6" {
			return nil, &net.AddrError{Err: "no suitable address found", Addr: "localhost"}
		}
		return net.Dial("tcp4", address)
	})

	result := SMTPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: "localhost:25", TLSMode: TLSModeNone, Timeout: 2 * time.Second,
	})
	if result.Status != StatusUp {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusUp, result.Message)
	}
	if !strings.Contains(result.Message, "IPv6 n/a (no address)") {
		t.Fatalf("message = %q, want the missing family noted as absent", result.Message)
	}
}

// An operational resolver failure of one family stays a failed family.
func TestIMAPDualStackOperationalResolutionFailureIsDegraded(t *testing.T) {
	address := startPlainIMAPTestServer(t)
	withMailDial(t, func(_ context.Context, _ time.Duration, network, _ string) (net.Conn, error) {
		if network == "tcp6" {
			return nil, &net.DNSError{Err: "server misbehaving", Name: "localhost"}
		}
		return net.Dial("tcp4", address)
	})

	result := IMAPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: "localhost:143", TLSMode: TLSModeNone, Timeout: 2 * time.Second,
	})
	if result.Status != StatusDegraded {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDegraded, result.Message)
	}
	if !strings.Contains(result.Message, "IPv6 down") {
		t.Fatalf("message = %q, want the failed family reported as down", result.Message)
	}
}

// The check budget ending the stalling family keeps the family that already
// succeeded up.
func TestSMTPDualStackCancelKeepsWorkingFamilyUp(t *testing.T) {
	address := startPlainSMTPTestServer(t)
	withMailDial(t, func(ctx context.Context, _ time.Duration, network, _ string) (net.Conn, error) {
		if network == "tcp6" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return net.Dial("tcp4", address)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	result := SMTPChecker{}.Check(ctx, Monitor{
		ID: 1, Target: "localhost:25", TLSMode: TLSModeNone, Timeout: 2 * time.Second,
	})
	if result.Status != StatusUp {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusUp, result.Message)
	}
	if !strings.Contains(result.Message, "IPv6 n/a (check budget exhausted)") {
		t.Fatalf("message = %q, want the cut family noted as n/a", result.Message)
	}
}

// Nothing up and nothing failed is down. Only a budget that cut both attempts
// may name the budget, and it is never called canceled or degraded.
func TestIMAPDualStackCancelWithoutWorkingFamilyIsDown(t *testing.T) {
	withMailDial(t, func(ctx context.Context, _ time.Duration, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	result := IMAPChecker{}.Check(ctx, Monitor{
		ID: 1, Target: "localhost:143", TLSMode: TLSModeNone, Timeout: 2 * time.Second,
	})
	if result.Status != StatusDown {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
	}
	if !strings.Contains(result.Message, "IMAP dual stack check budget exhausted") || !strings.Contains(result.Message, "IPv4 n/a (check budget exhausted)") {
		t.Fatalf("message = %q, want a budget message", result.Message)
	}
	if strings.Contains(result.Message, "canceled") || strings.Contains(result.Message, "degraded") {
		t.Fatalf("a cut check was reported as a family failure: %q", result.Message)
	}
}

// The all-neutral truth table of the mail aggregation: absence names the
// missing addresses, a budget that cut the attempts names the budget, and a
// failed family stays the reason even when the other family was cut.
func TestAggregateMailDualStackAllNeutralWording(t *testing.T) {
	t.Parallel()

	now := time.Now()
	absence := mailAttempt{family: TCPAddressFamilyIPv6, neutral: true, reason: neutralReasonNoAddress, result: Result{MonitorID: 1, Status: StatusUnknown, Message: neutralReasonNoAddress}}
	cut := mailAttempt{family: TCPAddressFamilyIPv4, neutral: true, reason: neutralReasonBudget, result: Result{MonitorID: 1, Status: StatusUnknown, Message: neutralReasonBudget}}
	failed := mailAttempt{family: TCPAddressFamilyIPv4, result: Result{MonitorID: 1, Status: StatusDown, Message: "smtp banner failed"}}
	tests := []struct {
		name          string
		v4, v6        mailAttempt
		want          Status
		wantIn        string
		wantNotInText []string
	}{
		{
			name: "no addresses at all", v4: absence, v6: absence, want: StatusDown,
			wantIn: "IMAP dual stack failed: no addresses found",
		},
		{
			name: "both cut by the budget", v4: cut, v6: cut, want: StatusDown,
			wantIn: "IMAP dual stack check budget exhausted",
		},
		{
			name: "failed family next to a cut one", v4: failed, v6: cut, want: StatusDown,
			wantIn:        "IMAP dual stack failed",
			wantNotInText: []string{"canceled", "dual stack check budget exhausted"},
		},
		{
			name: "failed family next to an absent one", v4: failed, v6: absence, want: StatusDown,
			wantIn:        "IMAP dual stack failed",
			wantNotInText: []string{"canceled", "no addresses found"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := aggregateMailDualStackResult(1, now.UTC(), now, "IMAP", tt.v4, tt.v6)
			if result.Status != tt.want || !strings.Contains(result.Message, tt.wantIn) {
				t.Fatalf("result = %s %q, want %s containing %q", result.Status, result.Message, tt.want, tt.wantIn)
			}
			for _, text := range tt.wantNotInText {
				if strings.Contains(result.Message, text) {
					t.Fatalf("message = %q, must not contain %q", result.Message, text)
				}
			}
		})
	}
}

// A failed family that still completed the TLS handshake carries its
// certificate expiry into the aggregate, so the earliest certificate of the
// check is never hidden by the healthy family.
func TestSMTPDualStackFailedFamilyKeepsEarliestCertificate(t *testing.T) {
	earlyCert, earlyNotAfter := mailTestCertificateExpiringIn(t, 20*24*time.Hour)
	lateCert, _ := mailTestCertificateExpiringIn(t, 40*24*time.Hour)

	early := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		serveMailTestSMTP(conn, mailTestSMTPOptions{
			implicitTLS: true,
			cert:        earlyCert,
			banner:      "554 go away\r\n",
		})
	})
	late := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		serveMailTestSMTP(conn, mailTestSMTPOptions{implicitTLS: true, cert: lateCert})
	})
	withMailDial(t, func(_ context.Context, _ time.Duration, network, _ string) (net.Conn, error) {
		if network == "tcp6" {
			return net.Dial("tcp4", late.address())
		}
		return net.Dial("tcp4", early.address())
	})

	result := SMTPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: "localhost:25", TLSMode: TLSModeTLSInsecure, Timeout: 2 * time.Second, CertWarningDays: 7,
	})
	if result.Status != StatusDegraded {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDegraded, result.Message)
	}
	if result.TLSNotAfter == nil || !result.TLSNotAfter.Equal(earlyNotAfter) {
		t.Fatalf("aggregate TLSNotAfter = %v, want the expiry of the failed family %s", result.TLSNotAfter, earlyNotAfter)
	}
	if !strings.Contains(result.Message, "IPv4 down") {
		t.Fatalf("message = %q, want the family that failed its banner reported as down", result.Message)
	}
}

func TestMailTargetUsesHostname(t *testing.T) {
	tests := []struct {
		name   string
		target string
		want   bool
	}{
		{name: "hostname", target: "localhost:25", want: true},
		{name: "hostname with trailing dot", target: "mail.example.com.:25", want: true},
		{name: "ipv4", target: "127.0.0.1:25", want: false},
		{name: "ipv6", target: "[::1]:25", want: false},
		{name: "scoped ipv6 is a literal", target: "[fe80::1%en0]:25", want: false},
		{name: "invalid", target: "localhost", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := mailTargetUsesHostname(tt.target); got != tt.want {
				t.Fatalf("mailTargetUsesHostname(%q) = %v, want %v", tt.target, got, tt.want)
			}
		})
	}
}
