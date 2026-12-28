package monitor

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestTCPTLSModeParseComposeRoundTrip(t *testing.T) {
	t.Parallel()

	modes := []struct {
		mode   TLSMode
		verify bool
	}{
		{TLSModeNone, false},
		{TLSModeTLS, true},
		{TLSModeTLSInsecure, false},
		{TLSModeSTARTTLS, false},
		{TLSModeSTARTTLSInsecure, false},
	}
	families := []TCPAddressFamily{TCPAddressFamilyDual, TCPAddressFamilyIPv4, TCPAddressFamilyIPv6}
	for _, mode := range modes {
		for _, family := range families {
			raw := ComposeTCPTLSMode(mode.mode, mode.verify, family)
			securityMode, verify, parsedFamily, ok := ParseTCPTLSMode(raw)
			if !ok {
				t.Fatalf("ParseTCPTLSMode(%q) rejected a composed mode", raw)
			}
			if securityMode != mode.mode || verify != mode.verify || parsedFamily != family {
				t.Errorf("ParseTCPTLSMode(%q) = (%q, %v, %q), want (%q, %v, %q)", raw, securityMode, verify, parsedFamily, mode.mode, mode.verify, family)
			}
			if normalized := NormalizeTCPTLSSecurityMode(raw); normalized != mode.mode {
				t.Errorf("NormalizeTCPTLSSecurityMode(%q) = %q, want %q", raw, normalized, mode.mode)
			}
			if composed := ComposeTCPTLSMode(securityMode, verify, parsedFamily); composed != raw {
				t.Errorf("round trip for %q produced %q", raw, composed)
			}
		}
	}

	if got := ComposeTCPTLSMode(TLSModeTLS, false, TCPAddressFamilyIPv4); got != TLSMode("tls_insecure_ipv4") {
		t.Fatalf("insecure composition = %q", got)
	}
	if !IsValidTCPTLSMode("") || !IsValidTCPTLSMode(" TLS_IPV6 ") {
		t.Fatal("empty and case-insensitive canonical modes should be valid")
	}
	for _, raw := range []TLSMode{"tlss", "tls_ipv5", "tls_insecure_ipv4_extra", "garbage"} {
		if IsValidTCPTLSMode(raw) {
			t.Errorf("IsValidTCPTLSMode(%q) = true", raw)
		}
		if _, _, _, ok := ParseTCPTLSMode(raw); ok {
			t.Errorf("ParseTCPTLSMode(%q) accepted an unknown mode", raw)
		}
	}
}

func TestTCPCheckerRejectsInvalidModeAndTarget(t *testing.T) {
	t.Parallel()

	invalidMode := (TCPChecker{}).Check(t.Context(), Monitor{Target: "127.0.0.1:443", TLSMode: "tlss", Timeout: time.Second})
	if invalidMode.Status != StatusDown || !strings.Contains(invalidMode.Message, `invalid tcp tls mode: "tlss"`) {
		t.Fatalf("invalid mode result = %s %q", invalidMode.Status, invalidMode.Message)
	}
	if invalidMode.Latency <= 0 {
		t.Fatal("invalid mode returned zero latency")
	}

	for _, target := range []string{"example.com", "example.com:", ":443", "example.com:http", "example.com:0", "example.com:65536", "example.com:-1"} {
		result := (TCPChecker{}).Check(t.Context(), Monitor{Target: target, TLSMode: TLSModeNone, Timeout: time.Second})
		if result.Status != StatusDown || !strings.Contains(result.Message, "invalid tcp target") {
			t.Errorf("target %q result = %s %q", target, result.Status, result.Message)
		}
		if result.Latency <= 0 {
			t.Errorf("target %q returned zero latency", target)
		}
	}

	target, host, port, err := normalizeTCPTarget("  example.com:080  ")
	if err != nil || target != "example.com:80" || host != "example.com" || port != "80" {
		t.Fatalf("normalized target = %q, %q, %q, %v", target, host, port, err)
	}
}

func TestTCPDualStackAggregation(t *testing.T) {
	t.Parallel()

	up := Result{Status: StatusUp, Latency: time.Millisecond, Message: "ok"}
	degraded := Result{Status: StatusDegraded, Latency: time.Millisecond, Message: "certificate expires"}
	down := Result{Status: StatusDown, Latency: time.Millisecond, Message: "failed"}
	neutral := Result{Status: StatusUnknown, Message: "n/a"}
	tests := []struct {
		name       string
		v4         Result
		v6         Result
		want       Status
		wantInText string
	}{
		{"both up", up, up, StatusUp, "TCP dual stack ok"},
		{"v4 up and v6 failed", up, down, StatusDegraded, "TCP dual stack degraded"},
		{"v4 only because no AAAA", up, neutral, StatusUp, "IPv6 n/a"},
		{"v6 only because no A", neutral, up, StatusUp, "IPv4 n/a"},
		{"both down", down, down, StatusDown, "TCP dual stack failed"},
		{"none available", neutral, neutral, StatusDown, "TCP dual stack failed: no addresses found"},
		{"warning with neutral family", degraded, neutral, StatusDegraded, "certificate expires"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := aggregateTCPDualStack(time.Now().Add(-25*time.Millisecond), time.Now().UTC(), 1, tt.v4, tt.v6)
			if result.Status != tt.want || !strings.Contains(result.Message, tt.wantInText) {
				t.Fatalf("result = %s %q, want %s containing %q", result.Status, result.Message, tt.want, tt.wantInText)
			}
			if result.Latency < 25*time.Millisecond {
				t.Fatalf("aggregate latency = %s, want wall time", result.Latency)
			}
		})
	}
}

func TestTCPDualStackUsesEarliestCertificate(t *testing.T) {
	t.Parallel()

	later := time.Now().Add(72 * time.Hour).UTC()
	earlier := time.Now().Add(24 * time.Hour).UTC()
	laterDays, earlierDays := 3, 1
	v4 := Result{Status: StatusUp, TLSNotAfter: &later, TLSDaysRemaining: &laterDays}
	v6 := Result{Status: StatusUp, TLSNotAfter: &earlier, TLSDaysRemaining: &earlierDays}
	result := aggregateTCPDualStack(time.Now(), time.Now().UTC(), 1, v4, v6)
	if result.TLSNotAfter == nil || !result.TLSNotAfter.Equal(earlier) || result.TLSDaysRemaining == nil || *result.TLSDaysRemaining != earlierDays {
		t.Fatalf("aggregate TLS metadata did not use earliest certificate: %#v", result)
	}
}

func TestTCPCheckerCancellationIsNotFamilyFailure(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result := (TCPChecker{}).Check(ctx, Monitor{Target: "localhost:443", TLSMode: TLSModeNone, Timeout: time.Second})
	if result.Status != StatusDown || !strings.Contains(result.Message, "TCP dual stack check budget exhausted") || !strings.Contains(result.Message, "check budget exhausted") {
		t.Fatalf("cancellation result = %s %q", result.Status, result.Message)
	}
	if strings.Contains(result.Message, "canceled") || strings.Contains(result.Message, "degraded") {
		t.Fatalf("cancellation must not be reported as a family failure: %q", result.Message)
	}
}

func TestTCPFamilyUnavailable(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "empty address list", err: nil, want: true},
		{name: "family has no record", err: &net.DNSError{Err: "no such host", IsNotFound: true}, want: true},
		{name: "resolver family filter", err: &net.AddrError{Err: "no suitable address found", Addr: "example.test"}, want: true},
		{name: "wrapped resolver family filter", err: &net.OpError{Op: "dial", Net: "tcp6", Err: &net.AddrError{Err: "no suitable address found", Addr: "example.test"}}, want: true},
		{name: "unknown network", err: net.UnknownNetworkError("ip9"), want: true},
		{name: "address family not supported", err: &net.OpError{Op: "dial", Net: "tcp6", Err: syscall.EAFNOSUPPORT}, want: true},
		{name: "servfail", err: &net.DNSError{Err: "server misbehaving", Name: "example.test"}, want: false},
		{name: "resolver timeout", err: &net.DNSError{Err: "timeout", Name: "example.test", IsTimeout: true}, want: false},
		{name: "not found timeout", err: &net.DNSError{Err: "timeout", IsNotFound: true, IsTimeout: true}, want: false},
		{name: "connection refused", err: &net.OpError{Op: "dial", Net: "tcp4", Err: syscall.ECONNREFUSED}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tcpFamilyUnavailable(tt.err); got != tt.want {
				t.Fatalf("tcpFamilyUnavailable(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

// A single-stack host whose other family the resolver filters out reports
// *net.AddrError, not a DNS not-found error. That family is neutral, so the
// monitor is up rather than degraded.
func TestTCPDualStackMissingFamilyFromAddrErrorIsUp(t *testing.T) {
	target := startPlainTCPAcceptLoop(t)
	checker := TCPChecker{lookupIP: func(_ context.Context, network, _ string) ([]net.IP, error) {
		switch network {
		case "ip4":
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		case "ip6":
			return nil, &net.AddrError{Err: "no suitable address found", Addr: "localhost"}
		}
		return nil, nil
	}}

	result := checker.Check(t.Context(), Monitor{ID: 1, Target: target, TLSMode: TLSModeNone, Timeout: 2 * time.Second})
	if result.Status != StatusUp {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusUp, result.Message)
	}
	if !strings.Contains(result.Message, "IPv6 n/a (no address)") {
		t.Fatalf("message = %q, want the missing family noted as absent", result.Message)
	}
}

// A real resolver failure of one family is a failed family, not an absent one.
func TestTCPDualStackOperationalResolutionFailureIsDegraded(t *testing.T) {
	target := startPlainTCPAcceptLoop(t)
	checker := TCPChecker{lookupIP: func(_ context.Context, network, _ string) ([]net.IP, error) {
		switch network {
		case "ip4":
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		case "ip6":
			return nil, &net.DNSError{Err: "server misbehaving", Name: "localhost"}
		}
		return nil, nil
	}}

	result := checker.Check(t.Context(), Monitor{ID: 1, Target: target, TLSMode: TLSModeNone, Timeout: 2 * time.Second})
	if result.Status != StatusDegraded {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDegraded, result.Message)
	}
	if !strings.Contains(result.Message, "IPv6 down") {
		t.Fatalf("message = %q, want the failed family reported as down", result.Message)
	}
}

// A check budget that ends the stalling family does not undo the family that
// already succeeded.
func TestTCPDualStackCancelKeepsWorkingFamilyUp(t *testing.T) {
	target := startPlainTCPAcceptLoop(t)
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	checker := TCPChecker{lookupIP: func(ctx context.Context, network, _ string) ([]net.IP, error) {
		if network == "ip4" {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}}

	result := checker.Check(ctx, Monitor{ID: 1, Target: target, TLSMode: TLSModeNone, Timeout: 2 * time.Second})
	if result.Status != StatusUp {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusUp, result.Message)
	}
	if !strings.Contains(result.Message, "IPv6 n/a (check budget exhausted)") {
		t.Fatalf("message = %q, want the cut family noted as n/a", result.Message)
	}
}

func TestTCPDualStackOwnTimeoutAfterResolutionIsDegraded(t *testing.T) {
	target := startPlainTCPAcceptLoop(t)
	checker := TCPChecker{
		lookupIP: func(_ context.Context, network, _ string) ([]net.IP, error) {
			if network == "ip4" {
				return []net.IP{net.ParseIP("127.0.0.1")}, nil
			}
			return []net.IP{net.ParseIP("::1")}, nil
		},
		dialContext: func(ctx context.Context, network, _ string, _ time.Duration) (net.Conn, error) {
			if network == "tcp6" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			var dialer net.Dialer
			return dialer.DialContext(ctx, "tcp4", target)
		},
	}
	result := checker.Check(context.Background(), Monitor{ID: 1, Target: target, TLSMode: TLSModeNone, Timeout: 100 * time.Millisecond})
	if result.Status != StatusDegraded || strings.Contains(result.Message, "IPv6 n/a") {
		t.Fatalf("resolved family that used the monitor timeout must fail: %s %q", result.Status, result.Message)
	}
}

// Nothing up and nothing failed is down. Only a budget that cut the attempt may
// name the budget; it is never a family failure.
func TestTCPDualStackCancelWithoutWorkingFamilyIsDown(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	checker := TCPChecker{lookupIP: func(ctx context.Context, _ string, _ string) ([]net.IP, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}

	result := checker.Check(ctx, Monitor{ID: 1, Target: "localhost:9", TLSMode: TLSModeNone, Timeout: 2 * time.Second})
	if result.Status != StatusDown {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
	}
	if !strings.Contains(result.Message, "TCP dual stack check budget exhausted") || !strings.Contains(result.Message, "IPv4 n/a (check budget exhausted)") {
		t.Fatalf("message = %q, want a budget message", result.Message)
	}
	if strings.Contains(result.Message, "canceled") || strings.Contains(result.Message, "degraded") {
		t.Fatalf("a cut check was reported as a family failure: %q", result.Message)
	}
}

// The all-neutral truth table: a pure lack of addresses names the missing
// addresses, a budget that cut both attempts names the budget, and a failed
// family is always reported as the failure even when the other family was cut.
func TestTCPDualStackAllNeutralWording(t *testing.T) {
	t.Parallel()

	absence := Result{Status: StatusUnknown, Message: neutralReasonNoAddress}
	cut := Result{Status: StatusUnknown, Message: neutralReasonBudget}
	down := Result{Status: StatusDown, Message: "tcp connect failed: connection refused"}
	tests := []struct {
		name      string
		v4        Result
		v6        Result
		want      Status
		wantIn    string
		wantNotIn []string
	}{
		{
			name: "no addresses at all", v4: absence, v6: absence, want: StatusDown,
			wantIn: "TCP dual stack failed: no addresses found",
		},
		{
			name: "both cut by the budget", v4: cut, v6: cut, want: StatusDown,
			wantIn: "TCP dual stack check budget exhausted",
		},
		{
			name: "failed family next to a cut one", v4: down, v6: cut, want: StatusDown,
			wantIn:    "TCP dual stack failed",
			wantNotIn: []string{"canceled", "dual stack check budget exhausted"},
		},
		{
			name: "failed family next to an absent one", v4: down, v6: absence, want: StatusDown,
			wantIn:    "TCP dual stack failed",
			wantNotIn: []string{"canceled", "no addresses found"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := aggregateTCPDualStack(time.Now(), time.Now().UTC(), 1, tt.v4, tt.v6)
			if result.Status != tt.want || !strings.Contains(result.Message, tt.wantIn) {
				t.Fatalf("result = %s %q, want %s containing %q", result.Status, result.Message, tt.want, tt.wantIn)
			}
			for _, text := range tt.wantNotIn {
				if strings.Contains(result.Message, text) {
					t.Fatalf("message = %q, must not contain %q", result.Message, text)
				}
			}
		})
	}
}

// A family-filtered dial fails with *net.AddrError from the dial itself, not
// from the lookup: that family is absent, not unreachable, on the plain and the
// TLS path alike.
func TestTCPDialAddrErrorIsNeutralAbsence(t *testing.T) {
	t.Parallel()

	target := startPlainTCPAcceptLoop(t)
	tlsAddress, stop := startTestTCPTLSServer(t)
	defer stop()
	tlsTarget := target
	if _, port, err := net.SplitHostPort(tlsAddress); err == nil {
		tlsTarget = net.JoinHostPort("localhost", port)
	}
	for _, tc := range []struct {
		mode   TLSMode
		target string
	}{
		{TLSModeNone, target},
		{TLSModeTLSInsecure, tlsTarget},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			checker := TCPChecker{
				lookupIP: func(_ context.Context, _, _ string) ([]net.IP, error) {
					return []net.IP{net.ParseIP("127.0.0.1")}, nil
				},
				dialContext: func(_ context.Context, network, target string, _ time.Duration) (net.Conn, error) {
					if network == "tcp6" {
						return nil, &net.OpError{
							Op:  "dial",
							Net: network,
							Err: &net.AddrError{Err: "no suitable address found", Addr: "localhost"},
						}
					}
					return net.Dial(network, target)
				},
			}
			result := checker.Check(t.Context(), Monitor{ID: 1, Target: tc.target, TLSMode: tc.mode, Timeout: 2 * time.Second})
			if result.Status != StatusUp {
				t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusUp, result.Message)
			}
			if !strings.Contains(result.Message, "IPv6 n/a (no address)") {
				t.Fatalf("message = %q, want the family-filtered dial noted as absent", result.Message)
			}
		})
	}
}

// A dial error that is a real connectivity failure stays a failed family; it
// must not be reclassified as an absent one.
func TestTCPDialOperationalFailureStaysFailed(t *testing.T) {
	t.Parallel()

	checker := TCPChecker{
		lookupIP: func(_ context.Context, _, _ string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		},
		dialContext: func(_ context.Context, network, _ string, _ time.Duration) (net.Conn, error) {
			return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
		},
	}
	result := checker.Check(t.Context(), Monitor{ID: 1, Target: "localhost:9", TLSMode: TLSModeNone, Timeout: 2 * time.Second})
	if result.Status != StatusDown || !strings.Contains(result.Message, "TCP dual stack failed · ") {
		t.Fatalf("result = %s %q, want both families reported as failed", result.Status, result.Message)
	}
	if strings.Contains(result.Message, "no addresses found") || strings.Contains(result.Message, "n/a") {
		t.Fatalf("a refused connection was reported as an absent family: %q", result.Message)
	}
}

// A single-family check never reports the neutral absence of the dual-stack
// aggregation: a family-filtered dial is that check's own failure.
func TestTCPSingleFamilyDialAbsenceIsDown(t *testing.T) {
	t.Parallel()

	checker := TCPChecker{dialContext: func(_ context.Context, network, _ string, _ time.Duration) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: network, Err: &net.AddrError{Err: "no suitable address found"}}
	}}
	result := checker.Check(t.Context(), Monitor{ID: 1, Target: "example.test:9", TLSMode: "none_ipv4", Timeout: time.Second})
	if result.Status != StatusDown || !strings.Contains(result.Message, "no address for the selected family") {
		t.Fatalf("single-family result = %s %q", result.Status, result.Message)
	}
}

func TestTCPDualStackUsesEarliestCertificateFromFailedAttempt(t *testing.T) {
	t.Parallel()

	later := time.Now().Add(72 * time.Hour).UTC()
	earlier := time.Now().Add(-time.Hour).UTC()
	v4 := Result{Status: StatusUp, TLSNotAfter: &later}
	v6 := Result{Status: StatusDown, TLSNotAfter: &earlier}
	result := aggregateTCPDualStack(time.Now(), time.Now().UTC(), 1, v4, v6)
	if result.Status != StatusDegraded {
		t.Fatalf("status = %q, want %q", result.Status, StatusDegraded)
	}
	if result.TLSNotAfter == nil || !result.TLSNotAfter.Equal(earlier) {
		t.Fatalf("aggregate TLS metadata = %v, want the earliest expiry of the failed attempt", result.TLSNotAfter)
	}
}

func startPlainTCPAcceptLoop(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	return net.JoinHostPort("localhost", strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))
}

func TestTCPLiteralAndScopedIPv6Family(t *testing.T) {
	t.Parallel()

	family, literal := tcpLiteralFamily("fe80::1%lo0")
	if !literal || family != TCPAddressFamilyIPv6 {
		t.Fatalf("scoped literal family = %q, %v", family, literal)
	}
	network, err := tcpDialNetwork("[fe80::1%lo0]:443", TCPAddressFamilyDual)
	if err != nil || network != "tcp6" {
		t.Fatalf("scoped literal network = %q, %v", network, err)
	}
	if got := canonicalTCPDialTarget("fe80::1%lo0", "443"); got != "[fe80::1%lo0]:443" {
		t.Fatalf("scoped dial target = %q", got)
	}
	if got := tcpTLSServerName("fe80::1%lo0"); got != "fe80::1" {
		t.Fatalf("scoped TLS server name = %q", got)
	}
	if family, literal := tcpLiteralFamily("::ffff:127.0.0.1"); !literal || family != TCPAddressFamilyIPv4 {
		t.Fatalf("mapped literal family = %q, %v", family, literal)
	}
	if got := canonicalTCPDialTarget("::ffff:127.0.0.1", "443"); got != "127.0.0.1:443" {
		t.Fatalf("mapped dial target = %q", got)
	}

	result := (TCPChecker{}).Check(t.Context(), Monitor{Target: "[fe80::1%lo0]:443", TLSMode: "none_ipv4", Timeout: 50 * time.Millisecond})
	if result.Status != StatusDown || !strings.Contains(result.Message, "invalid tcp target") || strings.Contains(result.Message, "dual stack") {
		t.Fatalf("scoped literal entered wrong path: %s %q", result.Status, result.Message)
	}
}

func TestTCPCheckerLiteralIPv6(t *testing.T) {
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer listener.Close()
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			_ = conn.Close()
		}
	}()

	result := (TCPChecker{}).Check(t.Context(), Monitor{Target: listener.Addr().String(), TLSMode: TLSModeNone, Timeout: 2 * time.Second})
	if result.Status != StatusUp || strings.Contains(result.Message, "dual stack") {
		t.Fatalf("literal IPv6 result = %s %q", result.Status, result.Message)
	}
}

func TestTCPCheckerVerifiedAndInsecureTLS(t *testing.T) {
	address, stop := startTestTCPTLSServer(t)
	defer stop()

	verified := (TCPChecker{}).Check(t.Context(), Monitor{Target: address, TLSMode: TLSModeTLS, Timeout: 2 * time.Second})
	if verified.Status != StatusDown || !strings.Contains(verified.Message, "tcp tls handshake failed") {
		t.Fatalf("verified self-signed result = %s %q", verified.Status, verified.Message)
	}

	for _, mode := range []TLSMode{TLSModeTLSInsecure, TLSModeSTARTTLS, TLSModeSTARTTLSInsecure} {
		result := (TCPChecker{}).Check(t.Context(), Monitor{Target: address, TLSMode: mode, Timeout: 2 * time.Second, CertWarningDays: 60})
		if result.Status != StatusDegraded {
			t.Errorf("mode %q result = %s %q, want certificate warning", mode, result.Status, result.Message)
		}
		for _, text := range []string{"certificate expires", "self-signed cert", "certificate not verified"} {
			if !strings.Contains(result.Message, text) {
				t.Errorf("mode %q message %q does not contain %q", mode, result.Message, text)
			}
		}
		if result.TLSNotAfter == nil || result.TLSDaysRemaining == nil {
			t.Errorf("mode %q omitted TLS metadata: %#v", mode, result)
		}
	}
}

func startTestTCPTLSServer(t *testing.T) (string, func()) {
	t.Helper()
	certPEM, keyPEM := mustTCPTestCertificate(t)
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsListener := tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
	go func() {
		for {
			conn, acceptErr := tlsListener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				if tlsConn, ok := conn.(*tls.Conn); ok {
					_ = tlsConn.Handshake()
				}
			}()
		}
	}()
	return listener.Addr().String(), func() { _ = tlsListener.Close() }
}

func mustTCPTestCertificate(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(30 * 24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}
