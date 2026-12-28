package monitor

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func udpAggregationLookup(_ context.Context, _, _ string) ([]net.IP, error) {
	return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
}

func udpAggregationDNSResponse(query []byte) []byte {
	response := append([]byte(nil), query...)
	response[2] |= 0x80
	return response
}

func udpAggregationDial(listener *net.UDPConn) func(context.Context, string, string, time.Duration) (net.Conn, error) {
	return func(_ context.Context, _, _ string, _ time.Duration) (net.Conn, error) {
		return net.DialUDP("udp4", nil, listener.LocalAddr().(*net.UDPAddr))
	}
}

func TestUDPCheckDualStackAggregation(t *testing.T) {
	tests := []struct {
		name       string
		v4Up       bool
		v6Up       bool
		wantStatus Status
	}{
		{name: "both families up", v4Up: true, v6Up: true, wantStatus: StatusUp},
		{name: "one family failed", v4Up: true, wantStatus: StatusDegraded},
		{name: "both families failed", wantStatus: StatusDown},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var v4Server, v6Server *net.UDPConn
			if tc.v4Up {
				v4Server = listenUDP4(t)
				serveUDPPacket(v4Server, udpAggregationDNSResponse)
			}
			if tc.v6Up {
				v6Server = listenUDP4(t)
				serveUDPPacket(v6Server, udpAggregationDNSResponse)
			}
			checker := UDPChecker{
				lookupIP: udpAggregationLookup,
				dialContext: func(ctx context.Context, network, target string, timeout time.Duration) (net.Conn, error) {
					switch network {
					case "udp4":
						if v4Server == nil {
							return nil, errors.New("IPv4 dial failed")
						}
						return udpAggregationDial(v4Server)(ctx, network, target, timeout)
					case "udp6":
						if v6Server == nil {
							return nil, errors.New("IPv6 dial failed")
						}
						return udpAggregationDial(v6Server)(ctx, network, target, timeout)
					default:
						return nil, errors.New("unexpected network")
					}
				},
			}
			result := checker.Check(context.Background(), Monitor{ID: 1, Kind: KindUDP, Target: "dual.test:53", TLSMode: "dns_dual", Timeout: time.Second})
			if result.Status != tc.wantStatus {
				t.Fatalf("status = %s (%s), want %s", result.Status, result.Message, tc.wantStatus)
			}
		})
	}
}

func TestUDPCheckNoAAAAIsNeutralForPlainAndExplicitDualModes(t *testing.T) {
	for _, mode := range []TLSMode{"dns", "dns_dual"} {
		t.Run(string(mode), func(t *testing.T) {
			server := listenUDP4(t)
			serveUDPPacket(server, udpAggregationDNSResponse)
			checker := UDPChecker{
				lookupIP: func(_ context.Context, network, _ string) ([]net.IP, error) {
					if network == "ip6" {
						return nil, nil
					}
					return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
				},
				dialContext: func(ctx context.Context, network, target string, timeout time.Duration) (net.Conn, error) {
					if network != "udp4" {
						return nil, errors.New("IPv6 should not be dialed")
					}
					return udpAggregationDial(server)(ctx, network, target, timeout)
				},
			}
			result := checker.Check(context.Background(), Monitor{ID: 1, Kind: KindUDP, Target: "dual.test:53", TLSMode: mode, Timeout: time.Second})
			if result.Status != StatusUp || !strings.Contains(result.Message, "IPv6 n/a") {
				t.Fatalf("result = %s (%s), want up with a neutral IPv6 family", result.Status, result.Message)
			}
		})
	}
}

func TestUDPCheckDualStackAttemptsAreConcurrentAndUseWallLatency(t *testing.T) {
	v4Server := listenUDP4(t)
	v6Server := listenUDP4(t)
	serveUDPPacket(v4Server, func(query []byte) []byte {
		time.Sleep(120 * time.Millisecond)
		return udpAggregationDNSResponse(query)
	})
	serveUDPPacket(v6Server, udpAggregationDNSResponse)

	started := make(chan string, 2)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseAll()
	checker := UDPChecker{
		lookupIP: udpAggregationLookup,
		dialContext: func(_ context.Context, network, _ string, _ time.Duration) (net.Conn, error) {
			started <- network
			<-release
			if network == "udp4" {
				return net.DialUDP("udp4", nil, v4Server.LocalAddr().(*net.UDPAddr))
			}
			return net.DialUDP("udp4", nil, v6Server.LocalAddr().(*net.UDPAddr))
		},
	}
	done := make(chan Result, 1)
	go func() {
		done <- checker.Check(context.Background(), Monitor{ID: 1, Kind: KindUDP, Target: "dual.test:53", TLSMode: "dns_dual", Timeout: 5 * time.Second})
	}()

	for range 2 {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			releaseAll()
			t.Fatal("family attempts did not start concurrently")
		}
	}
	releaseAll()
	select {
	case result := <-done:
		if result.Status != StatusUp {
			t.Fatalf("status = %s (%s), want up", result.Status, result.Message)
		}
		if result.Latency < 120*time.Millisecond {
			t.Fatalf("aggregate latency = %s, want wall time including the slow family", result.Latency)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dual-stack check did not finish")
	}
}

func TestUDPScopedIPv6LiteralUsesOnlyIPv6(t *testing.T) {
	network, err := udpDialNetwork("fe80::1%eth0", TCPAddressFamilyDual)
	if err != nil || network != "udp6" {
		t.Fatalf("udpDialNetwork(scoped IPv6) = %q, %v; want udp6", network, err)
	}
	lookupCalled := false
	dialedNetwork := ""
	dialedTarget := ""
	checker := UDPChecker{
		lookupIP: func(_ context.Context, _, _ string) ([]net.IP, error) {
			lookupCalled = true
			return nil, errors.New("unexpected hostname lookup")
		},
		dialContext: func(_ context.Context, network, target string, _ time.Duration) (net.Conn, error) {
			dialedNetwork = network
			dialedTarget = target
			return nil, errors.New("stop after dial selection")
		},
	}
	result := checker.Check(context.Background(), Monitor{ID: 1, Kind: KindUDP, Target: "[fe80::1%eth0]:123", TLSMode: "ntp_dual", Timeout: time.Second})
	if result.Status != StatusDown {
		t.Fatalf("status = %s (%s), want the injected dial failure", result.Status, result.Message)
	}
	if lookupCalled {
		t.Fatal("scoped IPv6 literal was treated as a hostname")
	}
	if dialedNetwork != "udp6" || !strings.Contains(dialedTarget, "fe80::1%eth0") {
		t.Fatalf("dial = %q %q, want the scoped IPv6 target on udp6", dialedNetwork, dialedTarget)
	}
}

func TestUDPCheckRejectsInvalidModeBeforeDial(t *testing.T) {
	dialed := false
	checker := UDPChecker{dialContext: func(_ context.Context, _, _ string, _ time.Duration) (net.Conn, error) {
		dialed = true
		return nil, errors.New("unexpected dial")
	}}
	result := checker.Check(context.Background(), Monitor{ID: 1, Kind: KindUDP, Target: "127.0.0.1:53", TLSMode: "garbage", Timeout: time.Second})
	if result.Status != StatusDown || !strings.Contains(result.Message, "invalid udp mode") || dialed {
		t.Fatalf("result = %+v, dialed = %v; want a fail-closed mode error", result, dialed)
	}
}

func TestUDPCheckClampsTimeoutToParentDeadline(t *testing.T) {
	parent, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	budgetCh := make(chan time.Duration, 1)
	checker := UDPChecker{dialContext: func(ctx context.Context, _, _ string, timeout time.Duration) (net.Conn, error) {
		budgetCh <- timeout
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	startedAt := time.Now()
	result := checker.Check(parent, Monitor{ID: 1, Kind: KindUDP, Target: "127.0.0.1:53", TLSMode: "dns", Timeout: 5 * time.Second})
	if elapsed := time.Since(startedAt); elapsed > time.Second {
		t.Fatalf("check took %s despite the 80ms parent deadline", elapsed)
	}
	select {
	case budget := <-budgetCh:
		if budget <= 0 || budget > 100*time.Millisecond {
			t.Fatalf("dial budget = %s, want the clamped parent remainder", budget)
		}
	default:
		t.Fatal("dial was not called")
	}
	if result.Status != StatusDown || !strings.Contains(result.Message, "check budget exhausted") {
		t.Fatalf("result = %s (%s), want down with an exhausted budget", result.Status, result.Message)
	}
}

func TestUDPCheckDualStackTimeoutClassification(t *testing.T) {
	server := listenUDP4(t)
	checker := UDPChecker{
		lookupIP: udpAggregationLookup,
		dialContext: func(ctx context.Context, network, target string, timeout time.Duration) (net.Conn, error) {
			if network == "udp6" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return udpAggregationDial(server)(ctx, network, target, timeout)
		},
	}
	tests := []struct {
		name           string
		parentTimeout  time.Duration
		monitorTimeout time.Duration
		want           Status
		wantNeutral    bool
	}{
		{name: "caller deadline stays neutral", parentTimeout: 100 * time.Millisecond, monitorTimeout: 2 * time.Second, want: StatusUp, wantNeutral: true},
		{name: "monitor timeout after resolution fails", monitorTimeout: 100 * time.Millisecond, want: StatusDegraded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if tt.parentTimeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tt.parentTimeout)
				defer cancel()
			}
			serveUDPPacket(server, udpAggregationDNSResponse)
			result := checker.Check(ctx, Monitor{ID: 1, Kind: KindUDP, Target: "dual.test:53", TLSMode: "dns_dual", Timeout: tt.monitorTimeout})
			if result.Status != tt.want {
				t.Fatalf("result = %s (%s), want %s", result.Status, result.Message, tt.want)
			}
			if got := strings.Contains(result.Message, "IPv6 n/a"); got != tt.wantNeutral {
				t.Fatalf("IPv6 neutral=%v, want %v; message=%q", got, tt.wantNeutral, result.Message)
			}
		})
	}
}

func TestUDPCheckFamilyLookupContract(t *testing.T) {
	tests := []struct {
		name       string
		lookupErr  error
		empty      bool
		wantStatus Status
	}{
		{name: "AddrError absence is neutral", lookupErr: &net.AddrError{Err: "no suitable address found", Addr: "dual.test"}, wantStatus: StatusUp},
		{name: "DNS not-found absence is neutral", lookupErr: &net.DNSError{Err: "no such host", Name: "dual.test", IsNotFound: true}, wantStatus: StatusUp},
		{name: "empty family is neutral", empty: true, wantStatus: StatusUp},
		{name: "DNS timeout is operational failure", lookupErr: &net.DNSError{Err: "timeout", Name: "dual.test", IsTimeout: true, IsNotFound: true}, wantStatus: StatusDegraded},
		{name: "resolver refusal is operational failure", lookupErr: &net.DNSError{Err: "refused", Name: "dual.test", IsTemporary: true}, wantStatus: StatusDegraded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := listenUDP4(t)
			serveUDPPacket(server, udpAggregationDNSResponse)
			checker := UDPChecker{
				lookupIP: func(_ context.Context, network, _ string) ([]net.IP, error) {
					if network == "ip6" {
						if tt.empty {
							return nil, nil
						}
						return nil, tt.lookupErr
					}
					return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
				},
				dialContext: func(ctx context.Context, network, target string, timeout time.Duration) (net.Conn, error) {
					if network != "udp4" {
						return nil, errors.New("IPv6 must not be dialed")
					}
					return udpAggregationDial(server)(ctx, network, target, timeout)
				},
			}
			result := checker.Check(context.Background(), Monitor{ID: 1, Kind: KindUDP, Target: "dual.test:53", TLSMode: "dns_dual", Timeout: time.Second})
			if result.Status != tt.wantStatus {
				t.Fatalf("status=%s, want %s; message=%q", result.Status, tt.wantStatus, result.Message)
			}
			if tt.wantStatus == StatusUp && !strings.Contains(result.Message, "IPv6 n/a") {
				t.Fatalf("absent family must be neutral: %q", result.Message)
			}
		})
	}
}

func TestUDPAttemptTimeoutWithLiveParentIsDeterministicFailure(t *testing.T) {
	server := listenUDP4(t)
	checker := UDPChecker{dialContext: func(_ context.Context, _, _ string, _ time.Duration) (net.Conn, error) {
		return net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	}}
	target := server.LocalAddr().String()
	attempt := checker.checkTargetAttempt(context.Background(), context.Background(), Monitor{ID: 1, Timeout: 40 * time.Millisecond}, time.Now().UTC(), UDPProbeKindDNS, "udp4", target)
	if attempt.neutral || attempt.result.Status != StatusDown {
		t.Fatalf("own attempt timeout with live parent must be a failed family: %+v", attempt)
	}
	up := udpFamilyAttempt{result: Result{Status: StatusUp, Message: "ok"}}
	result := aggregateUDPDualStack(1, time.Now().UTC(), time.Now(), UDPProbeKindDNS, up, attempt)
	if result.Status != StatusDegraded {
		t.Fatalf("one up and one timed-out family must be degraded: %s %q", result.Status, result.Message)
	}
}

func TestUDPCheckAllContextCutsUseBudgetWording(t *testing.T) {
	for _, mode := range []TLSMode{"dns_dual", "ntp_dual", "wireguard_dual"} {
		t.Run(string(mode), func(t *testing.T) {
			v4Server := listenUDP4(t)
			v6Server := listenUDP4(t)
			checker := UDPChecker{
				lookupIP: udpAggregationLookup,
				dialContext: func(_ context.Context, network, _ string, _ time.Duration) (net.Conn, error) {
					server := v4Server
					if network == "udp6" {
						server = v6Server
					}
					return net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
				},
			}
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			result := checker.Check(ctx, Monitor{ID: 1, Kind: KindUDP, Target: "dual.test:53", TLSMode: mode, Timeout: 2 * time.Second})
			if result.Status != StatusDown || !strings.Contains(result.Message, "check budget exhausted") || strings.Contains(result.Message, " failed ") {
				t.Fatalf("all-cut result must be Down with budget wording: %s %q", result.Status, result.Message)
			}
			if !strings.Contains(result.Message, "IPv4 n/a (check budget exhausted)") || !strings.Contains(result.Message, "IPv6 n/a (check budget exhausted)") {
				t.Fatalf("all-cut families must be neutral: %q", result.Message)
			}
		})
	}
}

// A family-filtered dial fails with *net.AddrError from the dial itself, not
// from the lookup: that family is absent, not unreachable.
func TestUDPDialAddrErrorIsNeutralAbsence(t *testing.T) {
	server := listenUDP4(t)
	serveUDPPacket(server, udpAggregationDNSResponse)
	checker := UDPChecker{
		lookupIP: func(_ context.Context, _, _ string) ([]net.IP, error) {
			return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
		},
		dialContext: func(ctx context.Context, network, target string, timeout time.Duration) (net.Conn, error) {
			if network == "udp6" {
				return nil, &net.OpError{
					Op:  "dial",
					Net: network,
					Err: &net.AddrError{Err: "no suitable address found", Addr: "dual.test"},
				}
			}
			return udpAggregationDial(server)(ctx, network, target, timeout)
		},
	}
	result := checker.Check(context.Background(), Monitor{ID: 1, Kind: KindUDP, Target: "dual.test:53", TLSMode: "dns_dual", Timeout: time.Second})
	if result.Status != StatusUp {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusUp, result.Message)
	}
	if !strings.Contains(result.Message, "IPv6 n/a (no address)") {
		t.Fatalf("message = %q, want the family-filtered dial noted as absent", result.Message)
	}
}

// A real dial failure stays a failed family and is never reclassified as an
// absent one.
func TestUDPDialOperationalFailureStaysFailed(t *testing.T) {
	server := listenUDP4(t)
	serveUDPPacket(server, udpAggregationDNSResponse)
	checker := UDPChecker{
		lookupIP: func(_ context.Context, _, _ string) ([]net.IP, error) {
			return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
		},
		dialContext: func(ctx context.Context, network, target string, timeout time.Duration) (net.Conn, error) {
			if network == "udp6" {
				return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
			}
			return udpAggregationDial(server)(ctx, network, target, timeout)
		},
	}
	result := checker.Check(context.Background(), Monitor{ID: 1, Kind: KindUDP, Target: "dual.test:53", TLSMode: "dns_dual", Timeout: time.Second})
	if result.Status != StatusDegraded || !strings.Contains(result.Message, "IPv6 down") {
		t.Fatalf("result = %s %q, want the refused family reported as down", result.Status, result.Message)
	}
	if strings.Contains(result.Message, "n/a") {
		t.Fatalf("a failed dial was reported as an absent family: %q", result.Message)
	}
}

// Neither family present is Down with the missing addresses as the reason, not
// the budget wording and never a family failure of one family.
func TestUDPDualStackNoAddressesWording(t *testing.T) {
	for _, tc := range []struct {
		name        string
		dialAddrs   bool
		wantInText  string
		wantNotText string
	}{
		{name: "no addresses from the lookup", wantInText: "failed: no addresses found", wantNotText: "check budget exhausted"},
		{name: "no addresses from the dial", dialAddrs: true, wantInText: "failed: no addresses found", wantNotText: "check budget exhausted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checker := UDPChecker{
				lookupIP: func(_ context.Context, network, _ string) ([]net.IP, error) {
					if tc.dialAddrs {
						return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
					}
					return nil, &net.DNSError{Err: "no such host", Name: "dual.test", IsNotFound: true}
				},
				dialContext: func(_ context.Context, network, _ string, _ time.Duration) (net.Conn, error) {
					return nil, &net.OpError{
						Op:  "dial",
						Net: network,
						Err: &net.AddrError{Err: "no suitable address found", Addr: "dual.test"},
					}
				},
			}
			result := checker.Check(context.Background(), Monitor{ID: 1, Kind: KindUDP, Target: "dual.test:53", TLSMode: "dns_dual", Timeout: time.Second})
			if result.Status != StatusDown {
				t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
			}
			if !strings.Contains(result.Message, tc.wantInText) || strings.Contains(result.Message, tc.wantNotText) {
				t.Fatalf("message = %q, want %q without %q", result.Message, tc.wantInText, tc.wantNotText)
			}
			if !strings.Contains(result.Message, "IPv4 n/a (no address)") || !strings.Contains(result.Message, "IPv6 n/a (no address)") {
				t.Fatalf("absent families must be neutral: %q", result.Message)
			}
		})
	}
}

// A failed family next to a family the budget cut is reported as failed: only
// an all-neutral check may name the budget.
func TestUDPDualStackFailedFamilyNextToCutStaysFailed(t *testing.T) {
	up := udpFamilyAttempt{result: Result{Status: StatusUp, Message: "ok"}}
	cut := udpFamilyAttempt{result: Result{Status: StatusUnknown, Message: neutralReasonBudget}, neutral: true, reason: neutralReasonBudget}
	failed := udpFamilyAttempt{result: Result{Status: StatusDown, Message: "no UDP response"}}

	result := aggregateUDPDualStack(1, time.Now().UTC(), time.Now(), UDPProbeKindDNS, failed, cut)
	if result.Status != StatusDown {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
	}
	if !strings.Contains(result.Message, "UDP dns failed") || strings.Contains(result.Message, "failed: check budget") {
		t.Fatalf("message = %q, want the failed family as the reason", result.Message)
	}

	degraded := aggregateUDPDualStack(1, time.Now().UTC(), time.Now(), UDPProbeKindDNS, up, cut)
	if degraded.Status != StatusUp {
		t.Fatalf("one up and one cut family must be up: %s %q", degraded.Status, degraded.Message)
	}
}

// A wireguard UDP probe that answers but whose tunnel probe fails must never
// aggregate up: the tunnel is the AND partner of the UDP check.
func TestUDPWireGuardTunnelFailureNeverAggregatesUp(t *testing.T) {
	closed, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedPort := closed.Addr().(*net.TCPAddr).Port
	_ = closed.Close()

	server := listenUDP4(t)
	serveUDPPacket(server, func([]byte) []byte { return []byte{0x42} })
	checker := UDPChecker{dialContext: udpAggregationDial(server)}
	target := server.LocalAddr().String()
	tunnelProbe := net.JoinHostPort("127.0.0.1", strconv.Itoa(closedPort))

	result := checker.Check(context.Background(), Monitor{
		ID: 1, Kind: KindUDP, Target: target, TLSMode: "wireguard", Timeout: 2 * time.Second, ExpectedText: tunnelProbe,
	})
	if result.Status != StatusDegraded || !strings.Contains(result.Message, "tunnel probe failed") {
		t.Fatalf("single-family result = %s %q, want degraded by the failed tunnel", result.Status, result.Message)
	}

	tunnelFailed := udpFamilyAttempt{result: result}
	up := udpFamilyAttempt{result: Result{Status: StatusUp, Message: "generic UDP response received"}}
	for _, tc := range []struct {
		name     string
		v4, v6   udpFamilyAttempt
		wantStat Status
	}{
		{name: "one family without a working tunnel", v4: tunnelFailed, v6: up, wantStat: StatusDegraded},
		{name: "both families without a working tunnel", v4: tunnelFailed, v6: tunnelFailed, wantStat: StatusDegraded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			aggregate := aggregateUDPDualStack(1, time.Now().UTC(), time.Now(), UDPProbeKindWireGuard, tc.v4, tc.v6)
			if aggregate.Status != tc.wantStat {
				t.Fatalf("aggregate = %s %q, want %s (a failed tunnel must never be up)", aggregate.Status, aggregate.Message, tc.wantStat)
			}
		})
	}
}
