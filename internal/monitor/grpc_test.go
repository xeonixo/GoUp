package monitor

import (
	"context"
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

func startTestGRPCHealthServer(t *testing.T, status healthpb.HealthCheckResponse_ServingStatus, service string) (addr string, stop func()) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	hs := health.NewServer()
	hs.SetServingStatus("", status)
	if service != "" {
		hs.SetServingStatus(service, status)
	}
	healthpb.RegisterHealthServer(srv, hs)
	go func() { _ = srv.Serve(lis) }()
	return lis.Addr().String(), func() {
		srv.Stop()
		_ = lis.Close()
	}
}

func TestGRPCCheckerServing(t *testing.T) {
	addr, stop := startTestGRPCHealthServer(t, healthpb.HealthCheckResponse_SERVING, "api")
	defer stop()

	ok := (GRPCChecker{}).Check(context.Background(), Monitor{
		ID:          1,
		Kind:        KindGRPC,
		Target:      addr,
		Timeout:     2 * time.Second,
		TLSMode:     TLSModeNone,
		GRPCService: "api",
	})
	if ok.Status != StatusUp {
		t.Fatalf("expected up, got %s %q", ok.Status, ok.Message)
	}

	unknown := (GRPCChecker{}).Check(context.Background(), Monitor{
		Kind: KindGRPC, Target: addr, Timeout: 2 * time.Second, TLSMode: TLSModeNone, GRPCService: "other",
	})
	if unknown.Status != StatusDown {
		t.Fatalf("expected down for unknown service, got %s %q", unknown.Status, unknown.Message)
	}
	if !strings.Contains(unknown.Message, `service "other" is not registered`) {
		t.Fatalf("expected clear unknown-service error, got %q", unknown.Message)
	}
}

func TestGRPCCheckerNotServingAndBadTarget(t *testing.T) {
	addr, stop := startTestGRPCHealthServer(t, healthpb.HealthCheckResponse_NOT_SERVING, "")
	defer stop()

	down := (GRPCChecker{}).Check(context.Background(), Monitor{
		Kind: KindGRPC, Target: addr, Timeout: 2 * time.Second, TLSMode: TLSModeNone,
	})
	if down.Status != StatusDown || !strings.Contains(down.Message, "NOT_SERVING") {
		t.Fatalf("expected NOT_SERVING, got %s %q", down.Status, down.Message)
	}

	bad := (GRPCChecker{}).Check(context.Background(), Monitor{
		Kind: KindGRPC, Target: "not-a-host-port", Timeout: time.Second, TLSMode: TLSModeNone,
	})
	if bad.Status != StatusDown || !strings.Contains(bad.Message, "invalid grpc target") {
		t.Fatalf("expected invalid target, got %s %q", bad.Status, bad.Message)
	}
	if bad.Latency <= 0 {
		t.Fatal("invalid target returned zero latency")
	}
}

func TestGRPCCheckerRejectsInvalidMode(t *testing.T) {
	t.Parallel()

	result := (GRPCChecker{}).Check(t.Context(), Monitor{Target: "127.0.0.1:50051", TLSMode: "garbage", Timeout: time.Second})
	if result.Status != StatusDown || !strings.Contains(result.Message, `invalid grpc tls mode: "garbage"`) {
		t.Fatalf("invalid mode result = %s %q", result.Status, result.Message)
	}
	if result.Latency <= 0 {
		t.Fatal("invalid mode returned zero latency")
	}
}

func TestGRPCCheckerHonorsAddressFamily(t *testing.T) {
	addr, stop := startTestGRPCHealthServer(t, healthpb.HealthCheckResponse_SERVING, "")
	defer stop()

	ipv4 := (GRPCChecker{}).Check(t.Context(), Monitor{Target: addr, TLSMode: "none_ipv4", Timeout: 2 * time.Second})
	if ipv4.Status != StatusUp {
		t.Fatalf("IPv4 result = %s %q", ipv4.Status, ipv4.Message)
	}
	ipv6 := (GRPCChecker{}).Check(t.Context(), Monitor{Target: addr, TLSMode: "none_ipv6", Timeout: 250 * time.Millisecond})
	if ipv6.Status != StatusDown {
		t.Fatalf("IPv6-only check unexpectedly used IPv4: %s %q", ipv6.Status, ipv6.Message)
	}
}

func TestGRPCCheckerUnimplementedHealthService(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	go func() { _ = server.Serve(listener) }()
	defer func() {
		server.Stop()
		_ = listener.Close()
	}()

	result := (GRPCChecker{}).Check(t.Context(), Monitor{Target: listener.Addr().String(), TLSMode: TLSModeNone, Timeout: 2 * time.Second})
	if result.Status != StatusDown || result.Message != "target does not implement grpc.health.v1.Health" {
		t.Fatalf("unimplemented health result = %s %q", result.Status, result.Message)
	}
}

func TestGRPCCheckerHasOwnDeadline(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	connCh := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			connCh <- conn
		}
	}()
	defer func() {
		_ = listener.Close()
		select {
		case conn := <-connCh:
			_ = conn.Close()
		case <-time.After(time.Second):
		}
	}()

	startedAt := time.Now()
	result := (GRPCChecker{}).Check(context.Background(), Monitor{Target: listener.Addr().String(), TLSMode: TLSModeNone, Timeout: 100 * time.Millisecond})
	if result.Status != StatusDown {
		t.Fatalf("silent server result = %s %q", result.Status, result.Message)
	}
	if elapsed := time.Since(startedAt); elapsed > 2*time.Second {
		t.Fatalf("check ignored its own deadline: %s", elapsed)
	}
	if result.Latency < 100*time.Millisecond {
		t.Fatalf("deadline result latency = %s", result.Latency)
	}
}

func TestGRPCCheckerTLSMetadataAndVerification(t *testing.T) {
	addr, stop := startSecureHealthServer(t)
	defer stop()

	insecure := (GRPCChecker{}).Check(t.Context(), Monitor{Target: addr, TLSMode: TLSModeTLSInsecure, Timeout: 2 * time.Second, CertWarningDays: 60})
	if insecure.Status != StatusDegraded {
		t.Fatalf("insecure TLS result = %s %q", insecure.Status, insecure.Message)
	}
	for _, text := range []string{"certificate expires", "self-signed cert", "certificate not verified"} {
		if !strings.Contains(insecure.Message, text) {
			t.Errorf("TLS message %q does not contain %q", insecure.Message, text)
		}
	}
	if insecure.TLSNotAfter == nil || insecure.TLSDaysRemaining == nil {
		t.Fatalf("peer TLS metadata was not recorded: %#v", insecure)
	}

	verified := (GRPCChecker{}).Check(t.Context(), Monitor{Target: addr, TLSMode: TLSModeTLS, Timeout: 2 * time.Second})
	if verified.Status != StatusDown || !strings.Contains(verified.Message, "grpc health check failed") {
		t.Fatalf("verified self-signed result = %s %q", verified.Status, verified.Message)
	}
}

func startSecureHealthServer(t *testing.T) (string, func()) {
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
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS12,
	})))
	healthServer := health.NewServer()
	healthServer.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(server, healthServer)
	go func() { _ = server.Serve(listener) }()
	return listener.Addr().String(), func() {
		server.Stop()
		_ = listener.Close()
	}
}
