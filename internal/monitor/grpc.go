package monitor

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// GRPCChecker dials a gRPC endpoint and calls grpc.health.v1.Health/Check.
//
// Target: host:port
// TLSMode: none (plaintext), tls (verified), starttls/tls_insecure (TLS without verify)
// GRPCService: optional service name passed to Health/Check (empty = overall server health)
type GRPCChecker struct{}

func (c GRPCChecker) Check(ctx context.Context, item Monitor) (result Result) {
	startedAt := time.Now()
	defer func() {
		result.Latency = time.Since(startedAt)
	}()
	result = Result{
		MonitorID: item.ID,
		CheckedAt: startedAt.UTC(),
		Status:    StatusDown,
	}

	_, host, port, err := normalizeTCPTarget(item.Target)
	if err != nil {
		result.Message = fmt.Sprintf("invalid grpc target: %v", err)
		return result
	}
	dialTarget := canonicalTCPDialTarget(host, port)

	securityMode, verifyCertificate, family, ok := ParseTCPTLSMode(item.TLSMode)
	if !ok {
		result.Message = fmt.Sprintf("invalid grpc tls mode: %q", item.TLSMode)
		return result
	}
	item.Timeout = effectiveTCPTimeout(item.Timeout)
	checkCtx, cancel := context.WithTimeout(ctx, item.Timeout)
	defer cancel()
	dialer := newMonitorDialer(item.Timeout)
	network := "tcp"
	switch family {
	case TCPAddressFamilyIPv4:
		network = "tcp4"
	case TCPAddressFamilyIPv6:
		network = "tcp6"
	}

	opts := []grpc.DialOption{
		grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		}),
	}
	switch securityMode {
	case TLSModeNone:
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	case TLSModeTLS, TLSModeTLSInsecure, TLSModeSTARTTLS, TLSModeSTARTTLSInsecure:
		tlsCfg := &tls.Config{
			MinVersion:         tls.VersionTLS12,
			ServerName:         tcpTLSServerName(host),
			InsecureSkipVerify: !verifyCertificate,
		}
		opts = append(opts, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	default:
		result.Message = fmt.Sprintf("invalid grpc tls mode: %q", item.TLSMode)
		return result
	}

	clientTarget := (&url.URL{Scheme: "passthrough", Path: "/" + dialTarget}).String()
	conn, err := grpc.NewClient(clientTarget, opts...)
	if err != nil {
		result.Message = fmt.Sprintf("grpc client setup failed: %v", err)
		return result
	}
	defer conn.Close()

	client := healthpb.NewHealthClient(conn)
	service := strings.TrimSpace(item.GRPCService)
	req := &healthpb.HealthCheckRequest{Service: service}
	var p peer.Peer
	resp, err := client.Check(checkCtx, req, grpc.Peer(&p))
	result.Latency = time.Since(startedAt)
	var peerTLSState tls.ConnectionState
	hasPeerTLS := false
	if info, ok := p.AuthInfo.(credentials.TLSInfo); ok {
		peerTLSState = info.State
		hasPeerTLS = true
		applyTLSMetadata(&result, info.State)
	}
	if err != nil {
		switch status.Code(err) {
		case codes.Unimplemented:
			result.Message = "target does not implement grpc.health.v1.Health"
		case codes.NotFound:
			result.Message = fmt.Sprintf("service %q is not registered", service)
		default:
			result.Message = fmt.Sprintf("grpc health check failed: %v", err)
		}
		return result
	}
	if resp == nil {
		result.Message = "grpc health check returned empty response"
		return result
	}

	switch resp.GetStatus() {
	case healthpb.HealthCheckResponse_SERVING:
		result.Status = StatusUp
		if service == "" {
			result.Message = fmt.Sprintf("grpc health SERVING in %s", formatLatency(result.Latency))
		} else {
			result.Message = fmt.Sprintf("grpc health SERVING for %s in %s", service, formatLatency(result.Latency))
		}
	case healthpb.HealthCheckResponse_NOT_SERVING:
		result.Message = "grpc health NOT_SERVING"
	case healthpb.HealthCheckResponse_SERVICE_UNKNOWN:
		result.Message = "grpc health SERVICE_UNKNOWN"
	default:
		result.Message = fmt.Sprintf("grpc health status %s", resp.GetStatus().String())
	}
	if result.Status == StatusUp && hasPeerTLS {
		result.Status, result.Message = finalizeTLSResult(&result, result.Message, item.EffectiveCertWarningDays())
	}
	if hasPeerTLS && !verifyCertificate {
		result.Message = appendInsecureTLSNote(result.Message, peerTLSState)
	}
	return result
}
