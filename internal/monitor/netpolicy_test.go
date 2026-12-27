package monitor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPSCheckerBlocksMetadataAddress(t *testing.T) {
	dialer := newMonitorDialer(time.Second)
	if _, err := dialer.DialContext(context.Background(), "tcp", "169.254.169.254:80"); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("metadata dial must be blocked, got %v", err)
	}
}

func TestMonitorDialerPrivatePolicy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	// Default: private/loopback targets are reachable.
	conn, err := newMonitorDialer(time.Second).DialContext(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatalf("loopback must be reachable by default: %v", err)
	}
	conn.Close()

	SetAllowPrivateTargets(false)
	defer SetAllowPrivateTargets(true)
	if _, err := newMonitorDialer(time.Second).DialContext(context.Background(), "tcp", addr); err == nil {
		t.Fatalf("loopback must be blocked when GOUP_MONITOR_ALLOW_PRIVATE=false")
	}
}

func TestMonitorClientsIgnoreProxyEnvironmentForBlockedTargets(t *testing.T) {
	var proxyHits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyHits.Add(1)
		_, _ = w.Write([]byte("proxied"))
	}))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")

	tests := []struct {
		name  string
		check func() Result
	}{
		{
			name: "HTTPS",
			check: func() Result {
				return HTTPSChecker{}.Check(context.Background(), Monitor{
					Target:  "http://169.254.169.254/latest/meta-data?token=SECRET",
					Timeout: time.Second, TLSMode: TLSModeNone,
				})
			},
		},
		{
			name: "Prometheus",
			check: func() Result {
				return (PrometheusChecker{}).Check(context.Background(), Monitor{
					Target:  "http://169.254.169.254?access_token=SECRET",
					Timeout: time.Second, TLSMode: TLSModeNone, PromQuery: "up",
				})
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := proxyHits.Load()
			result := tt.check()
			if result.Status != StatusDown || !strings.Contains(result.Message, "blocked") {
				t.Fatalf("blocked target result=%s %q", result.Status, result.Message)
			}
			if proxyHits.Load() != before {
				t.Fatal("blocked target was sent to the environment proxy")
			}
			if strings.Contains(result.Message, "SECRET") {
				t.Fatalf("blocked target message leaked query credentials: %q", result.Message)
			}
		})
	}
}
