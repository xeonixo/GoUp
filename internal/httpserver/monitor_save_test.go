package httpserver

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"goup/internal/auth"
	"goup/internal/config"
	"goup/internal/monitor"
	store "goup/internal/store/sqlite"
	"goup/web"
)

func newMonitorFormServer(t *testing.T) *Server {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	cp, err := store.OpenControlPlane(ctx, filepath.Join(dir, "controlplane.db"))
	if err != nil {
		t.Fatalf("open control plane: %v", err)
	}
	t.Cleanup(func() { cp.Close() })
	appStore, err := store.Open(ctx, filepath.Join(dir, "tenant.db"))
	if err != nil {
		t.Fatalf("open tenant store: %v", err)
	}
	t.Cleanup(func() { appStore.Close() })
	catalog, err := loadTranslationCatalog(web.FS, "i18n")
	if err != nil {
		t.Fatalf("load translations: %v", err)
	}
	return &Server{
		cfg:          config.Config{DataDir: dir, BaseURL: "http://example.com"},
		store:        appStore,
		controlStore: cp,
		i18n:         catalog,
		logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		sessions:     auth.NewSessionManager([]byte(strings.Repeat("k", 32)), false),
	}
}

// monitorForm builds a save/test body from key, value pairs on top of valid defaults.
func monitorForm(kv ...string) url.Values {
	form := url.Values{"name": {"m"}, "interval_seconds": {"60"}, "timeout_seconds": {"5"}, "enabled": {"on"}}
	for i := 0; i+1 < len(kv); i += 2 {
		form.Set(kv[i], kv[i+1])
	}
	return form
}

func postForm(h http.HandlerFunc, path string, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept-Language", "en")
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

func TestSaveMonitorByKind(t *testing.T) {
	cases := []struct {
		form    url.Values
		target  string
		tlsMode monitor.TLSMode
		check   func(monitor.Monitor) bool
	}{
		{monitorForm("kind", "https", "http_host", "example.com", "http_path", "/x", "expected_status_code", "204", "request_headers", "X-A: 1", "http_method", "POST"),
			"https://example.com/x", "tls_dual", func(m monitor.Monitor) bool {
				return m.ExpectedStatusCode != nil && *m.ExpectedStatusCode == 204 && m.RequestHeaders == "X-A: 1" && m.HTTPMethod == "POST"
			}},
		{monitorForm("kind", "tcp", "tcp_host", "127.0.0.1", "tcp_port", "22", "tls_mode", "none"), "127.0.0.1:22", "", nil},
		{monitorForm("kind", "dns", "dns_host", "example.com", "dns_record_type", "A", "dns_server", "1.1.1.1", "expected_text", "1.2.3.4"), "", "", func(m monitor.Monitor) bool { return m.ExpectedText == "1.2.3.4" }},
		{monitorForm("kind", "sdns", "sdns_host", "example.com", "sdns_record_type", "A", "sdns_endpoint", "https://1.1.1.1/dns-query", "sdns_transport", "doh"), "", "", nil},
		{monitorForm("kind", "udp", "udp_host", "127.0.0.1", "udp_port", "53", "udp_check", "dns"), "127.0.0.1:53", "", nil},
		{monitorForm("kind", "smtp", "mail_host", "mail.example.com", "mail_port", "587", "tls_mode", "starttls", "mail_family", "ipv4"), "mail.example.com:587", "", nil},
		{monitorForm("kind", "heartbeat", "heartbeat_grace_seconds", "30", "executor", "remote:x"), store.HeartbeatTarget, "", func(m monitor.Monitor) bool { return m.ExecutorKind == "local" && m.Timeout.Seconds() == 30 }},
		{monitorForm("kind", "prometheus", "target", "127.0.0.1:9090", "tls_mode", "none", "prom_query", "up", "prom_expected_value", "1"), "", "", func(m monitor.Monitor) bool { return m.PromQuery == "up" && m.PromExpectedValue == "1" }},
		{monitorForm("kind", "grpc", "tcp_host", "127.0.0.1", "tcp_port", "50051", "tls_mode", "none", "grpc_service", "svc"), "127.0.0.1:50051", "", func(m monitor.Monitor) bool { return m.GRPCService == "svc" }},
	}
	for _, tc := range cases {
		kind := tc.form.Get("kind")
		t.Run(kind, func(t *testing.T) {
			s := newMonitorFormServer(t)
			rec := postForm(s.handleSaveMonitor, "/monitors/save", tc.form)
			if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || !strings.Contains(loc, "notice=") {
				t.Fatalf("save: %d %q", rec.Code, loc)
			}
			items, err := s.store.ListMonitorSnapshots(context.Background())
			if err != nil || len(items) != 1 {
				t.Fatalf("list: %v %d", err, len(items))
			}
			m := items[0].Monitor
			t.Logf("stored target=%q tls=%q", m.Target, m.TLSMode)
			if string(m.Kind) != kind || (tc.target != "" && m.Target != tc.target) || (tc.tlsMode != "" && m.TLSMode != tc.tlsMode) || (tc.check != nil && !tc.check(m)) {
				t.Fatalf("unexpected monitor: %+v", m)
			}
		})
	}
}

func TestSaveMonitorInvalidInput(t *testing.T) {
	s := newMonitorFormServer(t)
	tcp := []string{"kind", "tcp", "tcp_host", "127.0.0.1", "tcp_port", "22", "tls_mode", "none"}
	for _, tc := range []struct {
		key, value, want string
	}{
		{"id", "x", "Ungültige Monitor-ID"},
		{"id", "99", "Monitor wurde nicht gefunden"},
		{"interval_seconds", "x", "Ungültiges Intervall"},
		{"timeout_seconds", "x", "Ungültiges Timeout"},
		{"interval_seconds", "1", "interval must be at least 15 seconds"},
		{"name", "", "monitor name is required"},
		{"executor", "remote:nope", "Tenant konnte nicht aufgelöst werden"},
	} {
		rec := postForm(s.handleSaveMonitor, "/monitors/save", monitorForm(append(tcp, tc.key, tc.value)...))
		loc, err := url.Parse(rec.Header().Get("Location"))
		if err != nil || loc.Query().Get("error") != tc.want {
			t.Errorf("%s=%q: location %q, want error %q", tc.key, tc.value, rec.Header().Get("Location"), tc.want)
		}
	}
}
