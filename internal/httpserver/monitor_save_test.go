package httpserver

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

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

// The edit dialog always submits the hidden tls_mode select. Round-tripping an insecure mode
// through an unrelated save must not turn it into verified TLS.
func TestSaveMonitorKeepsInsecureTLSModes(t *testing.T) {
	cases := []struct {
		name   string
		kind   monitor.Kind
		target string
		stored monitor.TLSMode
		form   []string
		want   monitor.TLSMode
	}{
		{"https tls_insecure keeps family", monitor.KindHTTPS, "https://example.com", "tls_insecure_ipv6",
			[]string{"kind", "https", "http_host", "example.com", "tls_mode", "tls_insecure", "https_family", "ipv6"}, "tls_insecure_ipv6"},
		{"https starttls stays unverified", monitor.KindHTTPS, "https://example.com", "starttls",
			[]string{"kind", "https", "http_host", "example.com", "tls_mode", "starttls", "https_family", "dual"}, "starttls_dual"},
		{"prometheus tls_insecure stays unverified", monitor.KindPrometheus, "https://example.com", "tls_insecure",
			[]string{"kind", "prometheus", "target", "https://example.com", "tls_mode", "tls_insecure", "prom_query", "up", "prom_expected_value", "1", "https_family", "dual"}, "tls_insecure_dual"},
		{"tcp tls_insecure keeps family", monitor.KindTCP, "example.com:443", "tls_insecure_ipv6",
			[]string{"kind", "tcp", "tcp_host", "example.com", "tcp_port", "443", "tls_mode", "tls_insecure", "tcp_family", "ipv6"}, "tls_insecure_ipv6"},
		{"tcp starttls_insecure stays", monitor.KindTCP, "example.com:993", "starttls_insecure",
			[]string{"kind", "tcp", "tcp_host", "example.com", "tcp_port", "993", "tls_mode", "starttls_insecure", "tcp_family", "dual"}, "starttls_insecure"},
		{"grpc family is kept", monitor.KindGRPC, "grpc.example.com:443", "tls_insecure_ipv4",
			[]string{"kind", "grpc", "tcp_host", "grpc.example.com", "tcp_port", "443", "tls_mode", "tls_insecure", "tcp_family", "ipv4"}, "tls_insecure_ipv4"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newMonitorFormServer(t)
			params := store.CreateMonitorParams{
				Name: "seed", Kind: tc.kind, Target: tc.target, Interval: time.Minute,
				Timeout: 5 * time.Second, Enabled: true, TLSMode: tc.stored,
			}
			if tc.kind == monitor.KindPrometheus {
				params.PromQuery, params.PromExpectedValue = "up", "1"
			}
			id, err := s.store.CreateMonitor(context.Background(), params)
			if err != nil {
				t.Fatalf("seed: %v", err)
			}
			form := monitorForm(append([]string{"id", strconv.FormatInt(id, 10)}, tc.form...)...)
			rec := postForm(s.handleSaveMonitor, "/monitors/save", form)
			if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || !strings.Contains(loc, "notice=") {
				t.Fatalf("save: %d %q", rec.Code, loc)
			}
			snap, err := s.store.GetMonitorSnapshot(context.Background(), id)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if snap.Monitor.TLSMode != tc.want {
				t.Fatalf("stored tls mode = %q, want %q", snap.Monitor.TLSMode, tc.want)
			}
		})
	}
}

// Unknown form values have to be rejected like the API and import paths do instead of being
// rewritten to verified TLS.
func TestSaveMonitorRejectsUnknownTLSModeFromForm(t *testing.T) {
	s := newMonitorFormServer(t)
	for _, form := range []url.Values{
		monitorForm("kind", "https", "http_host", "example.com", "tls_mode", "garbage"),
		monitorForm("kind", "prometheus", "target", "https://example.com", "tls_mode", "garbage", "prom_query", "up"),
		monitorForm("kind", "tcp", "tcp_host", "example.com", "tcp_port", "443", "tls_mode", "garbage"),
		monitorForm("kind", "smtp", "mail_host", "mail.example.com", "mail_port", "587", "tls_mode", "garbage"),
	} {
		rec := postForm(s.handleSaveMonitor, "/monitors/save", form)
		loc, err := url.Parse(rec.Header().Get("Location"))
		if err != nil || loc.Query().Get("error") != "Ungültige Eingaben" {
			t.Errorf("%s tls_mode=garbage: location %q", form.Get("kind"), rec.Header().Get("Location"))
		}
	}
	if items, err := s.store.ListMonitorSnapshots(context.Background()); err != nil || len(items) != 0 {
		t.Fatalf("rejected forms must not store monitors: %v %d", err, len(items))
	}
}

// A legacy record type must reach the store and be rejected, not be rewritten to "mixed".
func TestSaveMonitorRejectsUnknownDNSRecordTypeFromForm(t *testing.T) {
	s := newMonitorFormServer(t)
	form := monitorForm("kind", "dns", "dns_host", "example.com", "dns_record_type", "typo", "target", "example.com|typo")
	rec := postForm(s.handleSaveMonitor, "/monitors/save", form)
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || !strings.Contains(loc.Query().Get("error"), "invalid dns record type") {
		t.Fatalf("location %q", rec.Header().Get("Location"))
	}
	if items, err := s.store.ListMonitorSnapshots(context.Background()); err != nil || len(items) != 0 {
		t.Fatalf("rejected form must not store a monitor: %v %d", err, len(items))
	}
}

// Labels must reflect the stored verification bit and parse SDNS suffixes in any order.
func TestMonitorTLSModeLabels(t *testing.T) {
	sdns := monitorTLSModeLabel(monitor.Monitor{
		Kind: monitor.KindSDNS, TLSMode: "doh_get_ipv6_insecure", Target: "example.com|a|https://dns.example/dns-query",
	})
	if want := "DoH GET (selfsigned) · IPv6"; sdns != want {
		t.Errorf("sdns label = %q, want %q", sdns, want)
	}
	if got := monitorTLSModeLabel(monitor.Monitor{Kind: monitor.KindSMTP, TLSMode: "bogus", Target: "mail.example.com:587"}); got != "Invalid TLS mode" {
		t.Errorf("unknown mail label = %q", got)
	}
	if got := monitorTLSModeLabel(monitor.Monitor{Kind: monitor.KindSMTP, TLSMode: "tls_insecure", Target: "mail.example.com:587"}); got != "TLS (selfsigned) · Dual Stack" {
		t.Errorf("mail insecure label = %q", got)
	}
	if got := monitorTLSModeLabel(monitor.Monitor{Kind: monitor.KindTCP, TLSMode: "tls_insecure_ipv4", Target: "example.com:443"}); got != "TLS (selfsigned) · IPv4" {
		t.Errorf("tcp insecure label = %q", got)
	}
	if got := monitorHTTPKindLabel("https://example.com", "tls_insecure"); got != "HTTPS (selfsigned) · Dual Stack" {
		t.Errorf("https insecure label = %q", got)
	}
}

// A save from a dialog that was opened before another admin changed the monitor is refused
// instead of overwriting that change; the dialog gets a JSON error so it can stay open.
func TestSaveMonitorRejectsConcurrentEdit(t *testing.T) {
	s := newMonitorFormServer(t)
	ctx := context.Background()
	id, err := s.store.CreateMonitor(ctx, store.CreateMonitorParams{
		Name: "web", Kind: monitor.KindHTTPS, Target: "https://example.com",
		Interval: time.Minute, Timeout: 5 * time.Second, Enabled: true,
	})
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	opened, err := s.store.GetMonitorSnapshot(ctx, id)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	// The other admin pauses the monitor while the dialog is open.
	if err := s.store.SetMonitorEnabled(ctx, id, false); err != nil {
		t.Fatalf("pause: %v", err)
	}

	save := func(updatedAt string) *httptest.ResponseRecorder {
		form := monitorForm("id", strconv.FormatInt(id, 10), "kind", "https", "http_host", "example.com", "name", "renamed", "updated_at", updatedAt)
		req := httptest.NewRequest(http.MethodPost, "/monitors/save", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Accept-Language", "en")
		rec := httptest.NewRecorder()
		s.handleSaveMonitor(rec, req)
		return rec
	}

	rec := save(opened.Monitor.UpdatedAt.UTC().Format(time.RFC3339Nano))
	var payload struct {
		OK       bool   `json:"ok"`
		Error    string `json:"error"`
		Redirect string `json:"redirect"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	if rec.Code != http.StatusUnprocessableEntity || payload.OK || !strings.Contains(payload.Error, "changed by someone else") {
		t.Fatalf("stale save: %d %+v", rec.Code, payload)
	}
	stored, err := s.store.GetMonitorSnapshot(ctx, id)
	if err != nil {
		t.Fatalf("load after stale save: %v", err)
	}
	if stored.Monitor.Name != "web" || stored.Monitor.Enabled {
		t.Fatalf("stale save changed the monitor: name=%q enabled=%v", stored.Monitor.Name, stored.Monitor.Enabled)
	}

	rec = save(stored.Monitor.UpdatedAt.UTC().Format(time.RFC3339Nano))
	payload = struct {
		OK       bool   `json:"ok"`
		Error    string `json:"error"`
		Redirect string `json:"redirect"`
	}{}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	if rec.Code != http.StatusOK || !payload.OK || !strings.Contains(payload.Redirect, "notice=") {
		t.Fatalf("save with current version: %d %+v", rec.Code, payload)
	}
}

func TestSaveMonitorPreservesHTTPUserinfoOnlyForSameHost(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target string
		host   string
		want   string
	}{
		{"same host keeps encoded credentials", "https://user%2Fname:p%40ss@example.com/health", "example.com", "https://user%2Fname:p%40ss@example.com/health"},
		{"changed host drops credentials", "https://user:pw@other.example/health", "example.com", "https://example.com/health"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newMonitorFormServer(t)
			form := monitorForm("kind", "https", "target", tc.target, "http_host", tc.host, "http_path", "/health", "tls_mode", "tls")
			rec := postForm(s.handleSaveMonitor, "/monitors/save", form)
			if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || !strings.Contains(loc, "notice=") {
				t.Fatalf("save: %d %q", rec.Code, loc)
			}
			items, err := s.store.ListMonitorSnapshots(context.Background())
			if err != nil || len(items) != 1 {
				t.Fatalf("list: %v %d", err, len(items))
			}
			if got := items[0].Monitor.Target; got != tc.want {
				t.Fatalf("stored target = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSaveMonitorPrometheusKeepsUserinfo(t *testing.T) {
	s := newMonitorFormServer(t)
	const target = "https://prom-user:prom-pass@prom.example/api/v1/query?query=up"
	form := monitorForm("kind", "prometheus", "target", target, "tls_mode", "tls", "prom_query", "up", "prom_expected_value", "1")
	rec := postForm(s.handleSaveMonitor, "/monitors/save", form)
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || !strings.Contains(loc, "notice=") {
		t.Fatalf("save: %d %q", rec.Code, loc)
	}
	items, err := s.store.ListMonitorSnapshots(context.Background())
	if err != nil || len(items) != 1 {
		t.Fatalf("list: %v %d", err, len(items))
	}
	if got := items[0].Monitor.Target; got != target {
		t.Fatalf("stored target = %q, want %q", got, target)
	}
}

func TestBuildHTTPMonitorTargetIPv6(t *testing.T) {
	for _, tc := range []struct {
		name string
		host string
		port string
		want string
	}{
		{"bare without port", "2001:db8::1", "", "https://[2001:db8::1]/health"},
		{"bracketed without port", "[2001:db8::1]", "", "https://[2001:db8::1]/health"},
		{"bare with port", "2001:db8::1", "443", "https://[2001:db8::1]:443/health"},
		{"bracketed with port", "[2001:db8::1]", "443", "https://[2001:db8::1]:443/health"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := buildHTTPMonitorTarget(tc.host, tc.port, "/health", monitor.TLSModeTLS)
			if got != tc.want {
				t.Fatalf("target = %q, want %q", got, tc.want)
			}
			if _, err := url.Parse(got); err != nil {
				t.Fatalf("target does not parse: %v", err)
			}
		})
	}
}
