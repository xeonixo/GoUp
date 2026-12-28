package httpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"goup/internal/auth"
	"goup/internal/monitor"
	store "goup/internal/store/sqlite"
)

func TestHeartbeatExportOmitsTokenAndImportIssuesNewOne(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	s := &Server{
		store:    st,
		logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		sessions: auth.NewSessionManager([]byte(strings.Repeat("k", 32)), false),
	}

	id, err := st.CreateMonitor(ctx, store.CreateMonitorParams{
		Name: "nightly backup", Kind: monitor.KindHeartbeat, Interval: 24 * time.Hour, Timeout: 10 * time.Minute, Enabled: true,
		CertWarningDays: 21,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	original, _ := st.GetMonitorSnapshot(ctx, id)

	rec := httptest.NewRecorder()
	s.handleMonitorExport(rec, httptest.NewRequest(http.MethodGet, "/monitors/export", nil))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, `"kind": "heartbeat"`) || !strings.Contains(body, `"cert_warning_days": 21`) {
		t.Fatalf("export failed: %d %s", rec.Code, body)
	}
	if strings.Contains(body, original.Monitor.HeartbeatToken) || strings.Contains(strings.ToLower(body), "token") {
		t.Fatalf("export must not contain the heartbeat token: %s", body)
	}

	// Import the exported record: a new monitor with its own token is created.
	form := url.Values{
		"count": {"1"}, "name_0": {"nightly backup (import)"}, "kind_0": {"heartbeat"}, "target_0": {"heartbeat"},
		"interval_seconds_0": {"86400"}, "timeout_seconds_0": {"600"}, "enabled_0": {"on"}, "tls_mode_0": {"none"},
		"cert_warning_days_0": {"21"},
	}
	req := httptest.NewRequest(http.MethodPost, "/monitors/import/confirm", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	s.handleMonitorImportConfirm(rec, req)
	if rec.Code != http.StatusSeeOther || strings.Contains(rec.Header().Get("Location"), "error=") {
		t.Fatalf("import failed: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	snapshots, _ := st.ListMonitorSnapshots(ctx)
	if len(snapshots) != 2 {
		t.Fatalf("expected 2 monitors, got %d", len(snapshots))
	}
	imported := snapshots[1].Monitor
	if imported.Kind != monitor.KindHeartbeat || len(imported.HeartbeatToken) != 43 || imported.HeartbeatToken == original.Monitor.HeartbeatToken {
		t.Fatalf("imported monitor must get a fresh token: %+v", imported)
	}
	if imported.CertWarningDays != 21 {
		t.Fatalf("certificate warning not imported: %d", imported.CertWarningDays)
	}
	if imported.Timeout != 10*time.Minute || imported.Interval != 24*time.Hour {
		t.Fatalf("period/grace not imported: %+v", imported)
	}
}

func TestMonitorImportConfirmAccepts500CompactRows(t *testing.T) {
	e := newSecEnv(t)
	e.addUser(e.a, "admin")
	rows := make([]map[string]string, 500)
	for i := range rows {
		rows[i] = map[string]string{
			"name": fmt.Sprintf("bulk-%03d", i), "group": fmt.Sprintf("bulk-group-%d", i%7),
			"kind": "https", "target": fmt.Sprintf("http://127.0.0.1:1/%d", i),
			"interval_seconds": fmt.Sprintf("%d", 60+i%5), "timeout_seconds": "10", "enabled": "on",
			"tls_mode": "none", "expected_status_code": "200", "expected_text": "ok",
			"http_method": "POST", "request_headers": "X-Test: value", "request_body": `{"ok":true}`,
			"json_path": "$.status", "json_path_expected": "ok", "check_mode": "http",
			"prom_query": "", "prom_expected_value": "", "prom_comparison": "", "grpc_service": "",
			"notify_on_recovery": "on", "retry_count": "2", "retry_interval_seconds": "30",
			"confirm_after": "1", "remind_every": "60", "cert_warning_days": "21",
			"executor_kind": "local", "executor_ref": "",
		}
	}
	payload, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"count": {"500"}, "payload": {string(payload)}}
	if body := form.Encode(); len(body) > importRequestBodyBytes {
		t.Fatalf("compact import body has %d bytes, limit is %d", len(body), importRequestBodyBytes)
	}
	rec := e.do(secReq{method: http.MethodPost, path: "/acme/monitors/import/confirm", cookies: e.a.cookies["admin"], form: form})
	if location := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || strings.Contains(location, "error=") || !strings.Contains(location, "500") {
		t.Fatalf("import = %d %q", rec.Code, location)
	}
	snapshots, err := e.a.st.ListMonitorSnapshots(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshots) != 500 {
		t.Fatalf("imported %d monitors, want 500", len(snapshots))
	}
	byName := make(map[string]monitor.Monitor, len(snapshots))
	for _, snapshot := range snapshots {
		byName[snapshot.Monitor.Name] = snapshot.Monitor
	}
	for _, name := range []string{"bulk-000", "bulk-499"} {
		imported := byName[name]
		if imported.Group == "" || imported.Target == "" || imported.Interval < time.Minute || imported.Timeout != 10*time.Second || !imported.Enabled {
			t.Errorf("%s lost visible edits: %+v", name, imported)
		}
		if imported.ExpectedStatusCode == nil || *imported.ExpectedStatusCode != 200 || imported.ExpectedText != "ok" || imported.HTTPMethod != "POST" || imported.RequestHeaders != "X-Test: value" || imported.RequestBody != `{"ok":true}` || imported.JSONPath != "$.status" || imported.JSONPathExpected != "ok" || imported.CheckMode != "http" {
			t.Errorf("%s lost HTTP fields: %+v", name, imported)
		}
		if !imported.NotifyOnRecovery || imported.RetryCount != 2 || imported.RetryInterval != 30*time.Second || imported.ConfirmAfter != 1 || imported.RemindEveryMinutes != 60 || imported.CertWarningDays != 21 || imported.ExecutorKind != "local" {
			t.Errorf("%s lost advanced fields: %+v", name, imported)
		}
	}
}

func TestHeartbeatViewsBuildPingURL(t *testing.T) {
	s := &Server{
		sessions: auth.NewSessionManager([]byte(strings.Repeat("k", 32)), false),
	}
	s.cfg.BaseURL = "https://goup.example.com/"
	views := []monitorView{{ID: 1, HeartbeatToken: "tok"}, {ID: 2}}
	req := httptest.NewRequest(http.MethodGet, "/acme/", nil)
	req = requestWithTenantSlug(req, "acme")
	s.applyHeartbeatURLs(req, views)
	if views[0].HeartbeatURL != "https://goup.example.com/hb/acme/tok" || views[0].HeartbeatToken != "" {
		t.Fatalf("unexpected view: %+v", views[0])
	}
	if !strings.Contains(views[0].HeartbeatCurlFail, "/hb/acme/tok/fail") || views[1].HeartbeatURL != "" {
		t.Fatalf("unexpected curl/empty views: %+v %+v", views[0], views[1])
	}
}
