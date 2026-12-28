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
	"goup/internal/monitor"
	store "goup/internal/store/sqlite"
	"goup/web"
)

func TestDashboardActionRedirect(t *testing.T) {
	catalog, err := loadTranslationCatalog(web.FS, "i18n")
	if err != nil {
		t.Fatalf("load translations: %v", err)
	}
	s := &Server{i18n: catalog, sessions: auth.NewSessionManager([]byte(strings.Repeat("k", 32)), false)}
	target := "/barner/?error=" + "Monitor+wurde+nicht+gefunden"

	formReq := httptest.NewRequest(http.MethodPost, "/barner/monitors/delete", nil)
	formRec := httptest.NewRecorder()
	s.dashboardActionRedirect(formRec, formReq, target)
	if formRec.Code != http.StatusSeeOther || formRec.Header().Get("Location") != target {
		t.Fatalf("form post should redirect, got %d %q", formRec.Code, formRec.Header().Get("Location"))
	}

	fetchReq := httptest.NewRequest(http.MethodPost, "/barner/monitors/delete", nil)
	fetchReq.Header.Set("Accept", "application/json")
	fetchReq.Header.Set("Accept-Language", "en")
	fetchRec := httptest.NewRecorder()
	s.dashboardActionRedirect(fetchRec, fetchReq, target)
	if fetchRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for failed fetch action, got %d", fetchRec.Code)
	}
	var payload struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(fetchRec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode json: %v", err)
	}
	if payload.OK || payload.Error != "Monitor not found" {
		t.Fatalf("unexpected payload: %+v", payload)
	}
}

func TestBulkMonitorAction(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cp, err := store.OpenControlPlane(ctx, filepath.Join(dir, "controlplane.db"))
	if err != nil {
		t.Fatalf("open control plane: %v", err)
	}
	defer cp.Close()
	appStore, err := store.Open(ctx, filepath.Join(dir, "tenant.db"))
	if err != nil {
		t.Fatalf("open tenant store: %v", err)
	}
	defer appStore.Close()
	catalog, err := loadTranslationCatalog(web.FS, "i18n")
	if err != nil {
		t.Fatalf("load translations: %v", err)
	}
	s := &Server{
		store:        appStore,
		controlStore: cp,
		i18n:         catalog,
		logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		sessions:     auth.NewSessionManager([]byte(strings.Repeat("k", 32)), false),
	}

	ids := make([]string, 0, 2)
	for _, name := range []string{"a", "b"} {
		id, err := appStore.CreateMonitor(ctx, store.CreateMonitorParams{
			Name: name, Kind: monitor.KindTCP, Target: "127.0.0.1:1", Interval: time.Minute, Timeout: time.Second, Enabled: true, TLSMode: monitor.TLSModeNone,
		})
		if err != nil {
			t.Fatalf("create monitor: %v", err)
		}
		ids = append(ids, strconv.FormatInt(id, 10))
	}

	post := func(action string, ids ...string) (int, map[string]any) {
		form := url.Values{"action": {action}, "id": ids}
		req := httptest.NewRequest(http.MethodPost, "/monitors/bulk", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Accept-Language", "en")
		rec := httptest.NewRecorder()
		s.handleBulkMonitorAction(rec, req)
		var payload map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &payload)
		return rec.Code, payload
	}
	snapshots := func() []monitor.Snapshot {
		items, err := appStore.ListMonitorSnapshots(ctx)
		if err != nil {
			t.Fatalf("list snapshots: %v", err)
		}
		return items
	}

	if code, payload := post("mute_8h", ids...); code != http.StatusOK || payload["notice"] != "2 monitor(s) updated" {
		t.Fatalf("mute: %d %v", code, payload)
	}
	for _, item := range snapshots() {
		if !item.Monitor.IsMuted(time.Now().Add(7 * time.Hour)) {
			t.Fatalf("monitor %d should be muted for 8h", item.Monitor.ID)
		}
	}
	if code, _ := post("pause", ids[0]); code != http.StatusOK {
		t.Fatalf("pause failed: %d", code)
	}
	if code, payload := post("explode", ids...); code != http.StatusUnprocessableEntity || payload["error"] != "Unknown action" {
		t.Fatalf("unknown action: %d %v", code, payload)
	}
	if code, payload := post("pause"); code != http.StatusUnprocessableEntity || payload["error"] != "No monitors selected" {
		t.Fatalf("empty selection: %d %v", code, payload)
	}
	if code, _ := post("delete", ids[1]); code != http.StatusOK {
		t.Fatalf("delete failed: %d", code)
	}
	remaining := snapshots()
	if len(remaining) != 1 || remaining[0].Monitor.Enabled {
		t.Fatalf("expected one paused monitor left, got %+v", remaining)
	}
}

func TestPauseClosesIncidentAcrossActions(t *testing.T) {
	for _, action := range []string{"single", "bulk", "edit", "api"} {
		t.Run(action, func(t *testing.T) {
			env := newStatusTestEnv(t)
			ctx := context.Background()
			id, err := env.st.CreateMonitor(ctx, store.CreateMonitorParams{
				Name: "pause", Kind: monitor.KindTCP, Target: "127.0.0.1:1", Interval: time.Minute,
				Timeout: 5 * time.Second, Enabled: true, TLSMode: monitor.TLSModeNone, NotifyOnRecovery: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			started := time.Now().UTC().Add(-time.Hour)
			if err := env.st.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, CheckedAt: started, Status: monitor.StatusDown}); err != nil {
				t.Fatal(err)
			}
			if err := env.st.RecordMonitorState(ctx, id, monitor.StatusDown, "down", started); err != nil {
				t.Fatal(err)
			}
			if err := env.st.SetMonitorAnnouncedStatus(ctx, id, monitor.StatusDown); err != nil {
				t.Fatal(err)
			}

			idText := strconv.FormatInt(id, 10)
			beforePause := time.Now().UTC()
			var rec *httptest.ResponseRecorder
			switch action {
			case "single":
				form := url.Values{"id": {idText}, "enabled": {"0"}}
				req := httptest.NewRequest(http.MethodPost, "/acme/monitors/enabled", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.Header.Set("Accept", "application/json")
				rec = httptest.NewRecorder()
				env.s.handleSetMonitorEnabled(rec, req)
			case "bulk":
				form := url.Values{"id": {idText}, "action": {"pause"}}
				req := httptest.NewRequest(http.MethodPost, "/acme/monitors/bulk", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.Header.Set("Accept", "application/json")
				rec = httptest.NewRecorder()
				env.s.handleBulkMonitorAction(rec, req)
			case "edit":
				form := monitorForm("id", idText, "kind", "tcp", "tcp_host", "127.0.0.1", "tcp_port", "1", "tls_mode", "none")
				form.Del("enabled")
				req := httptest.NewRequest(http.MethodPost, "/acme/monitors/save", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.Header.Set("Accept", "application/json")
				rec = httptest.NewRecorder()
				env.s.handleSaveMonitor(rec, req)
			case "api":
				token, _, err := env.s.controlStore.CreateAPIToken(ctx, env.tenantID, "write", store.APITokenScopeMonitorsWrite, "admin", 0, 0)
				if err != nil {
					t.Fatal(err)
				}
				payload, err := json.Marshal(monitorExportRecord{
					Name: "pause", Kind: string(monitor.KindTCP), Target: "127.0.0.1:1", IntervalSeconds: 60,
					TimeoutSeconds: 5, Enabled: false, TLSMode: string(monitor.TLSModeNone), NotifyOnRecovery: true,
					ConfirmAfter: 1, ExecutorKind: "local",
				})
				if err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequest(http.MethodPut, "/acme/api/v1/monitors/"+idText, strings.NewReader(string(payload)))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer "+token)
				rec = httptest.NewRecorder()
				env.s.handleRoot(rec, req)
			}
			afterPause := time.Now().UTC()
			if rec.Code != http.StatusOK {
				t.Fatalf("pause status = %d, body = %s", rec.Code, rec.Body.String())
			}

			incidents, err := env.st.ListMonitorIncidents(ctx, id, 10)
			if err != nil {
				t.Fatal(err)
			}
			if len(incidents) != 1 || incidents[0].ResolvedAt == nil {
				t.Fatalf("incidents after pause = %+v, want one resolved incident", incidents)
			}
			resolved := *incidents[0].ResolvedAt
			if resolved.Before(beforePause) || resolved.After(afterPause) {
				t.Fatalf("resolved at %v, want pause between %v and %v", resolved, beforePause, afterPause)
			}
			snap, err := env.st.GetMonitorSnapshot(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if snap.Monitor.Enabled || snap.Monitor.AnnouncedStatus != monitor.StatusDown {
				t.Fatalf("pause changed monitor/announced state: %+v", snap.Monitor)
			}
			notifications, err := env.st.CountNotificationEvents(ctx)
			if err != nil || notifications != 0 {
				t.Fatalf("notification events = %d, err=%v, want none", notifications, err)
			}

			if err := env.st.SetMonitorEnabled(ctx, id, true); err != nil {
				t.Fatal(err)
			}
			resumed := time.Now().UTC()
			if err := env.st.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, CheckedAt: resumed, Status: monitor.StatusDown}); err != nil {
				t.Fatal(err)
			}
			if err := env.st.RecordMonitorState(ctx, id, monitor.StatusDown, "still down", resumed); err != nil {
				t.Fatal(err)
			}
			incidents, err = env.st.ListMonitorIncidents(ctx, id, 10)
			if err != nil {
				t.Fatal(err)
			}
			if len(incidents) != 2 || incidents[0].ResolvedAt != nil || incidents[1].ResolvedAt == nil {
				t.Fatalf("incidents after resume = %+v, want a new open incident", incidents)
			}
		})
	}
}

// The quick maintenance action must not stack a second window over a running one and
// must not report monitors that no longer exist as updated.
func TestBulkMaintenanceQuickActionSkipsCoveredAndMissing(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cp, err := store.OpenControlPlane(ctx, filepath.Join(dir, "controlplane.db"))
	if err != nil {
		t.Fatalf("open control plane: %v", err)
	}
	defer cp.Close()
	appStore, err := store.Open(ctx, filepath.Join(dir, "tenant.db"))
	if err != nil {
		t.Fatalf("open tenant store: %v", err)
	}
	defer appStore.Close()
	catalog, err := loadTranslationCatalog(web.FS, "i18n")
	if err != nil {
		t.Fatalf("load translations: %v", err)
	}
	s := &Server{
		store:        appStore,
		controlStore: cp,
		i18n:         catalog,
		logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		sessions:     auth.NewSessionManager([]byte(strings.Repeat("k", 32)), false),
	}

	id, err := appStore.CreateMonitor(ctx, store.CreateMonitorParams{
		Name: "a", Kind: monitor.KindTCP, Target: "127.0.0.1:1", Interval: time.Minute, Timeout: time.Second, Enabled: true, TLSMode: monitor.TLSModeNone,
	})
	if err != nil {
		t.Fatalf("create monitor: %v", err)
	}
	monitorID := strconv.FormatInt(id, 10)

	post := func(ids ...string) map[string]any {
		form := url.Values{"action": {"maintenance_1h"}, "id": ids}
		req := httptest.NewRequest(http.MethodPost, "/monitors/bulk", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Accept-Language", "en")
		rec := httptest.NewRecorder()
		s.handleBulkMonitorAction(rec, req)
		var payload map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &payload)
		return payload
	}
	windows := func() int {
		items, err := appStore.ListMaintenanceWindows(ctx)
		if err != nil {
			t.Fatalf("list windows: %v", err)
		}
		return len(items)
	}

	if payload := post(monitorID); payload["notice"] != "1 monitor(s) updated" {
		t.Fatalf("first quick maintenance: %v", payload)
	}
	if got := windows(); got != 1 {
		t.Fatalf("windows = %d, want 1", got)
	}
	// A repeated click on the same monitor must not stack a second window.
	if payload := post(monitorID); payload["notice"] != "0 monitor(s) updated" {
		t.Fatalf("repeated quick maintenance: %v", payload)
	}
	if got := windows(); got != 1 {
		t.Fatalf("windows = %d after repeat, want 1", got)
	}
	// A deleted monitor is not reported as updated and creates no window.
	if payload := post("999"); payload["notice"] != "0 monitor(s) updated" {
		t.Fatalf("missing monitor: %v", payload)
	}
	if got := windows(); got != 1 {
		t.Fatalf("windows = %d after missing monitor, want 1", got)
	}
}
