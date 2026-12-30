package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"goup/internal/monitor"
	store "goup/internal/store/sqlite"
)

func TestAPIV1AuthScopesAndCRUD(t *testing.T) {
	env := newStatusTestEnv(t)
	ctx := context.Background()

	readPlain, _, err := env.s.controlStore.CreateAPIToken(ctx, env.tenantID, "read", store.APITokenScopeMonitorsRead, "admin", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	writePlain, _, err := env.s.controlStore.CreateAPIToken(ctx, env.tenantID, "write", store.APITokenScopeMonitorsWrite, "admin", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	metricsPlain, _, err := env.s.controlStore.CreateAPIToken(ctx, env.tenantID, "metrics", store.APITokenScopeMetrics, "admin", 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Includes the origin check: API clients such as curl send neither Origin nor Referer.
	env.s.cfg.BaseURL = "https://goup.example.test"
	handler := env.s.requireSameOrigin(http.HandlerFunc(env.s.handleRoot))
	do := func(method, path, token string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var reader *bytes.Reader
		if body != nil {
			payload, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			reader = bytes.NewReader(payload)
		} else {
			reader = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, reader)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	if rec := do(http.MethodGet, "/acme/api/v1/monitors", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", rec.Code)
	}
	if rec := do(http.MethodGet, "/acme/api/v1/monitors", metricsPlain, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("metrics scope must not read monitors: %d", rec.Code)
	}
	rec := do(http.MethodGet, "/acme/api/v1/monitors", readPlain, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("read list: %d %s", rec.Code, rec.Body.String())
	}
	var listed struct {
		Monitors []apiMonitorDTO `json:"monitors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Monitors) < 2 {
		t.Fatalf("expected seeded monitors, got %d", len(listed.Monitors))
	}

	createBody := monitorExportRecord{
		Name: "API Created", Kind: string(monitor.KindTCP), Target: "127.0.0.1:9",
		IntervalSeconds: 60, TimeoutSeconds: 5, Enabled: true, TLSMode: string(monitor.TLSModeNone),
		ExecutorKind: "local", ConfirmAfter: 1,
	}
	if rec := do(http.MethodPost, "/acme/api/v1/monitors", "", createBody); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token must not create: %d", rec.Code)
	}
	if rec := do(http.MethodPost, "/acme/api/v1/monitors", readPlain, createBody); rec.Code != http.StatusUnauthorized {
		t.Fatalf("read token must not create: %d", rec.Code)
	}
	rec = do(http.MethodPost, "/acme/api/v1/monitors", writePlain, createBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	var created apiMonitorDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID <= 0 || created.Name != "API Created" {
		t.Fatalf("created dto: %+v", created)
	}

	path := "/acme/api/v1/monitors/" + strconv.FormatInt(created.ID, 10)
	rec = do(http.MethodGet, path, readPlain, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get: %d", rec.Code)
	}
	createBody.Name = "API Updated"
	rec = do(http.MethodPut, path, writePlain, createBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("update: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "API Updated") {
		t.Fatalf("update body: %s", rec.Body.String())
	}

	// cert_warning_days: default on create, settable, kept when a PUT omits it.
	if created.CertWarningDays != monitor.DefaultCertWarningDays {
		t.Fatalf("default cert_warning_days = %d", created.CertWarningDays)
	}
	for _, step := range []struct {
		name       string
		send, want int
		code       int
	}{
		{"set", 21, 21, http.StatusOK},
		{"omitted keeps value", 0, 21, http.StatusOK},
		{"out of range", 366, 21, http.StatusBadRequest},
	} {
		body := createBody
		body.CertWarningDays = step.send // 0 is left out of the JSON
		if rec := do(http.MethodPut, path, writePlain, body); rec.Code != step.code {
			t.Fatalf("%s: %d %s", step.name, rec.Code, rec.Body.String())
		}
		var got apiMonitorDTO
		if err := json.Unmarshal(do(http.MethodGet, path, readPlain, nil).Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.CertWarningDays != step.want {
			t.Fatalf("%s: cert_warning_days = %d, want %d", step.name, got.CertWarningDays, step.want)
		}
	}
	if rec := do(http.MethodPut, "/acme/api/v1/monitors/999999", writePlain, createBody); rec.Code != http.StatusNotFound {
		t.Fatalf("update of unknown monitor: %d", rec.Code)
	}

	if err := env.st.RecordMonitorState(ctx, created.ID, monitor.StatusDown, "boom", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	rec = do(http.MethodGet, path+"/incidents", readPlain, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"cause":"boom"`) {
		t.Fatalf("incidents: %d %s", rec.Code, rec.Body.String())
	}
	if err := env.st.SaveMonitorResult(ctx, monitor.Result{
		MonitorID: created.ID, CheckedAt: time.Now().UTC(), Status: monitor.StatusUp, Latency: 12 * time.Millisecond, Message: "ok",
	}); err != nil {
		t.Fatal(err)
	}
	rec = do(http.MethodGet, path+"/results?limit=5", readPlain, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"up"`) {
		t.Fatalf("results: %d %s", rec.Code, rec.Body.String())
	}

	rec = do(http.MethodDelete, path, writePlain, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodGet, path, readPlain, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("get after delete: %d", rec.Code)
	}
}

// SMTP/IMAP/HTTPS/Prometheus treat an omitted tls_mode as verified TLS. The API used to rewrite
// it to "none", which the store rejects, so create and GET->PUT failed for the secure default.
func TestAPIV1MonitorKeepsSecureTLSDefault(t *testing.T) {
	env := newStatusTestEnv(t)
	ctx := context.Background()
	token, _, err := env.s.controlStore.CreateAPIToken(ctx, env.tenantID, "write", store.APITokenScopeMonitorsWrite, "admin", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		env.s.handleRoot(rec, req)
		return rec
	}
	for _, tc := range []struct {
		body     string
		wantMode string
	}{
		{`{"name":"smtp default","kind":"smtp","target":"mail.example.com:587","interval_seconds":60,"timeout_seconds":5}`, ""},
		{`{"name":"imap default","kind":"imap","target":"mail.example.com:993","interval_seconds":60,"timeout_seconds":5}`, ""},
		// Legacy https/prometheus rows can carry an empty mode as well; it means verified TLS.
		{`{"name":"https default","kind":"https","target":"https://example.com/","interval_seconds":60,"timeout_seconds":5}`, ""},
		{`{"name":"prom default","kind":"prometheus","target":"https://prom.example.com/","prom_query":"up","interval_seconds":60,"timeout_seconds":5}`, ""},
		// Other kinds keep the old empty->none behavior.
		{`{"name":"tcp default","kind":"tcp","target":"example.com:443","interval_seconds":60,"timeout_seconds":5}`, "none"},
	} {
		rec := do(http.MethodPost, "/acme/api/v1/monitors", tc.body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("%s: create %d %s", tc.body, rec.Code, rec.Body.String())
		}
		var dto apiMonitorDTO
		if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
			t.Fatal(err)
		}
		if dto.TLSMode != tc.wantMode {
			t.Fatalf("%s: tls_mode = %q, want %q", tc.body, dto.TLSMode, tc.wantMode)
		}
		path := "/acme/api/v1/monitors/" + strconv.FormatInt(dto.ID, 10)
		if rec := do(http.MethodPut, path, rec.Body.String()); rec.Code != http.StatusOK {
			t.Fatalf("%s: round trip %d %s", tc.body, rec.Code, rec.Body.String())
		}
	}
}

func TestAPIV1HeartbeatGracePeriodDefaultsAndRoundTrip(t *testing.T) {
	env := newStatusTestEnv(t)
	ctx := context.Background()
	token, _, err := env.s.controlStore.CreateAPIToken(ctx, env.tenantID, "write", store.APITokenScopeMonitorsWrite, "admin", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		env.s.handleRoot(rec, req)
		return rec
	}
	create := func(body string) apiMonitorDTO {
		t.Helper()
		rec := do(http.MethodPost, "/acme/api/v1/monitors", body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
		}
		var dto apiMonitorDTO
		if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
			t.Fatal(err)
		}
		return dto
	}

	t.Run("POST omitted uses UI default", func(t *testing.T) {
		dto := create(`{"name":"heartbeat omitted","kind":"heartbeat","interval_seconds":3600,"enabled":true}`)
		if dto.TimeoutSeconds != 300 {
			t.Fatalf("timeout_seconds = %d, want 300", dto.TimeoutSeconds)
		}
	})
	t.Run("POST explicit zero is kept", func(t *testing.T) {
		dto := create(`{"name":"heartbeat zero","kind":"heartbeat","interval_seconds":3600,"timeout_seconds":0,"enabled":true}`)
		if dto.TimeoutSeconds != 0 {
			t.Fatalf("timeout_seconds = %d, want 0", dto.TimeoutSeconds)
		}
	})

	seededID, err := env.st.CreateMonitor(ctx, store.CreateMonitorParams{
		Name: "heartbeat round trip", Kind: monitor.KindHeartbeat, Interval: time.Hour, Timeout: 0, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	path := "/acme/api/v1/monitors/" + strconv.FormatInt(seededID, 10)
	t.Run("GET PUT GET keeps zero", func(t *testing.T) {
		before := do(http.MethodGet, path, "")
		if before.Code != http.StatusOK {
			t.Fatalf("GET: %d %s", before.Code, before.Body.String())
		}
		var beforeDTO apiMonitorDTO
		if err := json.Unmarshal(before.Body.Bytes(), &beforeDTO); err != nil {
			t.Fatal(err)
		}
		if beforeDTO.TimeoutSeconds != 0 {
			t.Fatalf("GET timeout_seconds = %d, want 0", beforeDTO.TimeoutSeconds)
		}
		put := do(http.MethodPut, path, before.Body.String())
		if put.Code != http.StatusOK {
			t.Fatalf("PUT: %d %s", put.Code, put.Body.String())
		}
		var putDTO apiMonitorDTO
		if err := json.Unmarshal(put.Body.Bytes(), &putDTO); err != nil {
			t.Fatal(err)
		}
		if putDTO.TimeoutSeconds != 0 {
			t.Fatalf("PUT timeout_seconds = %d, want 0", putDTO.TimeoutSeconds)
		}
		after := do(http.MethodGet, path, "")
		var afterDTO apiMonitorDTO
		if err := json.Unmarshal(after.Body.Bytes(), &afterDTO); err != nil {
			t.Fatal(err)
		}
		if afterDTO.TimeoutSeconds != 0 {
			t.Fatalf("second GET timeout_seconds = %d, want 0", afterDTO.TimeoutSeconds)
		}
	})
	t.Run("PUT omitted uses full replacement default", func(t *testing.T) {
		rec := do(http.MethodPut, path, `{"name":"heartbeat replaced","kind":"heartbeat","interval_seconds":3600,"enabled":true}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT: %d %s", rec.Code, rec.Body.String())
		}
		var dto apiMonitorDTO
		if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
			t.Fatal(err)
		}
		if dto.TimeoutSeconds != 300 {
			t.Fatalf("timeout_seconds = %d, want 300", dto.TimeoutSeconds)
		}
	})

	for _, body := range []string{
		`{"name":"tcp omitted","kind":"tcp","target":"127.0.0.1:9","interval_seconds":60,"enabled":true}`,
		`{"name":"tcp zero","kind":"tcp","target":"127.0.0.1:9","interval_seconds":60,"timeout_seconds":0,"enabled":true}`,
	} {
		dto := create(body)
		if dto.TimeoutSeconds != 5 {
			t.Errorf("non-heartbeat timeout_seconds = %d, want 5", dto.TimeoutSeconds)
		}
	}
}
