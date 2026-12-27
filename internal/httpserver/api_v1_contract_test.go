package httpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"goup/internal/monitor"
	store "goup/internal/store/sqlite"
)

// Pins the parts of /api/v1 that clients rely on from 1.0 on.
func TestAPIV1Contract(t *testing.T) {
	env := newStatusTestEnv(t)
	ctx := context.Background()
	token, _, err := env.s.controlStore.CreateAPIToken(ctx, env.tenantID, "write", store.APITokenScopeMonitorsWrite, "admin", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/acme/api/v1"+path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		env.s.handleRoot(rec, req)
		return rec
	}
	wantError := func(name string, rec *httptest.ResponseRecorder, code int, text string) {
		t.Helper()
		var body struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != code || !strings.Contains(body.Error, text) || body.Error == "" {
			t.Errorf("%s: got %d %q, want %d with JSON error containing %q", name, rec.Code, rec.Body.String(), code, text)
		}
	}
	mon := fmt.Sprintf("/monitors/%d", env.upID)

	// A monitor can be sent back exactly as it was read, including its id.
	read := do(http.MethodGet, mon, token, "")
	if rec := do(http.MethodPut, mon, token, read.Body.String()); rec.Code != http.StatusOK || rec.Body.String() != read.Body.String() {
		t.Errorf("read and send back: %d\n got %s\nwant %s", rec.Code, rec.Body.String(), read.Body.String())
	}
	for _, body := range []string{
		`{"name":"h","kind":"https","target":"https://example.com","tls_mode":"tls","interval_seconds":60,"timeout_seconds":5,"request_headers":"X-Test: 1","request_body":"b"}`,
		`{"name":"g","kind":"grpc","target":"example.com:443","tls_mode":"tls","interval_seconds":60,"timeout_seconds":5,"grpc_service":"svc"}`,
		`{"name":"p","kind":"prometheus","target":"https://example.com","tls_mode":"tls","interval_seconds":60,"timeout_seconds":5,"prom_query":"up","prom_expected_value":"1"}`,
		`{"name":"q","kind":"prometheus","target":"https://example.com/api/v1/query?query=up","tls_mode":"tls","interval_seconds":60,"timeout_seconds":5,"prom_expected_value":"1","prom_comparison":"gt"}`,
	} {
		created := do(http.MethodPost, "/monitors", token, body)
		var dto struct{ ID int64 }
		if err := json.Unmarshal(created.Body.Bytes(), &dto); err != nil || dto.ID == 0 {
			t.Fatalf("create %s: %d %s", body, created.Code, created.Body)
		}
		if rec := do(http.MethodPut, fmt.Sprintf("/monitors/%d", dto.ID), token, created.Body.String()); rec.Code != http.StatusOK || rec.Body.String() != created.Body.String() {
			t.Errorf("send back: %d\n got %s\nwant %s", rec.Code, rec.Body, created.Body)
		}
	}

	typo := strings.Replace(read.Body.String(), `"enabled"`, `"enabeld"`, 1)
	wantError("PUT typo", do(http.MethodPut, mon, token, typo), http.StatusBadRequest, "enabeld")
	wantError("POST typo", do(http.MethodPost, "/monitors", token, typo), http.StatusBadRequest, "enabeld")
	wantError("broken JSON", do(http.MethodPost, "/monitors", token, "{"), http.StatusBadRequest, "invalid json")
	wantError("unknown path", do(http.MethodGet, "/nope", token, ""), http.StatusNotFound, "")
	wantError("unsupported method", do(http.MethodPatch, mon, token, "{}"), http.StatusNotFound, "")

	// Three incidents, two of them with the same start time, read one page at a time.
	start := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	for i, at := range []time.Time{start, start.Add(time.Minute), start.Add(time.Minute)} {
		if err := env.st.RecordMonitorState(ctx, env.upID, monitor.StatusDown, fmt.Sprintf("outage %d", i), at); err != nil {
			t.Fatal(err)
		}
		if err := env.st.RecordMonitorState(ctx, env.upID, monitor.StatusUp, "ok", at); err != nil {
			t.Fatal(err)
		}
	}
	var causes []string
	for query := "?limit=1"; len(causes) < 5; {
		rec := do(http.MethodGet, mon+"/incidents"+query, token, "")
		var page struct{ Incidents []apiIncidentDTO }
		if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || rec.Code != http.StatusOK || len(page.Incidents) > 1 {
			t.Fatalf("page %q: %d %s", query, rec.Code, rec.Body.String())
		}
		if len(page.Incidents) == 0 {
			break
		}
		causes = append(causes, page.Incidents[0].Cause)
		query = fmt.Sprintf("?limit=1&before=%d", page.Incidents[0].ID)
	}
	if got := strings.Join(causes, ","); got != "outage 2,outage 1,outage 0" {
		t.Errorf("paged incidents = %s", got)
	}
	for _, path := range []string{"/incidents?limit=x", "/incidents?before=-1", "/results?limit=0"} {
		wantError(path, do(http.MethodGet, mon+path, token, ""), http.StatusBadRequest, "positive")
	}

	// Last, because failed attempts lock out the client address.
	rec := do(http.MethodGet, "/monitors", "", "")
	wantError("no token", rec, http.StatusUnauthorized, "")
	if rec.Header().Get("WWW-Authenticate") == "" {
		t.Error("401 without WWW-Authenticate")
	}
	wantError("unknown path without token", do(http.MethodGet, "/nope", "", ""), http.StatusUnauthorized, "")
	for i := 0; i < 50 && rec.Code != http.StatusTooManyRequests; i++ {
		rec = do(http.MethodGet, "/monitors", "", "")
	}
	wantError("rate limit", rec, http.StatusTooManyRequests, "")
	if rec.Header().Get("Retry-After") == "" {
		t.Error("429 without Retry-After")
	}
}
