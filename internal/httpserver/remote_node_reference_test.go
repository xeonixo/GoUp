package httpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	store "goup/internal/store/sqlite"
)

// A monitor that points to a remote node nobody runs would never be checked.
func TestAPIAndImportCheckRemoteNode(t *testing.T) {
	env := newMaintenanceEnv(t)
	ctx := context.Background()
	token, _, err := env.s.controlStore.CreateAPIToken(ctx, env.tenantID, "write", store.APITokenScopeMonitorsWrite, "admin", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodPost, "/acme/api/v1/monitors", nil),
		httptest.NewRequest(http.MethodPut, "/acme/api/v1/monitors/"+strconv.FormatInt(env.upID, 10), nil),
	} {
		body := `{"name":"r","kind":"tcp","target":"h:1","tls_mode":"none","interval_seconds":60,"timeout_seconds":5,"enabled":true,"executor_kind":"remote","executor_ref":"gone"}`
		r := httptest.NewRequest(req.Method, req.URL.Path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		env.s.handleRoot(rec, r)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "gone") {
			t.Errorf("%s: %d %s", req.Method, rec.Code, rec.Body.String())
		}
	}

	body := `{"name":"r","kind":"tcp","target":"h:1","tls_mode":"none","interval_seconds":60,"timeout_seconds":5,"enabled":true,"executor_kind":"remote"}`
	r := httptest.NewRequest(http.MethodPost, "/acme/api/v1/monitors", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	env.s.handleRoot(rec, r)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "executor_ref") {
		t.Errorf("empty ref: %d %s", rec.Code, rec.Body.String())
	}

	rec = env.do("admin", http.MethodPost, "/acme/monitors/import/confirm", url.Values{
		"count": {"1"}, "name_0": {"imported"}, "kind_0": {"tcp"}, "target_0": {"h:1"}, "tls_mode_0": {"none"},
		"interval_seconds_0": {"60"}, "timeout_seconds_0": {"5"}, "executor_kind_0": {"remote"}, "executor_ref_0": {"gone"},
	})
	if loc, _ := url.QueryUnescape(rec.Header().Get("Location")); !strings.Contains(loc, "1 Monitor(e) importiert. Davon werden 1 lokal") {
		t.Errorf("import notice = %q", loc)
	}
	snaps, err := env.st.ListMonitorSnapshots(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, snap := range snaps {
		if snap.Monitor.ExecutorKind == "remote" {
			t.Errorf("monitor %q assigned to a missing node", snap.Monitor.Name)
		}
	}
}
