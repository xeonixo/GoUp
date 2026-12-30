package httpserver

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"goup/internal/config"
	"goup/internal/monitor"
	store "goup/internal/store/sqlite"
)

// tenantRouteAccess names the lowest role that may use each tenant route. Everything under
// /api/v1/ takes API tokens instead; there it names the weakest token scope.
// A new route needs an entry here: decide who may use it.
var tenantRouteAccess = map[string]string{
	"/":                         "viewer",
	"/auth/logout":              "viewer",
	"/live":                     "viewer",
	"/live/snapshot":            "viewer",
	"/icons/search":             "viewer",
	"/icons/render":             "viewer",
	"/monitors/{id}":            "viewer",
	"/monitors/latency-history": "viewer",
	"/state-events":             "viewer",
	"/notification-events":      "viewer",
	"/settings/profile":         "viewer",
	"/settings/profile/save":    "viewer",
	"/settings/profile/notifiers/{kind}/test": "viewer",
	"/settings/profile/notifiers/delete":      "viewer",
	"/settings/profile/password":              "viewer",
	"/settings/push/key":                      "viewer",
	"/settings/push/subscribe":                "viewer",
	"/settings/push/unsubscribe":              "viewer",
	"/settings/push/test":                     "viewer",
	"/settings/push/prefs":                    "viewer",

	"/monitors":                         "operator",
	"/monitors/save":                    "operator",
	"/monitors/update-target":           "operator",
	"/monitors/reorder":                 "operator",
	"/monitors/delete":                  "operator",
	"/monitors/heartbeat/regenerate":    "operator",
	"/monitors/enabled":                 "operator",
	"/monitors/bulk":                    "operator",
	"/monitors/test":                    "operator",
	"/monitors/check-now":               "operator",
	"/monitors/export":                  "operator",
	"/monitors/import":                  "operator",
	"/monitors/import/preview":          "operator",
	"/monitors/import/confirm":          "operator",
	"/groups/save":                      "operator",
	"/groups/delete":                    "operator",
	"/groups/reassign-executor":         "operator",
	"/groups/reorder":                   "operator",
	"/settings/maintenance":             "operator",
	"/settings/maintenance/export.ics":  "operator",
	"/settings/maintenance/save":        "operator",
	"/settings/maintenance/{id}/delete": "operator",
	"/settings/reports":                 "operator",
	"/settings/reports/export":          "operator",

	"/settings/users":                                  "admin",
	"/settings/users/{userID}/role":                    "admin",
	"/settings/users/{userID}/unblock":                 "admin",
	"/settings/users/{userID}/remove":                  "admin",
	"/settings/local-users/new":                        "admin",
	"/settings/local-users/{userID}/edit":              "admin",
	"/settings/local-users/save":                       "admin",
	"/settings/local-users/{userID}/delete":            "admin",
	"/settings/webhooks":                               "admin",
	"/settings/webhooks/save":                          "admin",
	"/settings/webhooks/{id}/test":                     "admin",
	"/settings/webhooks/{id}/delete":                   "admin",
	"/settings/providers":                              "admin",
	"/settings/providers/new":                          "admin",
	"/settings/providers/{providerKey}/edit":           "admin",
	"/settings/providers/save":                         "admin",
	"/settings/providers/{providerKey}/delete":         "admin",
	"/settings/status-page":                            "admin",
	"/settings/status-page/save":                       "admin",
	"/settings/status-page/tokens/create":              "admin",
	"/settings/status-page/tokens/{id}/revoke":         "admin",
	"/settings/status-page/tokens/{id}/rotate":         "admin",
	"/settings/remote-nodes":                           "admin",
	"/settings/remote-nodes/live":                      "admin",
	"/settings/remote-nodes/live/snapshot":             "admin",
	"/settings/remote-nodes/create":                    "admin",
	"/settings/remote-nodes/{nodeID}/rotate-bootstrap": "admin",
	"/settings/remote-nodes/{nodeID}/delete":           "admin",

	"/api/v1/":                             store.APITokenScopeMonitorsRead,
	"GET /api/v1/monitors":                 store.APITokenScopeMonitorsRead,
	"GET /api/v1/monitors/{id}":            store.APITokenScopeMonitorsRead,
	"GET /api/v1/monitors/{id}/incidents":  store.APITokenScopeMonitorsRead,
	"GET /api/v1/monitors/{id}/results":    store.APITokenScopeMonitorsRead,
	"POST /api/v1/monitors":                store.APITokenScopeMonitorsWrite,
	"PUT /api/v1/monitors/{id}":            store.APITokenScopeMonitorsWrite,
	"DELETE /api/v1/monitors/{id}":         store.APITokenScopeMonitorsWrite,
	"POST /api/v1/monitors/{id}/check-now": store.APITokenScopeMonitorsWrite,
}

func TestTenantRouteAccessByRole(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	e.seed(e.a, 0)
	roles := []string{"viewer", "operator", "admin"}
	for _, role := range roles {
		e.addUser(e.a, role)
	}
	scopes := []string{store.APITokenScopeMetrics, store.APITokenScopeMonitorsRead, store.APITokenScopeMonitorsWrite}
	rank := map[string]int{}
	for i := range roles {
		rank[roles[i]], rank[scopes[i]] = i, i
	}

	routes := sourceRoutes(t, "buildAppMux", 50)
	seen := map[string]bool{}
	// Refused requests first: they must change nothing. Then the permitted ones, which may.
	before := e.dump(e.a)
	for _, permitted := range []bool{false, true} {
		for _, route := range routes {
			name := strings.TrimSpace(route[0] + " " + route[1])
			needs, ok := tenantRouteAccess[name]
			if !ok {
				if !permitted {
					t.Errorf("route %q has no entry in tenantRouteAccess", name)
				}
				continue
			}
			seen[name] = true
			if route[1] == "/auth/logout" {
				continue // ends the session under test; see TestSessionEndsWhenUserChanges
			}
			api := strings.HasPrefix(route[1], "/api/v1/")
			credentials, refusal := roles, http.StatusForbidden
			if api {
				credentials, refusal = scopes, http.StatusUnauthorized
			}
			methods := []string{route[0]}
			if route[0] == "" {
				methods = []string{http.MethodGet, http.MethodPost}
			}
			for _, credential := range credentials {
				if (rank[credential] >= rank[needs]) != permitted {
					continue
				}
				for _, method := range methods {
					q := secReq{method: method, path: "/acme" + routeWildcard.ReplaceAllString(route[1], "999"), cookies: e.a.cookies[credential]}
					if api {
						q.bearer = e.a.tokens[credential]
					}
					rec := e.do(q)
					toLogin := strings.HasSuffix(rec.Header().Get("Location"), "/login")
					if refused := rec.Code == refusal; refused == permitted || toLogin || rec.Code >= 500 {
						t.Errorf("%s %s as %s = %d %q, permitted: %v", method, q.path, credential, rec.Code, rec.Header().Get("Location"), permitted)
					}
				}
			}
		}
		if !permitted {
			if after := e.dump(e.a); after != before {
				t.Errorf("a refused request changed something: %s", firstDiff(before, after))
			}
		}
	}
	for role, cookies := range e.a.cookies {
		if !e.signedIn("acme", cookies) {
			t.Errorf("control: the %s session stopped working during the test", role)
		}
	}
	for name := range tenantRouteAccess {
		if !seen[name] {
			t.Errorf("tenantRouteAccess has %q, but there is no such route", name)
		}
	}
}

// Secrets are shown to nobody who cannot change them, and those that are write-only to nobody.
func TestSecretsOnPagesByRole(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	e.seed(e.a, 0)
	for _, role := range []string{"viewer", "operator", "admin"} {
		e.addUser(e.a, role)
	}
	const clientSecret = "oidc-client-secret-value"
	if _, err := e.cp.UpsertAuthProvider(t.Context(), e.a.ID, "sso", "oidc", "SSO", "https://idp.invalid", "client"); err != nil {
		t.Fatal(err)
	}
	if err := e.cp.UpdateAuthProviderSecret(t.Context(), e.a.ID, "sso", clientSecret); err != nil {
		t.Fatal(err)
	}
	secrets := map[string]struct {
		value string
		role  string // lowest role that sees it on some page, "" = nobody
	}{
		"heartbeat token":       {e.a.heartbeat, "operator"},
		"request headers":       {"walrus-header-secret", "operator"},
		"request body":          {"walrus-body-secret", "operator"},
		"webhook URL":           {"walrus-hook.invalid", "admin"},
		"webhook secret":        {"walrus-hook-secret", ""},
		"OIDC client secret":    {clientSecret, ""},
		"API token":             {e.a.tokens[store.APITokenScopeMonitorsWrite], ""},
		"node access token":     {e.a.nodeToken, ""},
		"node bootstrap key":    {e.a.bootstrap, ""},
		"password hash of user": {"$2a$", ""},
	}
	paths := []string{fmt.Sprintf("/monitors/%d", e.a.monitorID), fmt.Sprintf("/monitors/%d", e.a.heartbeatID),
		"/settings/providers/sso/edit", fmt.Sprintf("/settings/local-users/%d/edit", e.a.users["viewer"].UserID), "/status", "/login"}
	for _, route := range sourceRoutes(t, "buildAppMux", 50) {
		if route[0] == "" && !strings.Contains(route[1], "{") {
			paths = append(paths, route[1])
		}
	}
	rank := map[string]int{"viewer": 0, "operator": 1, "admin": 2, "": 3}
	for role, cookies := range e.a.cookies {
		pages := map[string]string{}
		for _, path := range paths {
			pages[path] = e.do(secReq{path: "/acme" + path, cookies: cookies}).Body.String()
		}
		for name, secret := range secrets {
			visible := false
			for path, body := range pages {
				if strings.Contains(body, secret.value) {
					visible = true
					if rank[role] < rank[secret.role] {
						t.Errorf("%s sees the %s on %s", role, name, path)
					}
				}
			}
			if !visible && rank[role] >= rank[secret.role] {
				t.Errorf("control: %s does not see the %s anywhere", role, name)
			}
		}
	}
}

// GOUP_AUTH_MODE has no influence on roles.
func TestViewerStaysReadOnlyInEveryAuthMode(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	e.seed(e.a, 0)
	e.addUser(e.a, "viewer")
	before := e.dump(e.a)
	for _, mode := range []config.AuthMode{config.AuthModeDisabled, config.AuthModeLocal, config.AuthModeOIDC} {
		e.s.cfg.Auth.Mode = mode
		for _, path := range []string{"/monitors/delete", "/settings/webhooks/1/delete"} {
			rec := e.do(secReq{method: http.MethodPost, path: "/acme" + path, form: map[string][]string{"id": {fmt.Sprint(e.a.monitorID)}}, cookies: e.a.cookies["viewer"]})
			if rec.Code != http.StatusForbidden {
				t.Errorf("mode %s: %s = %d, want 403", mode, path, rec.Code)
			}
		}
	}
	if after := e.dump(e.a); after != before {
		t.Errorf("viewer changed something: %s", firstDiff(before, after))
	}
}

func TestMonitorTargetLabelRedactsUserinfo(t *testing.T) {
	const target = "https://user:p%40ss@example.com/health?query=up"
	const want = "https://example.com/health?query=up"
	for _, kind := range []monitor.Kind{monitor.KindHTTPS, monitor.KindPrometheus} {
		if got := monitorTargetLabel(monitor.Monitor{Kind: kind, Target: target}); got != want {
			t.Errorf("%s label = %q, want %q", kind, got, want)
		}
	}
}

func TestViewerDoesNotReceiveMonitorTargetCredentials(t *testing.T) {
	e := newSecEnv(t)
	e.seed(e.a, 0)
	e.addUser(e.a, "viewer")
	e.addUser(e.a, "operator")

	const httpTarget = "https://http-user:http-pass@walrus.invalid/health"
	const promTarget = "https://prom-user:prom-pass@prom.invalid"
	if err := e.a.st.UpdateMonitorTarget(t.Context(), e.a.monitorID, httpTarget); err != nil {
		t.Fatal(err)
	}
	promID, err := e.a.st.CreateMonitor(t.Context(), store.CreateMonitorParams{
		Name: "walrus prom", Group: "walrus group", Kind: monitor.KindPrometheus, Target: promTarget,
		Interval: time.Hour, Timeout: 5 * time.Second, Enabled: true, TLSMode: monitor.TLSModeTLS,
		PromQuery: "up", PromExpectedValue: "1",
	})
	if err != nil {
		t.Fatal(err)
	}

	secrets := []string{"http-user", "http-pass", "prom-user", "prom-pass"}
	paths := []string{
		"/", "/live/snapshot", "/state-events", "/notification-events", "/status",
		fmt.Sprintf("/monitors/%d", e.a.monitorID), fmt.Sprintf("/monitors/%d", promID),
		fmt.Sprintf("/monitors/latency-history?monitor_id=%d", e.a.monitorID),
	}
	for _, path := range paths {
		rec := e.do(secReq{path: "/acme" + path, cookies: e.a.cookies["viewer"]})
		if rec.Code != http.StatusOK {
			t.Errorf("viewer %s: status %d", path, rec.Code)
			continue
		}
		for _, secret := range secrets {
			if strings.Contains(rec.Body.String(), secret) {
				t.Errorf("viewer %s contains %q", path, secret)
			}
		}
	}
	for _, path := range []string{"/settings/reports", "/settings/reports/export", "/monitors/export"} {
		rec := e.do(secReq{path: "/acme" + path, cookies: e.a.cookies["viewer"]})
		if rec.Code != http.StatusForbidden {
			t.Errorf("viewer %s: status %d, want 403", path, rec.Code)
		}
		for _, secret := range secrets {
			if strings.Contains(rec.Body.String(), secret) {
				t.Errorf("viewer %s contains %q", path, secret)
			}
		}
	}

	rec := e.do(secReq{path: "/acme/", cookies: e.a.cookies["operator"]})
	if rec.Code != http.StatusOK {
		t.Fatalf("operator board: status %d", rec.Code)
	}
	operatorBoard := rec.Body.String()
	for _, target := range []string{httpTarget, promTarget} {
		attribute := `data-target="` + target + `"`
		if !strings.Contains(operatorBoard, attribute) {
			t.Errorf("operator edit button lost raw target %q", target)
		}
		operatorBoard = strings.ReplaceAll(operatorBoard, attribute, `data-target=""`)
	}
	for _, secret := range secrets {
		if strings.Contains(operatorBoard, secret) {
			t.Errorf("operator board displays %q outside the edit target", secret)
		}
	}
	for _, id := range []int64{e.a.monitorID, promID} {
		rec := e.do(secReq{path: fmt.Sprintf("/acme/monitors/%d", id), cookies: e.a.cookies["operator"]})
		for _, secret := range secrets {
			if strings.Contains(rec.Body.String(), secret) {
				t.Errorf("operator detail %d contains %q", id, secret)
			}
		}
	}
}
