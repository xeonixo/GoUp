package httpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	store "goup/internal/store/sqlite"
)

// The status page's custom domain is resolved from the Host header before any tenant path.
// A tenant that claims the address of GoUp itself, or the domain of another tenant, would
// take over requests that are not meant for it.
func TestCustomDomainCannotTakeOverOtherHosts(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	ctx := context.Background()
	e.addUser(e.a, "admin")
	e.seed(e.a, 0)
	if err := e.b.st.SaveStatusPageSettings(ctx, store.StatusPageSettings{Enabled: true, Title: "zebra status", CustomDomain: "status.globex.example"}, nil); err != nil {
		t.Fatal(err)
	}
	save := func(domain string) string {
		t.Helper()
		rec := e.do(secReq{method: http.MethodPost, path: "/acme/settings/status-page/save", cookies: e.a.cookies["admin"], multipart: true,
			form: url.Values{"enabled": {"on"}, "title": {"walrus status"}, "custom_domain": {domain}}})
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("save %q = %d", domain, rec.Code)
		}
		return rec.Header().Get("Location")
	}
	for _, domain := range []string{"example.test", "https://EXAMPLE.test:443/", "status.globex.example"} {
		if location := save(domain); !strings.Contains(location, "error=") || !strings.Contains(location, "omain") {
			t.Errorf("custom domain %q was accepted: %s", domain, location)
		}
	}
	if location := save("status.acme.example"); !strings.Contains(location, "notice=") {
		t.Errorf("own custom domain was refused: %s", location)
	}
	if rec := e.do(secReq{path: "/", host: "status.acme.example"}); !strings.Contains(rec.Body.String(), "walrus status") {
		t.Errorf("own custom domain = %d", rec.Code)
	}
	if rec := e.do(secReq{path: "/", host: "status.globex.example"}); !strings.Contains(rec.Body.String(), "zebra status") {
		t.Errorf("custom domain of the other tenant shows %d %.200s", rec.Code, rec.Body)
	}

	// A setting stored before the check existed must not take effect either.
	if err := e.a.st.SaveStatusPageSettings(ctx, store.StatusPageSettings{Enabled: true, Title: "walrus status", CustomDomain: "example.test"}, nil); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(secReq{path: "/globex/login"}); rec.Code != http.StatusOK {
		t.Errorf("login page of the other tenant = %d, want 200", rec.Code)
	}
}

// newIsolationEnv has two full tenants. The first one is the attacker; the second one has more
// objects, so that its IDs do not exist in the database of the first.
func newIsolationEnv(t *testing.T) *secEnv {
	t.Helper()
	e := newSecEnv(t)
	e.addUser(e.a, "admin")
	e.addUser(e.b, "admin")
	e.addUser(e.b, "viewer")
	e.seed(e.a, 0)
	e.seed(e.b, 4)
	if _, err := e.cp.UpsertAuthProvider(context.Background(), e.b.ID, "zebra-sso", "oidc", "zebra SSO", "https://zebra-idp.invalid", "zebra-client"); err != nil {
		t.Fatal(err)
	}
	return e
}

var routeWildcard = regexp.MustCompile(`\{[^}]+\}`)

// A login or token of one tenant opens no route of the other, whatever the route is.
func TestTenantIsolationForeignCredentialsOnEveryRoute(t *testing.T) {
	t.Parallel()
	e := newIsolationEnv(t)
	admin := e.a.users["admin"].UserID
	credentials := map[string]secReq{
		"session of A": {cookies: e.a.cookies["admin"]},
		// The slug matches, only the tenant ID gives it away.
		"session of A naming B": {cookies: e.session(e.a.ID, e.b.Slug, admin, "admin")},
		"API token of A":        {bearer: e.a.tokens[store.APITokenScopeMonitorsWrite]},
	}
	before := e.dump(e.b)
	for name, credential := range credentials {
		for _, route := range sourceRoutes(t, "buildAppMux", 50) {
			if route[1] == "/auth/logout" {
				continue // would end the session of A, and everything after it be refused for that reason
			}
			path := "/globex" + routeWildcard.ReplaceAllString(route[1], "1")
			methods := []string{route[0]}
			if route[0] == "" {
				methods = []string{http.MethodGet, http.MethodPost}
			}
			for _, method := range methods {
				q := credential
				q.method, q.path = method, path
				rec := e.do(q)
				ok := rec.Code == http.StatusSeeOther && rec.Header().Get("Location") == "/globex/login"
				if strings.HasPrefix(route[1], "/api/v1/") {
					ok = rec.Code == http.StatusUnauthorized
				}
				if !ok || strings.Contains(rec.Body.String(), "zebra") {
					t.Errorf("%s: %s %s = %d %q", name, method, path, rec.Code, rec.Header().Get("Location"))
				}
			}
		}
	}
	if !e.signedIn("acme", e.a.cookies["admin"]) {
		t.Error("control: the session of A stopped working, so the refusals above prove nothing")
	}
	for _, credential := range credentials {
		credential.method, credential.path = http.MethodPost, "/globex/auth/logout"
		e.do(credential)
	}
	if after := e.dump(e.b); after != before {
		t.Errorf("tenant B was changed: %s", firstDiff(before, after))
	}
}

// No page or export of tenant A contains anything of tenant B.
func TestTenantIsolationOwnPagesShowNoForeignData(t *testing.T) {
	t.Parallel()
	e := newIsolationEnv(t)
	shown := map[string]int{}
	for _, tn := range []*secTenant{e.a, e.b} {
		foreign := map[string]string{"walrus": "zebra", "zebra": "walrus"}[tn.mark]
		paths := []string{"/status", "/status/feed.xml", "/manifest.webmanifest", "/login",
			fmt.Sprintf("/monitors/%d", tn.monitorID), fmt.Sprintf("/monitors/export?id=%d", tn.monitorID),
			fmt.Sprintf("/monitors/latency-history?monitor_id=%d", tn.monitorID)}
		for _, route := range sourceRoutes(t, "buildAppMux", 50) {
			if (route[0] == "" || route[0] == http.MethodGet) && !strings.Contains(route[1], "{") {
				paths = append(paths, route[1])
			}
		}
		for _, path := range paths {
			q := secReq{path: "/" + tn.Slug + path, cookies: tn.cookies["admin"]}
			if strings.HasPrefix(path, "/api/") {
				q.bearer = tn.tokens[store.APITokenScopeMonitorsRead]
			}
			rec := e.do(q)
			if strings.Contains(rec.Body.String(), foreign) {
				t.Errorf("%s contains data of the other tenant", q.path)
			}
			if rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), tn.mark) {
				shown[path]++
			}
		}
	}
	// Without these the check above would prove nothing.
	for _, path := range []string{"/", "/live/snapshot", "/state-events", "/monitors/export", "/status", "/status/feed.xml",
		"/settings/users", "/settings/webhooks", "/settings/status-page", "/settings/maintenance", "/settings/maintenance/export.ics",
		"/settings/reports", "/settings/reports/export", "/settings/remote-nodes", "/settings/remote-nodes/live/snapshot", "/api/v1/monitors"} {
		if shown[path] != 2 {
			t.Errorf("%s shows the tenant's own data for %d of 2 tenants", path, shown[path])
		}
	}
}

// Object IDs of tenant B sent to the pages and the API of tenant A find nothing. The same
// requests sent to tenant B by its own admin must work, or the test would prove nothing.
func TestTenantIsolationForeignObjectIDs(t *testing.T) {
	t.Parallel()
	e := newIsolationEnv(t)
	b := e.b
	id := func(n int64) string { return fmt.Sprint(n) }
	mon, user := id(b.monitorID), id(b.users["viewer"].UserID)
	form := func(kv ...string) url.Values {
		v := url.Values{}
		for i := 0; i < len(kv); i += 2 {
			v.Add(kv[i], kv[i+1])
		}
		return v
	}
	monitorValues := form("id", mon, "name", "zebra renamed", "kind", "https", "target", "https://zebra.invalid", "http_host", "zebra.invalid",
		"https_family", "auto", "tls_mode", "tls", "interval_seconds", "60", "timeout_seconds", "5", "enabled", "on", "group", "zebra group", "executor", "local")

	reads := []string{
		"/monitors/" + mon,
		"/monitors/export?id=" + mon,
		"/icons/render?ref=upload:zebra.png",
		"/settings/local-users/" + user + "/edit",
		"/settings/providers/zebra-sso/edit",
		"/settings/maintenance?edit=" + id(b.windowID),
	}
	// Ordered: an object is changed before it is deleted.
	writes := []struct {
		path string
		form url.Values
	}{
		{"/monitors/save", monitorValues},
		{"/monitors/update-target", form("id", mon, "target", "https://zebra2.invalid")},
		{"/monitors/enabled", form("id", mon, "enabled", "0")},
		{"/monitors/heartbeat/regenerate", form("id", id(b.heartbeatID))},
		{"/monitors/reorder", form("id", id(b.heartbeatID), "group", "zebra group", "direction", "up")},
		{"/monitors/reorder", form("dragged_id", id(b.remoteID), "target_id", id(b.heartbeatID))},
		{"/monitors/bulk", form("id", mon, "action", "mute_1h")},
		{"/monitors/bulk", form("id", mon, "action", "enable")},
		{"/groups/reorder", form("group", "zebra group", "direction", "up")},
		{"/groups/reassign-executor", form("group", "zebra group", "executor", "remote:"+b.node.NodeID)},
		{"/groups/save", form("group", "zebra group", "new_name", "zebra group 2")},
		{"/settings/webhooks/save", form("id", id(b.webhookID), "name", "zebra hook 2", "url", "https://zebra-hook2.invalid/x")},
		{"/settings/webhooks/" + id(b.webhookID) + "/delete", nil},
		{"/settings/maintenance/save", form("id", id(b.windowID), "title", "zebra window 2", "starts_local", "2030-01-01T10:00", "ends_local", "2030-01-01T11:00", "recurrence", "none", "scope", "all")},
		{"/settings/maintenance/" + id(b.windowID) + "/delete", nil},
		{"/settings/status-page/tokens/" + id(b.tokenIDs[store.APITokenScopeMetrics]) + "/rotate", nil},
		{"/settings/status-page/tokens/" + id(b.tokenIDs[store.APITokenScopeMonitorsRead]) + "/revoke", nil},
		{"/settings/local-users/save", form("user_id", user, "login_name", "zebra-viewer", "email", "x@example.com", "role", "admin", "password", "another-password-1")},
		{"/settings/users/" + user + "/role", form("role", "operator")},
		{"/settings/local-users/" + user + "/delete", nil},
		{"/settings/providers/zebra-sso/delete", nil},
		{"/settings/remote-nodes/" + b.node.NodeID + "/rotate-bootstrap", nil},
		{"/settings/remote-nodes/" + b.node.NodeID + "/delete", nil},
		{"/monitors/delete", form("id", mon)},
		{"/monitors/bulk", form("id", id(b.remoteID), "action", "delete")},
		{"/groups/delete", form("group", "zebra group 2")},
	}

	api := "/api/v1/monitors/" + mon
	var dto string
	{
		rec := e.do(secReq{path: "/globex" + api, bearer: b.tokens[store.APITokenScopeMonitorsRead]})
		if dto = rec.Body.String(); rec.Code != http.StatusOK || !strings.Contains(dto, "zebra web") {
			t.Fatalf("B's own monitor = %d %s", rec.Code, dto)
		}
	}
	apiCalls := []secReq{
		{path: api}, {path: api + "/incidents"}, {path: api + "/results"},
		{method: http.MethodPost, path: api + "/check-now"},
		{method: http.MethodPut, path: api, json: strings.Replace(dto, "zebra web", "zebra api", 1)},
		{method: http.MethodDelete, path: api},
	}

	before := e.dump(b)
	foreign := func(q secReq) *httptest.ResponseRecorder {
		t.Helper()
		name := q.method + " " + q.path
		rec := e.do(q)
		if rec.Code >= 500 {
			t.Errorf("%s = %d", name, rec.Code)
		}
		if after := e.dump(b); after != before {
			t.Errorf("%s changed tenant B: %s", name, firstDiff(before, after))
			before = after
		}
		return rec
	}
	for _, path := range reads {
		if rec := foreign(secReq{path: "/acme" + path, cookies: e.a.cookies["admin"]}); strings.Contains(rec.Body.String(), "zebra") {
			t.Errorf("%s shows data of tenant B", path)
		}
	}
	for _, w := range writes {
		foreign(secReq{method: http.MethodPost, path: "/acme" + w.path, form: w.form, cookies: e.a.cookies["admin"]})
	}
	for _, path := range []string{"/settings/webhooks/" + id(b.webhookID) + "/test", "/monitors/check-now", "/settings/users/" + user + "/unblock", "/settings/users/" + user + "/remove"} {
		foreign(secReq{method: http.MethodPost, path: "/acme" + path, form: form("id", mon), cookies: e.a.cookies["admin"]})
	}
	for _, q := range apiCalls {
		q.path, q.bearer = "/acme"+q.path, e.a.tokens[store.APITokenScopeMonitorsWrite]
		if rec := foreign(q); rec.Code != http.StatusNotFound {
			t.Errorf("%s %s with B's ID = %d, want 404: %s", q.method, q.path, rec.Code, rec.Body)
		}
	}

	// Control: B's admin.
	for _, path := range reads {
		if rec := e.do(secReq{path: "/globex" + path, cookies: b.cookies["admin"]}); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "zebra") {
			t.Errorf("control: %s = %d without B's data", path, rec.Code)
		}
	}
	for _, w := range writes {
		old := e.dump(b)
		rec := e.do(secReq{method: http.MethodPost, path: "/globex" + w.path, form: w.form, cookies: b.cookies["admin"]})
		if e.dump(b) == old {
			t.Errorf("control: %s %v by B's own admin changes nothing: %d %s", w.path, w.form, rec.Code, rec.Header().Get("Location"))
		}
	}
}

func TestTenantIsolationTokensAndPublicEndpoints(t *testing.T) {
	t.Parallel()
	e := newIsolationEnv(t)
	ctx := context.Background()
	node := map[string]string{"node_id": e.a.node.NodeID, "bootstrap_key": e.b.bootstrap}
	mixedNode, _ := json.Marshal(node)
	confirmToken, err := e.b.st.UpsertPendingStatusPageSubscription(ctx, "sub@zebra.example", "en", nil)
	if err != nil {
		t.Fatal(err)
	}
	before := e.dump(e.b)
	metrics := e.a.tokens[store.APITokenScopeMetrics]
	for _, tc := range []struct {
		name string
		req  secReq
		want int
	}{
		{"metrics of B with A's token", secReq{path: "/globex/metrics", bearer: metrics}, 401},
		{"metrics of B with A's session", secReq{path: "/globex/metrics", cookies: e.a.cookies["admin"]}, 401},
		{"metrics of A with B's token", secReq{path: "/acme/metrics", bearer: e.b.tokens[store.APITokenScopeMetrics]}, 401},
		{"B's heartbeat under A", secReq{method: "POST", path: "/hb/acme/" + e.b.heartbeat}, 404},
		{"B's heartbeat failure under A", secReq{method: "POST", path: "/hb/acme/" + e.b.heartbeat + "/fail"}, 404},
		{"A's heartbeat under B", secReq{method: "POST", path: "/hb/globex/" + e.a.heartbeat}, 404},
		{"A's node with B's bootstrap key", secReq{method: "POST", path: "/node/bootstrap", json: string(mixedNode)}, 401},
		{"B's subscription confirmed at A", secReq{path: "/acme/status/subscribe/confirm?token=" + url.QueryEscape(confirmToken)}, 0},
		{"icon of B by path", secReq{path: "/acme/icons/render?ref=" + url.QueryEscape("upload:../globex/zebra.png"), cookies: e.a.cookies["admin"]}, 404},
	} {
		rec := e.do(tc.req)
		if (tc.want != 0 && rec.Code != tc.want) || strings.Contains(rec.Body.String(), "zebra") {
			t.Errorf("%s = %d, want %d: %.200s", tc.name, rec.Code, tc.want, rec.Body)
		}
	}

	// A's node sees A's monitors only, and results for B's monitors are refused.
	report := func(monitorID int64) string {
		return fmt.Sprintf(`{"results":[{"monitor_id":%d,"checked_at":%q,"status":"up","latency_ms":5,"message":"reported"}]}`,
			monitorID, time.Now().UTC().Format(time.RFC3339Nano))
	}
	rec := e.do(secReq{method: "POST", path: "/node/report", bearer: e.a.nodeToken, json: report(e.b.remoteID)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"accepted":0`) {
		t.Errorf("A's node reports for B: %d %s", rec.Code, rec.Body)
	}
	rec = e.do(secReq{method: "POST", path: "/node/poll", bearer: e.a.nodeToken, json: "{}"})
	if body := rec.Body.String(); rec.Code != http.StatusOK || !strings.Contains(body, "walrus remote") || strings.Contains(body, "zebra") {
		t.Errorf("A's node polls: %d %s", rec.Code, body)
	}
	if after := e.dump(e.b); after != before {
		t.Errorf("tenant B was changed: %s", firstDiff(before, after))
	}

	// Control: the same credentials work where they belong.
	for _, tc := range []struct {
		name    string
		req     secReq
		text    string
		changes bool
	}{
		{"metrics", secReq{path: "/globex/metrics", bearer: e.b.tokens[store.APITokenScopeMetrics]}, "zebra", false},
		{"heartbeat", secReq{method: "POST", path: "/hb/globex/" + e.b.heartbeat}, "", true},
		{"confirm", secReq{path: "/globex/status/subscribe/confirm?token=" + url.QueryEscape(confirmToken)}, "", true},
		{"report", secReq{method: "POST", path: "/node/report", bearer: e.b.nodeToken, json: report(e.b.remoteID)}, `"accepted":1`, true},
	} {
		old := e.dump(e.b)
		rec := e.do(tc.req)
		if rec.Code >= 400 || !strings.Contains(rec.Body.String(), tc.text) || (tc.changes && e.dump(e.b) == old) {
			t.Errorf("control %s = %d %.200s", tc.name, rec.Code, rec.Body)
		}
	}
}

// The status page of a tenant with restricted access needs that tenant's own access token.
func TestTenantIsolationStatusPageAccessToken(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	tokens := map[string]string{}
	for _, tn := range []*secTenant{e.a, e.b} {
		plain, hash, err := store.GenerateStatusPageAccessToken()
		if err != nil {
			t.Fatal(err)
		}
		tokens[tn.Slug] = plain
		if err := tn.st.SaveStatusPageSettings(context.Background(), store.StatusPageSettings{
			Enabled: true, Title: tn.mark + " status", AccessMode: "token", AccessTokenHash: hash}, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"/globex/status", "/globex/status/feed.xml"} {
		for name, tc := range map[string]struct {
			token string
			open  bool
		}{"none": {"", false}, "A's": {tokens["acme"], false}, "B's": {tokens["globex"], true}} {
			rec := e.do(secReq{path: path, bearer: tc.token})
			if open := rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), "zebra"); open != tc.open {
				t.Errorf("%s with %s token: open = %v, code %d", path, name, open, rec.Code)
			}
		}
	}
}

// The live endpoints are WebSockets and need a real connection.
func TestTenantIsolationLiveSockets(t *testing.T) {
	t.Parallel()
	e := newIsolationEnv(t)
	srv := httptest.NewServer(e.s.handler)
	defer srv.Close()
	dial := func(path string, cookies []*http.Cookie) (int, error) {
		header := http.Header{"Origin": {secBaseURL}}
		for _, c := range cookies {
			header.Add("Cookie", c.Name+"="+c.Value)
		}
		conn, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+path, header)
		if conn != nil {
			conn.Close()
		}
		if resp == nil {
			t.Fatalf("%s: %v", path, err)
		}
		return resp.StatusCode, err
	}
	for _, path := range []string{"/live", "/settings/remote-nodes/live"} {
		if code, err := dial("/globex"+path, e.a.cookies["admin"]); err == nil || code != http.StatusSeeOther {
			t.Errorf("%s of B with A's session: %d, %v", path, code, err)
		}
		if code, err := dial("/globex"+path, e.b.cookies["admin"]); err != nil {
			t.Errorf("control: %s of B with B's session: %d, %v", path, code, err)
		}
	}
}
