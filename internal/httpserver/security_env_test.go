package httpserver

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"goup/internal/auth"
	"goup/internal/config"
	"goup/internal/monitor"
	webhooknotify "goup/internal/notify/webhook"
	store "goup/internal/store/sqlite"
)

const (
	secBaseURL  = "http://example.test"
	secPassword = "a-long-password-123"
)

// secTenant is one tenant with a full set of objects. Everything readable that belongs to it
// contains mark, so a response can be searched for data of the wrong tenant. The slug does not.
type secTenant struct {
	store.Tenant
	mark        string
	st          *store.Store
	users       map[string]store.LocalUser // by role
	cookies     map[string][]*http.Cookie  // by role
	monitorID   int64                      // HTTP monitor with secret request headers
	heartbeatID int64
	remoteID    int64 // monitor run by the remote node
	heartbeat   string
	webhookID   int64
	windowID    int64
	node        store.RemoteNode
	bootstrap   string
	nodeToken   string
	tokens      map[string]string // API tokens by scope
	tokenIDs    map[string]int64
}

// secEnv is the complete server as started by the app, with two tenants.
type secEnv struct {
	t    *testing.T
	s    *Server
	cp   *store.ControlPlaneStore
	cpDB string
	a, b *secTenant
	reqs int
}

func newSecEnv(t *testing.T) *secEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	e := &secEnv{t: t, cpDB: filepath.Join(dir, "controlplane.db")}
	var err error
	if e.cp, err = store.OpenControlPlane(ctx, e.cpDB); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.cp.Close() })
	if err := e.cp.ConfigureSecretKey(strings.Repeat("s", 32)); err != nil {
		t.Fatal(err)
	}
	open := func(slug, mark string) *secTenant {
		path := filepath.Join(dir, slug+".db")
		tenant, err := e.cp.CreateTenant(ctx, slug, mark+" Inc", path)
		if err != nil {
			t.Fatal(err)
		}
		st, err := store.Open(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		return &secTenant{Tenant: tenant, mark: mark, st: st, users: map[string]store.LocalUser{},
			cookies: map[string][]*http.Cookie{}, tokens: map[string]string{}, tokenIDs: map[string]int64{}}
	}
	e.a, e.b = open("acme", "walrus"), open("globex", "zebra")
	manager := store.NewTenantStoreManager(e.cp, e.a.Tenant, e.a.st)
	t.Cleanup(func() { manager.Close() })

	e.s, err = New(Dependencies{
		Config: config.Config{
			BaseURL: secBaseURL, DataDir: dir, ControlPlaneDBPath: e.cpDB,
			SessionKey: strings.Repeat("k", 32), SetupToken: "the-setup-token",
			AllowPrivateIntegrations: true, // the fake OIDC issuer listens on loopback
		},
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		Store:          e.a.st,
		ControlStore:   e.cp,
		AdminCookieKey: strings.Repeat("a", 32),
		TenantStores:   manager,
		DefaultTenant:  e.a.Tenant,
		Sessions:       auth.NewSessionManager([]byte(strings.Repeat("k", 32)), false),
		RunnerLookup:   func(int64) *monitor.Runner { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	// Loaded already, so that the icon search never asks the network.
	e.s.iconIndex = []dashboardIconEntry{{Slug: "test", Label: "Test", SearchText: "test", Value: "test"}}
	return e
}

func (e *secEnv) addUser(tn *secTenant, role string) store.LocalUser {
	e.t.Helper()
	ctx := context.Background()
	if _, err := e.cp.UpsertAuthProvider(ctx, tn.ID, "local-primary", "local", "Local Login", "", ""); err != nil {
		e.t.Fatal(err)
	}
	login := tn.mark + "-" + role
	user, err := e.cp.CreateLocalUserForTenant(ctx, tn.ID, login, secPassword, login+"@example.com", login, role)
	if err != nil {
		e.t.Fatal(err)
	}
	tn.users[role] = user
	tn.cookies[role] = e.session(tn.ID, tn.Slug, user.UserID, role)
	return user
}

// session signs a session as the login does. ID and slug are separate so that tests can
// present a session whose parts contradict each other.
func (e *secEnv) session(tenantID int64, slug string, userID int64, role string) []*http.Cookie {
	e.t.Helper()
	version, err := e.cp.GetTenantMembershipSessionVersion(context.Background(), tenantID, userID)
	if err != nil {
		e.t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	if err := e.s.sessions.Set(rec, auth.UserSession{
		UserID: userID, TenantID: tenantID, TenantSlug: slug, Role: role,
		SessionVersion: version, ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		e.t.Fatal(err)
	}
	return rec.Result().Cookies()
}

// seed fills a tenant. extra monitors are created first: IDs count per tenant database, so the
// tenant with more of them has IDs that do not exist in the other one.
func (e *secEnv) seed(tn *secTenant, extra int) {
	e.t.Helper()
	ctx := context.Background()
	must := func(err error) {
		e.t.Helper()
		if err != nil {
			e.t.Fatal(err)
		}
	}
	add := func(p store.CreateMonitorParams) int64 {
		p.Name, p.Group = tn.mark+" "+p.Name, tn.mark+" group"
		p.Interval, p.Timeout, p.Enabled = time.Hour, 5*time.Second, true
		id, err := tn.st.CreateMonitor(ctx, p)
		must(err)
		return id
	}
	web := func(name string) store.CreateMonitorParams {
		return store.CreateMonitorParams{Name: name, Kind: monitor.KindHTTPS, TLSMode: monitor.TLSModeTLS,
			Target: "https://" + tn.mark + ".invalid"}
	}
	for i := range extra {
		add(web(fmt.Sprintf("extra %d", i)))
	}
	p := web("web")
	p.RequestHeaders, p.RequestBody = "Authorization: Bearer "+tn.mark+"-header-secret", tn.mark+"-body-secret"
	tn.monitorID = add(p)
	tn.heartbeatID = add(store.CreateMonitorParams{Name: "heartbeat", Kind: monitor.KindHeartbeat})
	snap, err := tn.st.GetMonitorSnapshot(ctx, tn.heartbeatID)
	must(err)
	tn.heartbeat = snap.Monitor.HeartbeatToken

	tn.node, tn.bootstrap, err = e.cp.CreateRemoteNode(ctx, tn.ID, tn.mark+" node", 120)
	must(err)
	tn.nodeToken, _, err = e.cp.IssueRemoteNodeAccessToken(ctx, tn.node.ID, time.Hour)
	must(err)
	must(e.cp.UpdateRemoteNodeAgentVersion(ctx, tn.node.ID, tn.mark, time.Now().UTC()))
	p = web("remote")
	p.ExecutorKind, p.ExecutorRef = "remote", tn.node.NodeID
	tn.remoteID = add(p)

	now := time.Now().UTC()
	for _, id := range []int64{tn.monitorID, tn.heartbeatID, tn.remoteID} {
		for i, status := range []monitor.Status{monitor.StatusUp, monitor.StatusDown} {
			at := now.Add(time.Duration(i-3) * time.Hour)
			must(tn.st.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, CheckedAt: at, Status: status,
				Latency: time.Millisecond, Message: tn.mark + " result"}))
			must(tn.st.RecordMonitorState(ctx, id, status, tn.mark+" result", at))
		}
	}

	for range extra + 1 {
		tn.webhookID, err = tn.st.UpsertWebhookEndpoint(ctx, store.WebhookEndpoint{
			Name: tn.mark + " hook", URL: "https://" + tn.mark + "-hook.invalid/x", Enabled: true})
		must(err)
		tn.windowID, err = tn.st.CreateMaintenanceWindow(ctx, monitor.MaintenanceWindow{
			Title: tn.mark + " window", StartsAt: now.Add(time.Hour), EndsAt: now.Add(2 * time.Hour),
			Recurrence: monitor.RecurrenceNone, Scope: monitor.MaintenanceScopeAll})
		must(err)
	}
	must(e.cp.SaveTenantNotificationEndpointSecret(ctx, tn.ID, tn.webhookID, webhooknotify.NotificationKind, tn.mark+"-hook-secret"))

	for _, scope := range []string{store.APITokenScopeMetrics, store.APITokenScopeMonitorsRead, store.APITokenScopeMonitorsWrite} {
		plain, token, err := e.cp.CreateAPIToken(ctx, tn.ID, tn.mark+" "+scope, scope, tn.mark, 0, 0)
		must(err)
		tn.tokens[scope], tn.tokenIDs[scope] = plain, token.ID
	}
	must(tn.st.SaveStatusPageSettings(ctx, store.StatusPageSettings{Enabled: true, Title: tn.mark + " status"},
		[]store.StatusPageMonitor{{MonitorID: tn.monitorID, DisplayName: tn.mark + " public"}}))

	icons := filepath.Join(e.s.cfg.DataDir, "icons", tn.Slug)
	must(os.MkdirAll(icons, 0o755))
	must(os.WriteFile(filepath.Join(icons, tn.mark+".png"), []byte("\x89PNG\r\n\x1a\n"+tn.mark), 0o644))
}

type secReq struct {
	method, path string
	form         url.Values
	json         string
	multipart    bool // send form as multipart/form-data
	cookies      []*http.Cookie
	bearer       string
	ip           string // default: a new address per request, clear of the per-IP lockouts
	host         string
}

// do sends a request through the complete middleware chain.
func (e *secEnv) do(q secReq) *httptest.ResponseRecorder {
	e.t.Helper()
	if q.method == "" {
		q.method = http.MethodGet
	}
	body, contentType := q.json, "application/json"
	if q.json == "" && q.method != http.MethodGet {
		body, contentType = q.form.Encode(), "application/x-www-form-urlencoded"
	}
	if q.multipart {
		var buf strings.Builder
		w := multipart.NewWriter(&buf)
		for key, values := range q.form {
			for _, value := range values {
				_ = w.WriteField(key, value)
			}
		}
		_ = w.Close()
		body, contentType = buf.String(), w.FormDataContentType()
	}
	req := httptest.NewRequest(q.method, secBaseURL+q.path, strings.NewReader(body))
	req.Header.Set("Origin", secBaseURL)
	if body != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if q.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+q.bearer)
	}
	if q.host != "" {
		req.Host = q.host
	}
	for _, c := range q.cookies {
		req.AddCookie(c)
	}
	e.reqs++
	if q.ip == "" {
		q.ip = fmt.Sprintf("10.%d.%d.%d", e.reqs>>16&255, e.reqs>>8&255, e.reqs&255)
	}
	req.RemoteAddr = q.ip + ":1234"
	rec := httptest.NewRecorder()
	e.s.handler.ServeHTTP(rec, req)
	return rec
}

// dump returns every row a tenant owns, in its own database and in the control plane.
func (e *secEnv) dump(tn *secTenant) string {
	e.t.Helper()
	var out strings.Builder
	query := func(path string, tables func(name string, hasTenantID bool) string) {
		db, err := sql.Open("sqlite", path)
		if err != nil {
			e.t.Fatal(err)
		}
		defer db.Close()
		names := e.rows(db, `SELECT name FROM sqlite_master WHERE type='table' ORDER BY name`)
		for _, name := range names {
			columns := strings.Join(e.rows(db, `SELECT name FROM pragma_table_info('`+name+`')`), " ")
			if where := tables(name, strings.Contains(" "+columns+" ", " tenant_id ")); where != "" {
				fmt.Fprintf(&out, "%s: %s\n", name, strings.Join(e.rows(db, `SELECT * FROM "`+name+`" `+where), "\n  "))
			}
		}
	}
	query(tn.DBPath, func(string, bool) string { return "WHERE 1" })
	query(e.cpDB, func(name string, hasTenantID bool) string {
		switch {
		case hasTenantID:
			return fmt.Sprintf("WHERE tenant_id = %d", tn.ID)
		case name == "tenants":
			return fmt.Sprintf("WHERE id = %d", tn.ID)
		case name == "users":
			return fmt.Sprintf("WHERE id IN (SELECT user_id FROM tenant_memberships WHERE tenant_id = %d)", tn.ID)
		}
		return ""
	})
	return out.String()
}

func (e *secEnv) rows(db *sql.DB, query string) []string {
	e.t.Helper()
	rows, err := db.Query(query)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for rows.Next() {
		values := make([]any, len(columns))
		for i := range values {
			values[i] = new(sql.NullString)
		}
		if err := rows.Scan(values...); err != nil {
			e.t.Fatal(err)
		}
		cells := make([]string, len(values))
		for i, v := range values {
			cells[i] = v.(*sql.NullString).String
		}
		out = append(out, strings.Join(cells, "|"))
	}
	if err := rows.Err(); err != nil {
		e.t.Fatal(err)
	}
	return out
}

// firstDiff shows the first line in which two dumps differ.
func firstDiff(before, after string) string {
	x, y := strings.Split(before, "\n"), strings.Split(after, "\n")
	for i := range min(len(x), len(y)) {
		if x[i] != y[i] {
			return fmt.Sprintf("\n  before %s\n  after  %s", x[i], y[i])
		}
	}
	return fmt.Sprintf("%d lines before, %d after", len(x), len(y))
}

// sourceRoutes reads the routes registered in a function of routes.go, so that new routes are
// covered without anyone remembering to add them to a test.
func sourceRoutes(t *testing.T, function string, atLeast int) [][2]string {
	t.Helper()
	src, err := os.ReadFile("routes.go")
	if err != nil {
		t.Fatal(err)
	}
	_, body, ok := strings.Cut(string(src), "func (s *Server) "+function+"()")
	if !ok {
		t.Fatalf("%s not found", function)
	}
	body, _, _ = strings.Cut(body, "\n}\n")
	var routes [][2]string
	for _, m := range regexp.MustCompile(`mux\.Handle(?:Func)?\("(?:([A-Z]+) )?([^"]+)"`).FindAllStringSubmatch(body, -1) {
		routes = append(routes, [2]string{m[1], m[2]})
	}
	if len(routes) < atLeast {
		t.Fatalf("only %d routes found in %s", len(routes), function)
	}
	return routes
}
