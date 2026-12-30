package httpserver

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"goup/internal/auth"
	store "goup/internal/store/sqlite"
)

// login posts the login form and returns the answer; its cookies are the session, if any.
func (e *secEnv) login(slug, user, password, ip string) *httptest.ResponseRecorder {
	return e.do(secReq{method: http.MethodPost, path: "/" + slug + "/auth/local", ip: ip,
		form: url.Values{"username": {user}, "password": {password}}})
}

// signedIn reports whether the cookies open the dashboard of a tenant.
func (e *secEnv) signedIn(slug string, cookies []*http.Cookie) bool {
	e.t.Helper()
	rec := e.do(secReq{path: "/" + slug + "/", cookies: cookies})
	if rec.Code != http.StatusOK && rec.Header().Get("Location") != "/"+slug+"/login" {
		e.t.Errorf("dashboard = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	return rec.Code == http.StatusOK
}

func (e *secEnv) exec(query string, args ...any) {
	e.t.Helper()
	db, err := sql.Open("sqlite", e.cpDB+"?_pragma=busy_timeout(5000)")
	if err != nil {
		e.t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(query, args...); err != nil {
		e.t.Fatal(err)
	}
}

func TestLocalLogin(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	user := e.addUser(e.a, "viewer")
	e.addUser(e.b, "viewer")

	rec := e.login("acme", "walrus-viewer", secPassword, "")
	cookies := rec.Result().Cookies()
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/acme/" || !e.signedIn("acme", cookies) {
		t.Fatalf("login = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	for _, c := range cookies {
		if c.Name == "goup_session" && (!c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/acme") {
			t.Errorf("session cookie attributes: %+v", c)
		}
	}
	if e.signedIn("globex", cookies) {
		t.Error("the session of acme opens globex")
	}

	for name, tc := range map[string][3]string{
		"wrong password":       {"acme", "walrus-viewer", "wrong-password-123"},
		"empty password":       {"acme", "walrus-viewer", ""},
		"unknown user":         {"acme", "nobody", secPassword},
		"user of other tenant": {"globex", "walrus-viewer", secPassword},
	} {
		rec := e.login(tc[0], tc[1], tc[2], "")
		if location := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || !strings.HasPrefix(location, "/"+tc[0]+"/login?error=") || len(rec.Result().Cookies()) != 0 {
			t.Errorf("%s: %d %q, cookies %v", name, rec.Code, location, rec.Result().Cookies())
		}
	}

	e.exec(`UPDATE tenant_memberships SET blocked = 1 WHERE user_id = ?`, user.UserID)
	if rec := e.login("acme", "walrus-viewer", secPassword, ""); len(rec.Result().Cookies()) != 0 || !strings.Contains(rec.Header().Get("Location"), "error=") {
		t.Errorf("blocked user: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if e.signedIn("acme", cookies) {
		t.Error("the session of a blocked user still works")
	}

	// Without a local provider passwords are not accepted at all.
	if err := e.cp.DeleteAuthProvider(context.Background(), e.b.ID, "local-primary"); err != nil {
		t.Fatal(err)
	}
	if rec := e.login("globex", "zebra-viewer", secPassword, ""); len(rec.Result().Cookies()) != 0 {
		t.Error("local login works although the provider is disabled")
	}
}

func TestLocalLoginLockout(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	e.addUser(e.a, "viewer")
	const ip = "198.51.100.7"
	ok := func(ip string) bool {
		return len(e.login("acme", "walrus-viewer", secPassword, ip).Result().Cookies()) > 0
	}
	for range localLoginMaxFailures {
		e.login("acme", "walrus-viewer", "wrong-password-123", ip)
	}
	if ok(ip) {
		t.Fatal("the correct password is accepted during the lockout")
	}
	if !ok("198.51.100.8") {
		t.Error("the lockout of one address locks out the user everywhere")
	}

	rewind := func(d time.Duration) {
		e.s.localLoginMu.Lock()
		defer e.s.localLoginMu.Unlock()
		for key, attempt := range e.s.localLoginAttempts {
			attempt.LockedUntil = attempt.LockedUntil.Add(-d)
			attempt.WindowStart = attempt.WindowStart.Add(-d)
			e.s.localLoginAttempts[key] = attempt
		}
	}
	rewind(localLoginLockout - time.Minute)
	if ok(ip) {
		t.Error("the lockout ends a minute early")
	}
	rewind(time.Minute)
	if !ok(ip) {
		t.Error("the lockout does not end")
	}
}

func TestForgedSessionsAreRefused(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	user := e.addUser(e.a, "viewer")
	good := e.a.cookies["viewer"]
	if !e.signedIn("acme", good) {
		t.Fatal("control: the session does not work")
	}
	sign := func(key string, change func(*auth.UserSession)) []*http.Cookie {
		session := auth.UserSession{UserID: user.UserID, TenantID: e.a.ID, TenantSlug: "acme", Role: "admin",
			SessionVersion: 1, ExpiresAt: time.Now().Add(time.Hour)}
		if v, err := e.cp.GetTenantMembershipSessionVersion(t.Context(), e.a.ID, user.UserID); err == nil {
			session.SessionVersion = v
		}
		change(&session)
		rec := httptest.NewRecorder()
		if err := auth.NewSessionManager([]byte(strings.Repeat(key, 32)), false).Set(rec, session); err != nil {
			t.Fatal(err)
		}
		return rec.Result().Cookies()
	}
	tampered := *good[0]
	tampered.Value = "A" + tampered.Value[1:]
	if tampered.Value == good[0].Value {
		tampered.Value = "B" + tampered.Value[1:]
	}
	for name, cookies := range map[string][]*http.Cookie{
		"tampered":      {&tampered},
		"foreign key":   sign("x", func(*auth.UserSession) {}),
		"expired":       sign("k", func(s *auth.UserSession) { s.ExpiresAt = time.Now().Add(-time.Second) }),
		"old version":   sign("k", func(s *auth.UserSession) { s.SessionVersion-- }),
		"no version":    sign("k", func(s *auth.UserSession) { s.SessionVersion = 0 }),
		"unknown user":  sign("k", func(s *auth.UserSession) { s.UserID = 9999 }),
		"other tenant":  sign("k", func(s *auth.UserSession) { s.TenantID = e.b.ID }),
		"other slug":    sign("k", func(s *auth.UserSession) { s.TenantSlug = "globex" }),
		"no cookie":     nil,
		"empty session": {{Name: "goup_session", Value: ""}},
	} {
		if e.signedIn("acme", cookies) {
			t.Errorf("%s: session accepted", name)
		}
	}
}

// Whatever takes rights away from a user also ends the sessions that user already has.
func TestSessionEndsWhenUserChanges(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	e.addUser(e.a, "admin")
	user := e.addUser(e.a, "viewer")
	id := fmt.Sprint(user.UserID)
	const second, third, fourth = "second-password-123", "third-password-1234", "fourth-password-123"
	var token string
	{
		hash, err := e.cp.LocalPasswordHash(t.Context(), e.a.ID, user.UserID)
		if err != nil {
			t.Fatal(err)
		}
		if token, err = e.s.signPasswordResetToken(e.a.ID, user.UserID, time.Now().Add(time.Minute), e.s.passwordFingerprint(hash)); err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range []struct {
		name, path string
		asAdmin    bool
		form       url.Values
	}{
		{"password reset", "/password-reset/confirm", false, url.Values{"token": {token}, "password": {second}, "password_confirm": {second}}},
		{"own password change", "/settings/profile/password", false, url.Values{"current_password": {second}, "new_password": {third}, "confirm_password": {third}}},
		{"password set by admin", "/settings/local-users/save", true, url.Values{"user_id": {id}, "login_name": {"walrus-viewer"}, "email": {"v@example.com"}, "role": {"viewer"}, "password": {fourth}}},
		{"role change", "/settings/users/" + id + "/role", true, url.Values{"role": {"operator"}}},
		{"logout", "/auth/logout", false, nil},
		{"removal", "/settings/users/" + id + "/remove", true, nil},
	} {
		cookies := e.session(e.a.ID, "acme", user.UserID, "viewer")
		if !e.signedIn("acme", cookies) {
			t.Fatalf("%s: control: not signed in before", step.name)
		}
		q := secReq{method: http.MethodPost, path: "/acme" + step.path, form: step.form, cookies: cookies}
		if step.asAdmin {
			q.cookies = e.a.cookies["admin"]
		}
		rec := e.do(q)
		if strings.Contains(rec.Header().Get("Location"), "error=") || rec.Code != http.StatusSeeOther {
			t.Errorf("%s failed: %d %q", step.name, rec.Code, rec.Header().Get("Location"))
		}
		if e.signedIn("acme", cookies) {
			t.Errorf("%s: the old session still works", step.name)
		}
	}
	if !e.signedIn("acme", e.a.cookies["admin"]) {
		t.Error("the session of the admin ended as well")
	}
	if rec := e.login("acme", "walrus-viewer", fourth, ""); len(rec.Result().Cookies()) != 0 {
		t.Error("a removed user can sign in")
	}
}

func TestAdminSavingOwnLocalUserStaysSignedIn(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	user := e.addUser(e.a, "admin")
	oldCookies := e.login("acme", "walrus-admin", secPassword, "").Result().Cookies()
	if !e.signedIn("acme", oldCookies) {
		t.Fatal("control: not signed in before")
	}
	rec := e.do(secReq{method: http.MethodPost, path: "/acme/settings/local-users/save", cookies: oldCookies, form: url.Values{
		"user_id": {fmt.Sprint(user.UserID)}, "login_name": {"walrus-admin"}, "email": {user.Email}, "display_name": {"New Name"}, "role": {"admin"}}})
	if rec.Code != http.StatusSeeOther || strings.Contains(rec.Header().Get("Location"), "error=") {
		t.Fatalf("save = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	newCookies := rec.Result().Cookies()
	if len(newCookies) == 0 {
		t.Fatal("save set no new cookie")
	}
	if !e.signedIn("acme", newCookies) {
		t.Error("not signed in with the new cookies")
	}
	if e.signedIn("acme", oldCookies) {
		t.Error("the old cookie still works")
	}
}

func TestPasswordResetFlow(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	ctx := context.Background()
	user := e.addUser(e.a, "viewer")
	const newPassword = "brand-new-password-1"
	hash, err := e.cp.LocalPasswordHash(ctx, e.a.ID, user.UserID)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(tenantID int64, ttl time.Duration) string {
		token, err := e.s.signPasswordResetToken(tenantID, user.UserID, time.Now().Add(ttl), e.s.passwordFingerprint(hash))
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	confirm := func(slug, token, password, repeat string) (done bool) {
		t.Helper()
		rec := e.do(secReq{method: http.MethodPost, path: "/" + slug + "/password-reset/confirm",
			form: url.Values{"token": {token}, "password": {password}, "password_confirm": {repeat}}})
		if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/"+slug+"/") {
			t.Errorf("confirm = %d %q", rec.Code, rec.Header().Get("Location"))
		}
		return strings.Contains(rec.Header().Get("Location"), "notice=")
	}
	valid, other := sign(e.a.ID, time.Minute), sign(e.a.ID, 2*time.Minute)
	before := e.dump(e.a) + e.dump(e.b)
	for name, tc := range map[string][4]string{
		"expired":             {"acme", sign(e.a.ID, -time.Second), newPassword, newPassword},
		"tampered":            {"acme", valid[:len(valid)-4] + "AAAA", newPassword, newPassword},
		"empty":               {"acme", "", newPassword, newPassword},
		"at the other tenant": {"globex", valid, newPassword, newPassword},
		"signed for other":    {"acme", sign(e.b.ID, time.Minute), newPassword, newPassword},
		"too short":           {"acme", valid, "short", "short"},
		"not repeated":        {"acme", valid, newPassword, newPassword + "x"},
	} {
		if confirm(tc[0], tc[1], tc[2], tc[3]) {
			t.Errorf("%s: reset accepted", name)
		}
	}
	if after := e.dump(e.a) + e.dump(e.b); after != before {
		t.Errorf("a refused reset changed something: %s", firstDiff(before, after))
	}

	if !confirm("acme", valid, newPassword, newPassword) {
		t.Fatal("valid reset refused")
	}
	if len(e.login("acme", "walrus-viewer", newPassword, "").Result().Cookies()) == 0 {
		t.Error("the new password does not work")
	}
	if len(e.login("acme", "walrus-viewer", secPassword, "").Result().Cookies()) != 0 {
		t.Error("the old password still works")
	}
	if confirm("acme", valid, "yet-another-password", "yet-another-password") {
		t.Error("the link works twice")
	}
	if confirm("acme", other, "yet-another-password", "yet-another-password") {
		t.Error("a second link for the old password still works")
	}
	if rec := e.do(secReq{path: "/acme/password-reset/confirm?token=" + url.QueryEscape(valid)}); rec.Code != http.StatusSeeOther {
		t.Errorf("the form of a used link = %d", rec.Code)
	}

	// Asking for a link does not reveal whether the address is known. Nothing listens on port 1.
	if err := e.cp.UpsertGlobalSMTPSettings(ctx, store.GlobalSMTPSettings{Host: "127.0.0.1", Port: 1, FromEmail: "goup@example.com", TLSMode: "none"}, "pw"); err != nil {
		t.Fatal(err)
	}
	var answers []string
	for _, email := range []string{user.Email, "nobody@example.com"} {
		rec := e.do(secReq{method: http.MethodPost, path: "/acme/password-reset/request", form: url.Values{"email": {email}}})
		answers = append(answers, fmt.Sprint(rec.Code, rec.Header().Get("Location"), rec.Body))
	}
	if answers[0] != answers[1] || !strings.Contains(answers[0], "notice=") {
		t.Errorf("answers differ:\n%s\n%s", answers[0], answers[1])
	}
}

// The login never sends the browser to another site, whatever the request asks for.
func TestLoginRedirectsStayOnSite(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	e.addUser(e.a, "viewer")
	const evil = "https://evil.example/"
	params := url.Values{}
	for _, name := range []string{"next", "redirect", "redirect_uri", "return_to", "url", "continue"} {
		params.Set(name, evil)
	}
	form := url.Values{"username": {"walrus-viewer"}, "password": {secPassword}}
	for name := range params {
		form.Set(name, evil)
	}
	query := "?" + params.Encode()
	cookies := e.a.cookies["viewer"]
	for _, q := range []secReq{
		{method: http.MethodPost, path: "/acme/auth/local" + query, form: form},
		{method: http.MethodPost, path: "/acme/auth/local" + query, form: url.Values{"username": {"x"}, "password": {"y"}}},
		{path: "/acme/auth/local" + query},
		{path: "/acme/" + query},
		{path: "/acme/settings/profile" + query},
		{path: "//evil.example/"},
		{path: "/acme//evil.example/"},
		{path: "/%2Fevil.example/"},
		{path: "/%5Cevil.example/"},
		{path: "/acme/%2F%2Fevil.example/"},
		{path: "/admin/" + query},
		{path: "/admin/access" + query},
		{path: "/auth/login" + query},
		{method: http.MethodPost, path: "/acme/auth/logout" + query, form: form, cookies: cookies},
	} {
		location := e.do(q).Header().Get("Location")
		u, err := url.Parse(location)
		if err != nil || u.IsAbs() || u.Host != "" || strings.HasPrefix(location, "//") || strings.HasPrefix(location, `/\`) {
			t.Errorf("%s %s redirects to %q", q.method, q.path, location)
		}
	}
}

// A form on another site cannot use the session of a visitor.
func TestCrossSiteRequestsAreRefused(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	e.addUser(e.a, "admin")
	e.seed(e.a, 0)
	before := e.dump(e.a)
	for name, header := range map[string]http.Header{
		"foreign origin":  {"Origin": {"https://evil.example"}},
		"null origin":     {"Origin": {"null"}},
		"foreign referer": {"Referer": {"https://evil.example/x"}},
		"neither":         {},
	} {
		req := httptest.NewRequest(http.MethodPost, secBaseURL+"/acme/monitors/delete", strings.NewReader("id="+fmt.Sprint(e.a.monitorID)))
		req.Header = header
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, c := range e.a.cookies["admin"] {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		e.s.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", name, rec.Code)
		}
	}
	if after := e.dump(e.a); after != before {
		t.Errorf("something changed: %s", firstDiff(before, after))
	}
}
