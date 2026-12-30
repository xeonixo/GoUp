package httpserver

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"goup/internal/auth"
)

// totpAt computes a code as an authenticator app does (RFC 6238), independent of the product code.
func totpAt(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha1.New, key)
	_ = binary.Write(mac, binary.BigEndian, at.Unix()/30)
	sum := mac.Sum(nil)
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[sum[19]&15:])&0x7fffffff%1000000)
}

// setupAdmin completes the first-run setup and returns the TOTP secret.
func (e *secEnv) setupAdmin(username string) string {
	e.t.Helper()
	secret, err := auth.TOTPGenerateSecret()
	if err != nil {
		e.t.Fatal(err)
	}
	rec := e.do(secReq{method: http.MethodPost, path: "/admin/setup", form: url.Values{
		"setup_token": {"the-setup-token"}, "username": {username}, "password": {secPassword}, "password_confirm": {secPassword},
		"totp_secret": {secret}, "totp_code": {totpAt(e.t, secret, time.Now())}}})
	if !strings.HasPrefix(rec.Header().Get("Location"), "/admin/access?notice=") {
		e.t.Fatalf("setup = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	return secret
}

func (e *secEnv) adminPassword(username, password, ip string) (string, []*http.Cookie) {
	rec := e.do(secReq{method: http.MethodPost, path: "/admin/access", ip: ip, form: url.Values{"username": {username}, "password": {password}}})
	return rec.Header().Get("Location"), rec.Result().Cookies()
}

func (e *secEnv) adminOTP(code, ip string, cookies []*http.Cookie) (string, []*http.Cookie) {
	rec := e.do(secReq{method: http.MethodPost, path: "/admin/access", ip: ip, cookies: cookies, form: url.Values{"otp": {code}}})
	return rec.Header().Get("Location"), rec.Result().Cookies()
}

func (e *secEnv) isAdmin(cookies []*http.Cookie) bool {
	return e.do(secReq{path: "/admin/", cookies: cookies}).Code == http.StatusOK
}

func TestAdminSetup(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	secret, err := auth.TOTPGenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string][2]string{
		"wrong token":     {"setup_token", "wrong"},
		"no token":        {"setup_token", ""},
		"no username":     {"username", " "},
		"short password":  {"password", "short"},
		"not repeated":    {"password_confirm", secPassword + "x"},
		"wrong TOTP code": {"totp_code", totpAt(t, secret, time.Now().Add(time.Hour))},
		"no TOTP secret":  {"totp_secret", ""},
	} {
		form := url.Values{"setup_token": {"the-setup-token"}, "username": {"root"}, "password": {secPassword}, "password_confirm": {secPassword},
			"totp_secret": {secret}, "totp_code": {totpAt(t, secret, time.Now())}}
		form.Set(change[0], change[1])
		rec := e.do(secReq{method: http.MethodPost, path: "/admin/setup", form: form})
		if !strings.HasPrefix(rec.Header().Get("Location"), "/admin/setup?error=") {
			t.Errorf("%s: %d %q", name, rec.Code, rec.Header().Get("Location"))
		}
		if required, err := e.cp.IsSetupRequired(t.Context()); err != nil || !required {
			t.Fatalf("%s created an admin", name)
		}
	}

	e.setupAdmin("root")
	before, err := e.cp.GetControlPlaneAdmin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// The setup cannot be repeated, not even with the right token.
	rec := e.do(secReq{method: http.MethodPost, path: "/admin/setup", form: url.Values{
		"setup_token": {"the-setup-token"}, "username": {"evil"}, "password": {secPassword}, "password_confirm": {secPassword},
		"totp_secret": {secret}, "totp_code": {totpAt(t, secret, time.Now())}}})
	after, err := e.cp.GetControlPlaneAdmin(t.Context())
	if err != nil || after != before || rec.Header().Get("Location") != "/admin/access" {
		t.Errorf("second setup: %d %q, admin %q", rec.Code, rec.Header().Get("Location"), after.Username)
	}
}

func TestAdminLogin(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	secret := e.setupAdmin("root")
	now := time.Now()

	for name, tc := range map[string][2]string{"password": {"root", "wrong-password-123"}, "username": {"toor", secPassword}} {
		if location, cookies := e.adminPassword(tc[0], tc[1], ""); !strings.HasPrefix(location, "/admin/access?error=") || len(cookies) != 0 {
			t.Errorf("wrong %s: %q %v", name, location, cookies)
		}
	}
	location, stage := e.adminPassword("root", secPassword, "")
	if location != "/admin/access?totp=1" || e.isAdmin(stage) {
		t.Fatalf("after the password: %q, admin: %v", location, e.isAdmin(stage))
	}
	for _, code := range []string{"000", "abcdef", totpAt(t, secret, now.Add(time.Hour)), totpAt(t, secret, now.Add(-time.Hour))} {
		if location, cookies := e.adminOTP(code, "", stage); !strings.Contains(location, "error=") || e.isAdmin(cookies) {
			t.Errorf("wrong code %s: %q", code, location)
		}
	}
	// The code alone is not enough.
	if location, cookies := e.adminOTP(totpAt(t, secret, now), "", nil); !strings.Contains(location, "error=") || e.isAdmin(cookies) {
		t.Errorf("code without password: %q", location)
	}
	location, cookies := e.adminOTP(totpAt(t, secret, time.Now()), "", stage)
	if location != "/admin/" || !e.isAdmin(cookies) {
		t.Fatalf("login = %q", location)
	}
	for _, c := range cookies {
		if c.Value != "" && (!c.HttpOnly || c.Path != "/admin") {
			t.Errorf("admin cookie attributes: %+v", c)
		}
	}
	e.do(secReq{method: http.MethodPost, path: "/admin/access?logout=1", cookies: cookies})
	if e.isAdmin(cookies) {
		t.Error("the session works after the logout")
	}
}

func TestAnonymousAdminLogoutDoesNotEndAdminSession(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	secret := e.setupAdmin("root")
	_, stage := e.adminPassword("root", secPassword, "")
	_, admin := e.adminOTP(totpAt(t, secret, time.Now()), "", stage)
	if !e.isAdmin(admin) {
		t.Fatal("control: admin login does not work")
	}
	// An anonymous request must only clear its own (empty) cookies, not end the admin's session.
	rec := e.do(secReq{method: http.MethodPost, path: "/admin/access?logout=1", ip: "203.0.113.9"})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("anonymous logout = %d", rec.Code)
	}
	if !e.isAdmin(admin) {
		t.Error("anonymous logout ended the admin session")
	}
	// The admin's own logout still ends the session.
	e.do(secReq{method: http.MethodPost, path: "/admin/access?logout=1", cookies: admin})
	if e.isAdmin(admin) {
		t.Error("the session works after the admin's own logout")
	}
}

func TestAdminSecurityValidatesBeforeChangingCredentials(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	oldSecret := e.setupAdmin("root")
	_, stage := e.adminPassword("root", secPassword, "")
	_, cookies := e.adminOTP(totpAt(t, oldSecret, time.Now()), "", stage)
	before, err := e.cp.GetControlPlaneAdmin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	newSecret, err := auth.TOTPGenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	const newPassword = "new-admin-password-123"
	form := url.Values{
		"current_password": {secPassword}, "new_password": {newPassword}, "new_password_confirm": {newPassword},
		"enable_totp": {"on"}, "totp_secret": {newSecret}, "totp_code": {totpAt(t, newSecret, time.Now().Add(time.Hour))},
	}
	rec := e.do(secReq{method: http.MethodPost, path: "/admin/security", cookies: cookies, form: form})
	location := rec.Header().Get("Location")
	if !strings.HasPrefix(location, "/admin/security?error=") {
		t.Fatalf("wrong TOTP redirect = %q", location)
	}
	after, err := e.cp.GetControlPlaneAdmin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("wrong TOTP changed the admin: before=%+v after=%+v", before, after)
	}
	if !e.isAdmin(cookies) {
		t.Fatal("wrong TOTP ended the current admin session")
	}
	page := e.do(secReq{path: location, cookies: cookies})
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "TOTP") {
		t.Fatalf("wrong TOTP error is not visible: %d %s", page.Code, page.Body.String())
	}

	form.Set("totp_code", totpAt(t, newSecret, time.Now()))
	rec = e.do(secReq{method: http.MethodPost, path: "/admin/security", cookies: cookies, form: form})
	if location := rec.Header().Get("Location"); !strings.HasPrefix(location, "/admin/access?notice=") {
		t.Fatalf("valid security update redirect = %q", location)
	}
	after, err = e.cp.GetControlPlaneAdmin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if after.PasswordHash == before.PasswordHash || after.TOTPSecret != newSecret || !after.TOTPEnabled {
		t.Fatalf("valid security update did not save both changes: %+v", after)
	}
	if e.isAdmin(cookies) {
		t.Fatal("valid security update did not end the old session")
	}
	location, stage = e.adminPassword("root", newPassword, "")
	if location != "/admin/access?totp=1" {
		t.Fatalf("new password login = %q", location)
	}
	location, cookies = e.adminOTP(totpAt(t, newSecret, time.Now().Add(30*time.Second)), "", stage)
	if location != "/admin/" || !e.isAdmin(cookies) {
		t.Fatalf("new TOTP login = %q, admin=%v", location, e.isAdmin(cookies))
	}
}

func TestAdminSecurityRollsBackBothChangesOnStoreError(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	oldSecret := e.setupAdmin("root")
	_, stage := e.adminPassword("root", secPassword, "")
	_, cookies := e.adminOTP(totpAt(t, oldSecret, time.Now()), "", stage)
	before, err := e.cp.GetControlPlaneAdmin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	newSecret, err := auth.TOTPGenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`CREATE TRIGGER reject_admin_totp BEFORE UPDATE OF totp_secret_ciphertext ON control_plane_admins
		BEGIN SELECT RAISE(ABORT, 'forced totp failure'); END`)
	const newPassword = "new-admin-password-123"
	rec := e.do(secReq{method: http.MethodPost, path: "/admin/security", cookies: cookies, form: url.Values{
		"current_password": {secPassword}, "new_password": {newPassword}, "new_password_confirm": {newPassword},
		"enable_totp": {"on"}, "totp_secret": {newSecret}, "totp_code": {totpAt(t, newSecret, time.Now())},
	}})
	location := rec.Header().Get("Location")
	if !strings.HasPrefix(location, "/admin/security?error=") {
		t.Fatalf("store error redirect = %q", location)
	}
	after, err := e.cp.GetControlPlaneAdmin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("store error partially changed the admin: before=%+v after=%+v", before, after)
	}
	if !e.isAdmin(cookies) {
		t.Fatal("store error ended the current admin session")
	}
	page := e.do(secReq{path: location, cookies: cookies})
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "TOTP") {
		t.Fatalf("store error is not visible: %d %s", page.Code, page.Body.String())
	}
}

func TestAdminLoginLockout(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	secret := e.setupAdmin("root")
	const ip = "198.51.100.7"
	_, stage := e.adminPassword("root", secPassword, ip)
	// Wrong codes count as well, or six digits could be tried out.
	for range adminAccessMaxFailures {
		e.adminOTP("000", ip, stage)
	}
	try := func(ip string) bool {
		_, cookies := e.adminOTP(totpAt(t, secret, time.Now()), ip, stage)
		return e.isAdmin(cookies)
	}
	if try(ip) {
		t.Fatal("the correct code is accepted during the lockout")
	}
	if location, _ := e.adminPassword("root", secPassword, ip); !strings.Contains(location, "error=") {
		t.Errorf("the correct password is accepted during the lockout: %q", location)
	}
	if !try("198.51.100.8") {
		t.Error("the lockout applies to other addresses")
	}
	e.s.adminAccessMu.Lock()
	e.s.adminTOTPCounter = 0 // time has passed, so the next code is a new one
	for key, attempt := range e.s.adminAccessAttempts {
		attempt.LockedUntil = attempt.LockedUntil.Add(-adminAccessLockout)
		attempt.WindowStart = attempt.WindowStart.Add(-adminAccessLockout)
		e.s.adminAccessAttempts[key] = attempt
	}
	e.s.adminAccessMu.Unlock()
	if !try(ip) {
		t.Error("the lockout does not end")
	}
}

// The cookie handed out between password and TOTP code must never pass as the admin session.
func TestAdminTOTPStageCookieIsNoSession(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	secret := e.setupAdmin("root")
	admin, err := e.cp.GetControlPlaneAdmin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// An admin whose name is the current session version, for example "2".
	username := fmt.Sprint(admin.SessionVersion)
	e.exec(`UPDATE control_plane_admins SET username = ?`, username)
	_, stage := e.adminPassword(username, secPassword, "")
	if len(stage) != 1 || stage[0].Name != controlPlaneTOTPCookie {
		t.Fatalf("cookies after the password: %v", stage)
	}
	if e.isAdmin([]*http.Cookie{{Name: controlPlaneCookie, Value: stage[0].Value}}) {
		t.Error("the TOTP stage cookie opens the admin area without a code")
	}
	_, cookies := e.adminOTP(totpAt(t, secret, time.Now()), "", stage)
	if !e.isAdmin(cookies) {
		t.Fatal("control: login does not work")
	}
	for _, c := range cookies {
		if c.Name == controlPlaneCookie && e.s.hasControlPlaneTOTPCookie(requestWithCookie(controlPlaneTOTPCookie, c.Value), username) {
			t.Error("the admin session passes as the TOTP stage")
		}
	}
}

func requestWithCookie(name, value string) *http.Request {
	r, _ := http.NewRequest(http.MethodGet, secBaseURL+"/admin/access", nil)
	r.AddCookie(&http.Cookie{Name: name, Value: value})
	return r
}

func TestAdminTOTPCodeWorksOnce(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	code := totpAt(t, e.setupAdmin("root"), time.Now())
	_, stage := e.adminPassword("root", secPassword, "")
	if _, cookies := e.adminOTP(code, "", stage); !e.isAdmin(cookies) {
		t.Fatal("login does not work")
	}
	if _, cookies := e.adminOTP(code, "", stage); e.isAdmin(cookies) {
		t.Error("the same code works twice")
	}
}

// No tenant user reaches the admin area, on any route.
func TestAdminRoutesNeedAdminSession(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	secret := e.setupAdmin("root")
	e.addUser(e.a, "admin")
	e.seed(e.a, 0)
	e.seed(e.b, 0)
	tenantAdmin := e.a.cookies["admin"]
	credentials := map[string]secReq{
		"nobody":                          {},
		"tenant admin":                    {cookies: tenantAdmin},
		"tenant session as admin cookie":  {cookies: []*http.Cookie{{Name: controlPlaneCookie, Value: tenantAdmin[0].Value}}},
		"admin session without signature": {cookies: []*http.Cookie{{Name: controlPlaneCookie, Value: "OTk5OTk5OTk5OXwy."}}},
		"API token":                       {bearer: e.a.tokens["monitors:write"]},
	}
	before := e.dump(e.a) + e.dump(e.b)
	routes := 0
	for _, route := range sourceRoutes(t, "routes", 50) {
		path := routeWildcard.ReplaceAllString(route[1], "1")
		if !strings.HasPrefix(path, "/admin/") || path == "/admin/setup" || path == "/admin/access" {
			continue
		}
		routes++
		for name, credential := range credentials {
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				q := credential
				q.method, q.path = method, path
				if rec := e.do(q); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/admin/access" {
					t.Errorf("%s: %s %s = %d %q", name, method, path, rec.Code, rec.Header().Get("Location"))
				}
			}
		}
	}
	if routes < 30 {
		t.Errorf("only %d admin routes checked", routes)
	}
	if after := e.dump(e.a) + e.dump(e.b); after != before {
		t.Errorf("something changed: %s", firstDiff(before, after))
	}
	if rec := e.do(secReq{path: "/metrics-internal", cookies: tenantAdmin, ip: "203.0.113.5"}); rec.Code == http.StatusOK {
		t.Error("/metrics-internal is open to other hosts")
	}

	// The other way round: an admin session is no login to a tenant.
	_, stage := e.adminPassword("root", secPassword, "")
	_, admin := e.adminOTP(totpAt(t, secret, time.Now()), "", stage)
	if !e.isAdmin(admin) {
		t.Fatal("control: admin login does not work")
	}
	if e.signedIn("acme", admin) {
		t.Error("the admin session opens a tenant")
	}
}
