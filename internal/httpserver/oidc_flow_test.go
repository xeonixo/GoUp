package httpserver

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeIssuer is an OpenID provider with discovery, JWKS and token endpoint. A login is
// approved by calling approve instead of visiting its authorization page.
type fakeIssuer struct {
	t   *testing.T
	srv *httptest.Server
	key *rsa.PrivateKey

	mu    sync.Mutex
	codes map[string]issuedCode
}

type issuedCode struct {
	idToken, clientID, redirectURI string
}

const oidcSecret = "client-secret-value"

func newFakeIssuer(t *testing.T) *fakeIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIssuer{t: t, key: key, codes: map[string]issuedCode{}}
	mux := http.NewServeMux()
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]any{"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/auth", "token_endpoint": f.srv.URL + "/token",
			"jwks_uri": f.srv.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]any{"keys": []any{map[string]string{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k1",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		id, secret, ok := r.BasicAuth()
		if !ok {
			id, secret = r.FormValue("client_id"), r.FormValue("client_secret")
		}
		f.mu.Lock()
		code, known := f.codes[r.FormValue("code")]
		delete(f.codes, r.FormValue("code")) // a code works once
		f.mu.Unlock()
		if !known || id != code.clientID || secret != oidcSecret || r.FormValue("redirect_uri") != code.redirectURI {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		reply(w, map[string]any{"access_token": "x", "token_type": "Bearer", "expires_in": 60, "id_token": code.idToken})
	})
	return f
}

func (f *fakeIssuer) sign(key *rsa.PrivateKey, claims map[string]any) string {
	payload, err := json.Marshal(claims)
	if err != nil {
		f.t.Fatal(err)
	}
	token := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"k1"}`)) + "." + base64.RawURLEncoding.EncodeToString(payload)
	sum := sha256.Sum256([]byte(token))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		f.t.Fatal(err)
	}
	return token + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// approve plays the part of the user at the provider: it takes the address GoUp redirected to
// and returns the callback parameters. change may alter the claims of the ID token.
func (f *fakeIssuer) approve(authURL string, key *rsa.PrivateKey, change func(claims map[string]any)) url.Values {
	f.t.Helper()
	u, err := url.Parse(authURL)
	if err != nil || !strings.HasPrefix(authURL, f.srv.URL+"/auth?") {
		f.t.Fatalf("redirect to %q", authURL)
	}
	q := u.Query()
	claims := map[string]any{"iss": f.srv.URL, "aud": q.Get("client_id"), "sub": "subject-1", "nonce": q.Get("nonce"),
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
		"email": "sam@allowed.example", "email_verified": true, "name": "Sam", "groups": []string{"ops"}}
	if change != nil {
		change(claims)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	code := fmt.Sprintf("code-%d", len(f.codes)+int(time.Now().UnixNano()))
	f.codes[code] = issuedCode{idToken: f.sign(key, claims), clientID: q.Get("client_id"), redirectURI: q.Get("redirect_uri")}
	return url.Values{"state": {q.Get("state")}, "code": {code}}
}

// begin starts the login at a tenant and returns the provider address and the cookies.
func (e *secEnv) beginOIDC(slug string) (string, []*http.Cookie) {
	e.t.Helper()
	rec := e.do(secReq{path: "/" + slug + "/auth/login?provider=sso"})
	if rec.Code != http.StatusFound {
		e.t.Fatalf("begin at %s = %d %s", slug, rec.Code, rec.Body)
	}
	return rec.Header().Get("Location"), rec.Result().Cookies()
}

// finish calls the callback and returns the session cookies, nil if the login was refused.
func (e *secEnv) finishOIDC(slug string, params url.Values, cookies []*http.Cookie) []*http.Cookie {
	e.t.Helper()
	rec := e.do(secReq{path: "/" + slug + "/auth/callback?" + params.Encode(), cookies: cookies})
	var session []*http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "goup_session" && c.Value != "" {
			session = append(session, c)
		}
	}
	want := "/" + slug + "/"
	if session == nil {
		want = "/" + slug + "/login?error="
	}
	if location := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || !strings.HasPrefix(location, want) {
		e.t.Errorf("callback = %d %q, session: %v", rec.Code, location, session != nil)
	}
	return session
}

// newOIDCEnv has both tenants at the same provider with the same client, the case in which only
// GoUp itself keeps them apart.
func newOIDCEnv(t *testing.T) (*secEnv, *fakeIssuer) {
	t.Helper()
	e, issuer := newSecEnv(t), newFakeIssuer(t)
	for _, tn := range []*secTenant{e.a, e.b} {
		if _, err := e.cp.UpsertAuthProvider(t.Context(), tn.ID, "sso", "oidc", "SSO", issuer.srv.URL, "goup-client"); err != nil {
			t.Fatal(err)
		}
		if err := e.cp.UpdateAuthProviderSecret(t.Context(), tn.ID, "sso", oidcSecret); err != nil {
			t.Fatal(err)
		}
		if err := e.cp.UpdateAuthProviderPolicy(t.Context(), tn.ID, "sso", "viewer", "allowed.example", "ops", true); err != nil {
			t.Fatal(err)
		}
	}
	return e, issuer
}

func TestOIDCCallbackClearsEphemeralCookiesBeforeResponse(t *testing.T) {
	for _, tc := range []struct {
		name       string
		wrongState bool
	}{
		{name: "success"},
		{name: "failure", wrongState: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, issuer := newOIDCEnv(t)
			authURL, cookies := e.beginOIDC("acme")
			params := issuer.approve(authURL, issuer.key, nil)
			if tc.wrongState {
				params.Set("state", "wrong-state")
			}
			rec := e.do(secReq{path: "/acme/auth/callback?" + params.Encode(), cookies: cookies})

			want := map[string]bool{
				"goup_oidc_state_acme":    true,
				"goup_oidc_nonce_acme":    true,
				"goup_oidc_provider_acme": true,
			}
			for _, cookie := range rec.Result().Cookies() {
				if want[cookie.Name] && cookie.Value == "" && cookie.MaxAge < 0 {
					delete(want, cookie.Name)
				}
			}
			for name := range want {
				t.Errorf("ephemeral cookie %s was not cleared in the response", name)
			}
		})
	}
}

func TestOIDCLogin(t *testing.T) {
	t.Parallel()
	e, issuer := newOIDCEnv(t)
	before := e.dump(e.a)
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	set := func(name string, value any) func(map[string]any) {
		return func(claims map[string]any) { claims[name] = value }
	}
	for name, tc := range map[string]struct {
		claims   func(map[string]any)
		key      *rsa.PrivateKey
		callback func(url.Values)
		cookies  func([]*http.Cookie) []*http.Cookie
	}{
		"wrong state":       {callback: func(v url.Values) { v.Set("state", "other") }},
		"no state":          {callback: func(v url.Values) { v.Del("state") }},
		"no cookies":        {cookies: func([]*http.Cookie) []*http.Cookie { return nil }},
		"unknown code":      {callback: func(v url.Values) { v.Set("code", "other") }},
		"wrong nonce":       {claims: set("nonce", "other")},
		"no nonce":          {claims: func(c map[string]any) { delete(c, "nonce") }},
		"wrong audience":    {claims: set("aud", "other-client")},
		"wrong issuer":      {claims: set("iss", "https://other.example")},
		"expired token":     {claims: set("exp", time.Now().Add(-10*time.Minute).Unix())},
		"wrong signature":   {key: otherKey},
		"foreign domain":    {claims: set("email", "sam@evil.example")},
		"domain as suffix":  {claims: set("email", "sam@not-allowed.example")},
		"no email":          {claims: func(c map[string]any) { delete(c, "email") }},
		"unverified email":  {claims: set("email_verified", false)},
		"group missing":     {claims: set("groups", []string{"guests"})},
		"provider's denial": {callback: func(v url.Values) { v.Del("code"); v.Set("error", "access_denied") }},
	} {
		key := issuer.key
		if tc.key != nil {
			key = tc.key
		}
		authURL, cookies := e.beginOIDC("acme")
		params := issuer.approve(authURL, key, tc.claims)
		if tc.callback != nil {
			tc.callback(params)
		}
		if tc.cookies != nil {
			cookies = tc.cookies(cookies)
		}
		if e.finishOIDC("acme", params, cookies) != nil {
			t.Errorf("%s: login accepted", name)
		}
	}
	if after := e.dump(e.a); after != before {
		t.Errorf("a refused login created something: %s", firstDiff(before, after))
	}

	authURL, cookies := e.beginOIDC("acme")
	params := issuer.approve(authURL, issuer.key, nil)
	session := e.finishOIDC("acme", params, cookies)
	if session == nil || !e.signedIn("acme", session) {
		t.Fatal("valid login refused")
	}
	if rec := e.do(secReq{path: "/acme/settings/reports", cookies: session}); rec.Code != http.StatusForbidden {
		t.Errorf("a new user has more than the default role viewer: %d", rec.Code)
	}
	if e.finishOIDC("acme", params, cookies) != nil {
		t.Error("the callback works twice")
	}

	// A removed user stays out, although the provider still approves.
	users, err := e.cp.ListTenantUsers(t.Context(), e.a.ID)
	if err != nil || len(users) != 1 {
		t.Fatalf("users: %v %v", users, err)
	}
	if err := e.cp.RemoveUserFromTenant(t.Context(), e.a.ID, users[0].UserID); err != nil {
		t.Fatal(err)
	}
	if e.signedIn("acme", session) {
		t.Error("the session of the removed user still works")
	}
	authURL, cookies = e.beginOIDC("acme")
	if e.finishOIDC("acme", issuer.approve(authURL, issuer.key, nil), cookies) != nil {
		t.Error("the removed user can sign in again")
	}
}

func TestOIDCCallbackOfOtherTenant(t *testing.T) {
	t.Parallel()
	e, issuer := newOIDCEnv(t)
	before := e.dump(e.b)
	authURL, cookies := e.beginOIDC("acme")
	if e.finishOIDC("globex", issuer.approve(authURL, issuer.key, nil), cookies) != nil {
		t.Error("a login started at acme is completed at globex")
	}
	// Even with the cookies renamed the code is bound to the callback address of acme.
	authURL, cookies = e.beginOIDC("acme")
	for _, c := range cookies {
		c.Name = strings.ReplaceAll(c.Name, "acme", "globex")
	}
	if e.finishOIDC("globex", issuer.approve(authURL, issuer.key, nil), cookies) != nil {
		t.Error("a code issued for acme is accepted at globex")
	}
	if after := e.dump(e.b); after != before {
		t.Errorf("globex was changed: %s", firstDiff(before, after))
	}

	// Signing in at acme is no login to globex, and the same person is a separate user there.
	authURL, cookies = e.beginOIDC("acme")
	session := e.finishOIDC("acme", issuer.approve(authURL, issuer.key, nil), cookies)
	if session == nil || e.signedIn("globex", session) {
		t.Errorf("session of acme: %v, opens globex: %v", session != nil, e.signedIn("globex", session))
	}
	authURL, cookies = e.beginOIDC("globex")
	if session := e.finishOIDC("globex", issuer.approve(authURL, issuer.key, nil), cookies); session == nil || !e.signedIn("globex", session) {
		t.Error("control: login at globex does not work")
	}
}

// The email address in the token is not proof of being an existing local user.
func TestOIDCLoginDoesNotTakeOverLocalUser(t *testing.T) {
	t.Parallel()
	e, issuer := newOIDCEnv(t)
	admin := e.addUser(e.a, "admin")
	if err := e.cp.UpdateAuthProviderPolicy(t.Context(), e.a.ID, "sso", "viewer", "", "", false); err != nil {
		t.Fatal(err)
	}
	authURL, cookies := e.beginOIDC("acme")
	session := e.finishOIDC("acme", issuer.approve(authURL, issuer.key, func(claims map[string]any) {
		claims["email"], claims["email_verified"] = admin.Email, false
	}), cookies)
	if session == nil {
		t.Fatal("login refused")
	}
	if rec := e.do(secReq{path: "/acme/settings/users", cookies: session}); rec.Code != http.StatusForbidden {
		t.Errorf("signed in with the admin's email address: %d, want 403", rec.Code)
	}
}

// The session issued by an SSO login must be the remembered 30-day session:
// the login page has no "remember me" checkbox next to the OIDC buttons, so the
// callback always grants RememberedSessionLifetime.
func TestOIDCLoginSessionIsRemembered(t *testing.T) {
	t.Parallel()
	e, issuer := newOIDCEnv(t)
	authURL, cookies := e.beginOIDC("acme")
	session := e.finishOIDC("acme", issuer.approve(authURL, issuer.key, nil), cookies)
	if session == nil {
		t.Fatal("login refused")
	}
	var cookie *http.Cookie
	for _, c := range session {
		if c.Name == "goup_session" {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("no session cookie")
	}
	if cookie.Expires.IsZero() || cookie.MaxAge < int((29*24*time.Hour).Seconds()) {
		t.Fatalf("SSO session must be a persistent 30 day cookie: expires=%v maxage=%d", cookie.Expires, cookie.MaxAge)
	}
}

// Deleting a provider in the settings only marks it as disabled. Nobody may sign in through it.
func TestOIDCDeletedProviderIsClosed(t *testing.T) {
	t.Parallel()
	e, issuer := newOIDCEnv(t)
	e.addUser(e.a, "admin")
	started, cookies := e.beginOIDC("acme")
	rec := e.do(secReq{method: http.MethodPost, path: "/acme/settings/providers/sso/delete", cookies: e.a.cookies["admin"]})
	if !strings.Contains(rec.Header().Get("Location"), "notice=") {
		t.Fatalf("delete provider = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := e.do(secReq{path: "/acme/auth/login?provider=sso"}); strings.HasPrefix(rec.Header().Get("Location"), issuer.srv.URL) {
		t.Error("a login through the deleted provider can be started")
	}
	rec = e.do(secReq{path: "/acme/auth/callback?" + issuer.approve(started, issuer.key, nil).Encode(), cookies: cookies})
	for _, c := range rec.Result().Cookies() {
		if c.Name == "goup_session" && c.Value != "" {
			t.Error("a login through the deleted provider succeeds")
		}
	}
}
