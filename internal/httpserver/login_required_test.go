package httpserver

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"goup/internal/auth"
	"goup/internal/config"
)

// Every tenant route needs a login or an API token, whatever GOUP_AUTH_MODE says.
// The routes are read from the source so that new ones are covered automatically.
func TestTenantRoutesRequireLoginInEveryAuthMode(t *testing.T) {
	routes := sourceRoutes(t, "buildAppMux", 50)
	env := newStatusTestEnv(t)

	for m, mode := range []config.AuthMode{config.AuthModeDisabled, config.AuthModeLocal, config.AuthModeOIDC} {
		env.s.cfg.Auth.Mode = mode
		mux := env.s.buildAppMux()
		for i, route := range routes {
			path := routeWildcard.ReplaceAllString(route[1], "1")
			if path == "/auth/logout" {
				continue
			}
			methods := []string{route[0]}
			if route[0] == "" {
				methods = []string{http.MethodGet, http.MethodPost}
			}
			for _, method := range methods {
				rec := httptest.NewRecorder()
				req := requestWithTenantSlug(httptest.NewRequest(method, path, nil), "acme")
				req.RemoteAddr = fmt.Sprintf("10.0.%d.%d:1", m, i) // keep clear of the per-IP token lockout
				mux.ServeHTTP(rec, requestWithTenantID(req, env.tenantID))
				toLogin := rec.Code == http.StatusSeeOther && rec.Header().Get("Location") == "/acme/login"
				if strings.HasPrefix(path, "/api/v1/") {
					toLogin = rec.Code == http.StatusUnauthorized
				}
				if !toLogin {
					t.Errorf("mode %s: %s %s = %d %q", mode, method, path, rec.Code, rec.Header().Get("Location"))
				}
			}
		}
	}
}

// The role checks run after requireAuth, but must not let a request through on their own,
// for example when the session is revoked between the two checks.
func TestRoleChecksRejectMissingSession(t *testing.T) {
	s := &Server{sessions: auth.NewSessionManager([]byte(strings.Repeat("k", 32)), false)}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	for name, handler := range map[string]http.Handler{
		"admin": s.requireAdminWhenAuth(next), "operator": s.requireOperatorWhenAuth(next),
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/monitors/save", nil))
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s: status = %d, want 403", name, rec.Code)
		}
	}
}
