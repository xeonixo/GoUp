package httpserver

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	store "goup/internal/store/sqlite"
)

// Removing a member ends their session, but their API tokens keep working.
// The admin who removes them has to hear about that.
func TestRemovedUserTokenWarning(t *testing.T) {
	t.Parallel()
	e := newSecEnv(t)
	e.addUser(e.a, "admin")
	user := e.addUser(e.a, "viewer")
	ctx := context.Background()
	if _, _, err := e.cp.CreateAPIToken(ctx, e.a.ID, "ci", store.APITokenScopeMonitorsWrite, "walrus-viewer", user.UserID, 0); err != nil {
		t.Fatalf("create token: %v", err)
	}

	rec := e.do(secReq{method: http.MethodPost, path: "/acme/settings/users/" + fmt.Sprint(user.UserID) + "/remove", cookies: e.a.cookies["admin"]})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("remove = %d, want redirect", rec.Code)
	}
	location := rec.Header().Get("Location")
	if !strings.Contains(location, "tokens=1") {
		t.Fatalf("redirect = %q, want the token warning", location)
	}
	page := e.do(secReq{path: "/acme/settings/users?tokens=1", cookies: e.a.cookies["admin"]})
	if body := page.Body.String(); !strings.Contains(body, "API tokens created by this person") {
		t.Fatalf("user list does not show the token warning")
	}

	// Without tokens there is nothing to warn about.
	second := e.addUser(e.a, "operator")
	rec = e.do(secReq{method: http.MethodPost, path: "/acme/settings/users/" + fmt.Sprint(second.UserID) + "/remove", cookies: e.a.cookies["admin"]})
	if location := rec.Header().Get("Location"); strings.Contains(location, "tokens=") {
		t.Fatalf("redirect = %q, want no token warning", location)
	}
}
