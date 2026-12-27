package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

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
			form: url.Values{"enabled": {"on"}, "title": {"apple status"}, "custom_domain": {domain}}})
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
	if rec := e.do(secReq{path: "/", host: "status.acme.example"}); !strings.Contains(rec.Body.String(), "apple status") {
		t.Errorf("own custom domain = %d", rec.Code)
	}
	if rec := e.do(secReq{path: "/", host: "status.globex.example"}); !strings.Contains(rec.Body.String(), "zebra status") {
		t.Errorf("custom domain of the other tenant shows %d %.200s", rec.Code, rec.Body)
	}

	// A setting stored before the check existed must not take effect either.
	if err := e.a.st.SaveStatusPageSettings(ctx, store.StatusPageSettings{Enabled: true, Title: "apple status", CustomDomain: "example.test"}, nil); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(secReq{path: "/globex/login"}); rec.Code != http.StatusOK {
		t.Errorf("login page of the other tenant = %d, want 200", rec.Code)
	}
}
