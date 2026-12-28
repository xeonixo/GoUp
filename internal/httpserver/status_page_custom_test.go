package httpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	store "goup/internal/store/sqlite"
)

func TestStatusPageCustomCSSInjectedAndSanitized(t *testing.T) {
	env := newStatusTestEnv(t)
	ctx := context.Background()
	if err := env.st.SaveStatusPageSettings(ctx, store.StatusPageSettings{
		Enabled: true,
		Title:   "Acme Status",
		CustomCSS: `
.status-banner{outline:2px solid #f00;}
</style><script>alert(1)</script>
<img src=x>
`,
	}, []store.StatusPageMonitor{{MonitorID: env.upID, DisplayName: "Online Shop"}}); err != nil {
		t.Fatal(err)
	}

	rec := env.get("/acme/status")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	// The CSP blocks inline styles, so the page must link the stylesheet.
	if body := rec.Body.String(); strings.Contains(body, "<style") || !strings.Contains(body, `href="/acme/status/brand.css"`) {
		t.Fatalf("expected a stylesheet link and no inline style, got: %s", body)
	}

	rec = env.get("/acme/status/brand.css")
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("brand.css = %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	css := rec.Body.String()
	if !strings.Contains(css, ".status-banner{outline:2px solid #f00;}") {
		t.Fatalf("custom CSS missing: %s", css)
	}
	if strings.Contains(css, "<") || strings.Contains(css, "--status-brand") {
		t.Fatalf("unexpected content in custom CSS: %s", css)
	}
}

func TestStatusPageCustomDomainHostMapping(t *testing.T) {
	env := newStatusTestEnv(t)
	ctx := context.Background()
	if err := env.st.SaveStatusPageSettings(ctx, store.StatusPageSettings{
		Enabled:      true,
		Title:        "Acme Status",
		CustomDomain: "status.acme.example",
		CustomCSS:    ".status-page{--accent:#123456;}",
	}, []store.StatusPageMonitor{{MonitorID: env.upID, DisplayName: "Online Shop"}}); err != nil {
		t.Fatal(err)
	}

	getHost := func(path, host string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = host
		rec := httptest.NewRecorder()
		env.s.handleRoot(rec, req)
		return rec
	}

	for _, path := range []string{"/", "/status"} {
		rec := getHost(path, "status.acme.example")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s host status = %d body=%s", path, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if !strings.Contains(body, "Acme Status") || !strings.Contains(body, "Online Shop") {
			t.Fatalf("%s missing status content: %s", path, body)
		}
		if strings.Contains(body, "/acme/status") {
			t.Fatalf("%s still uses slug paths on custom domain: %s", path, body)
		}
		if !strings.Contains(body, "/status/feed.xml") {
			t.Fatalf("%s missing slug-free feed path", path)
		}
		if !strings.Contains(body, `href="/status/brand.css"`) {
			t.Fatalf("%s missing custom css", path)
		}
	}

	if rec := getHost("/status/brand.css", "status.acme.example"); !strings.Contains(rec.Body.String(), ".status-page{--accent:#123456;}") {
		t.Fatalf("custom domain brand.css = %d %s", rec.Code, rec.Body.String())
	}

	// Unknown host must not map to the tenant status page.
	if rec := getHost("/", "other.example"); rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), "Acme Status") {
		t.Fatal("unexpected status page for unrelated host")
	}

	// Disabled page stops custom-domain hosting.
	if err := env.st.SaveStatusPageSettings(ctx, store.StatusPageSettings{
		Enabled: false, Title: "Acme Status", CustomDomain: "status.acme.example",
	}, []store.StatusPageMonitor{{MonitorID: env.upID, DisplayName: "Online Shop"}}); err != nil {
		t.Fatal(err)
	}
	env.s.statusCache.invalidate()
	if rec := getHost("/", "status.acme.example"); rec.Code != http.StatusNotFound {
		t.Fatalf("disabled custom domain status = %d, want 404", rec.Code)
	}
}

func TestStatusPageCacheSeparatesSlugAndCustomDomain(t *testing.T) {
	for _, customFirst := range []bool{false, true} {
		name := "slug first"
		if customFirst {
			name = "custom domain first"
		}
		t.Run(name, func(t *testing.T) {
			env := newStatusTestEnv(t)
			if err := env.st.SaveStatusPageSettings(t.Context(), store.StatusPageSettings{
				Enabled: true, Title: "Acme Status", CustomDomain: "status.acme.example",
			}, []store.StatusPageMonitor{{MonitorID: env.upID, DisplayName: "Online Shop"}}); err != nil {
				t.Fatal(err)
			}
			getSlug := func() *httptest.ResponseRecorder { return env.get("/acme/status") }
			getCustom := func() *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodGet, "/", nil)
				req.Host = "status.acme.example"
				rec := httptest.NewRecorder()
				env.s.handleRoot(rec, req)
				return rec
			}
			first, second := getSlug, getCustom
			if customFirst {
				first, second = second, first
			}
			first()
			second()

			slugBody := getSlug().Body.String()
			if !strings.Contains(slugBody, `href="/acme/status/feed.xml"`) {
				t.Fatalf("slug page has wrong feed link: %s", slugBody)
			}
			customBody := getCustom().Body.String()
			if strings.Contains(customBody, "/acme/status") || !strings.Contains(customBody, `href="/status/feed.xml"`) {
				t.Fatalf("custom-domain page has wrong feed link: %s", customBody)
			}
		})
	}
}

func TestLookupTenantByStatusCustomDomainNormalizesHost(t *testing.T) {
	env := newStatusTestEnv(t)
	ctx := context.Background()
	if err := env.st.SaveStatusPageSettings(ctx, store.StatusPageSettings{
		Enabled: true, Title: "Acme Status", CustomDomain: "status.acme.example",
	}, nil); err != nil {
		t.Fatal(err)
	}
	tenant, ok := env.s.lookupTenantByStatusCustomDomain(ctx, "STATUS.ACME.EXAMPLE:443")
	if !ok {
		t.Fatal("expected host mapping")
	}
	if tenant.Slug != "acme" {
		t.Fatalf("slug = %q", tenant.Slug)
	}
	if _, ok := env.s.lookupTenantByStatusCustomDomain(ctx, "nope.example"); ok {
		t.Fatal("unexpected mapping")
	}
}
