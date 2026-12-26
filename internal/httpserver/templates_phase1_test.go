package httpserver

import (
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"goup/internal/auth"
	store "goup/internal/store/sqlite"
	"goup/web"

	"golang.org/x/net/html"
)

func renderTestServer(t *testing.T) *Server {
	t.Helper()
	templates, err := parseTemplates()
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}
	catalog, err := loadTranslationCatalog(web.FS, "i18n")
	if err != nil {
		t.Fatalf("load i18n: %v", err)
	}
	return &Server{templates: templates, i18n: catalog, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func TestSecurityTemplatesRender(t *testing.T) {
	s := renderTestServer(t)
	user := &auth.UserSession{UserID: 1, Role: "admin", TenantSlug: "acme", Email: "a@example.com"}
	blocked := []store.TenantUser{{UserID: 9, DisplayName: "Gone", Email: "gone@example.com", Blocked: true}}

	cases := []struct {
		name string
		data pageData
		want []string
	}{
		{"admin_setup", pageData{TOTPSecret: "S", TOTPProvisioningURI: "otpauth://x"}, []string{`name="setup_token"`}},
		{"settings_users", pageData{User: user, AppBase: "/acme/", BlockedTenantUsers: blocked}, []string{`/acme/settings/users/9/unblock`, `action="/acme/auth/logout"`}},
		{"admin_local_users", pageData{ControlPlaneAdmin: true, AdminTenant: store.Tenant{ID: 3}, BlockedTenantUsers: blocked}, []string{`/admin/tenants/3/users/9/unblock`, `action="/admin/access?logout=1"`}},
		{"settings_provider_form", pageData{User: user, AppBase: "/acme/", FormAction: "/acme/settings/providers/save", AdminProvider: store.AuthProvider{DefaultRole: "admin", AllowedGroups: "g1"}}, []string{`name="default_role"`, `name="allowed_email_domains"`, `value="g1"`}},
		{"admin_provider_form", pageData{ControlPlaneAdmin: true, AdminTenant: store.Tenant{ID: 3}, FormAction: "/x"}, []string{`name="allowed_groups"`}},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		s.render(rec, tc.name, tc.data)
		body := rec.Body.String()
		if rec.Code != 200 {
			t.Fatalf("%s: status %d body %s", tc.name, rec.Code, body)
		}
		for _, want := range tc.want {
			if !strings.Contains(body, want) {
				t.Errorf("%s: missing %q", tc.name, want)
			}
		}
		// Logout must be a POST form, never a plain link.
		if strings.Contains(body, `href="/admin/access?logout=1"`) || strings.Contains(body, `auth/logout" aria`) {
			t.Errorf("%s: logout rendered as a link", tc.name)
		}
	}
}

func TestNewI18nKeysExistInBothLanguages(t *testing.T) {
	s := renderTestServer(t)
	for _, key := range []string{
		"admin.setup.token_label", "admin.setup.token_hint",
		"admin.provider_form.default_role_label", "admin.provider_form.allowed_domains_label",
		"admin.provider_form.allowed_groups_label", "admin.provider_form.policy_note",
		"settings.users.blocked_title", "settings.users.blocked_hint", "settings.users.readd_button",
	} {
		for _, lang := range []string{"de", "en"} {
			if strings.TrimSpace(s.translationsForLanguage(lang)[key]) == "" {
				t.Errorf("missing translation %s/%s", lang, key)
			}
		}
	}
}

func TestSettingsNavFollowsPageAndRole(t *testing.T) {
	s := renderTestServer(t)
	render := func(name, role string, data pageData) string {
		rec := httptest.NewRecorder()
		data.User = &auth.UserSession{UserID: 1, Role: role, TenantSlug: "acme"}
		data.AppBase = "/acme/"
		s.render(rec, name, data)
		return rec.Body.String()
	}
	const active = ` class="admin-nav-link is-active" aria-current="page"`

	for role, links := range map[string]struct{ admin, write bool }{
		"admin": {true, true}, "operator": {false, true}, "viewer": {false, false},
	} {
		body := render("settings_profile", role, pageData{})
		if !strings.Contains(body, `href="/acme/settings/profile"`+active) || strings.Count(body, active) != 1 {
			t.Errorf("%s: profile is not the only active entry", role)
		}
		if got := strings.Contains(body, `href="/acme/settings/webhooks"`); got != links.admin {
			t.Errorf("%s: webhooks link = %v", role, got)
		}
		if got := strings.Contains(body, `href="/acme/settings/maintenance"`); got != links.write {
			t.Errorf("%s: maintenance link = %v", role, got)
		}
	}

	form := render("admin_local_user_form", "admin", pageData{SettingsMode: true, BackURL: "/acme/settings/users"})
	if !strings.Contains(form, `href="/acme/settings/users"`+active) {
		t.Error("user form does not highlight the users entry")
	}
	if strings.Contains(form, `/admin/tenants/`) {
		t.Error("user form in the settings links into the control plane")
	}
}

// The live update cuts the rendered board into one fragment per service-cluster.
func TestDashboardBoardSplitsIntoLiveGroups(t *testing.T) {
	var buf strings.Builder
	data := pageData{Translations: map[string]string{}, MonitorGroups: []monitorGroupView{{
		Monitors: []monitorView{{ID: 1}},
		Services: []monitorServiceGroupView{{Title: "Web", Monitors: []monitorView{{ID: 1}}}, {Title: "DB"}},
	}}}
	if err := renderTestServer(t).templates["dashboard"].ExecuteTemplate(&buf, "dashboard_board", data); err != nil {
		t.Fatal(err)
	}
	doc, err := html.Parse(strings.NewReader(buf.String()))
	if err != nil {
		t.Fatal(err)
	}
	groups, order := boardClustersByGroup(htmlNodeByID(doc, "dashboard-live-board"))
	if len(order) != 2 || order[0] != "Web" || order[1] != "DB" {
		t.Fatalf("groups = %q", order)
	}
	if !strings.Contains(groups["Web"], `data-monitor-id="1"`) || strings.Contains(groups["DB"], `data-monitor-id="1"`) {
		t.Error("monitor card is not in its own group fragment")
	}
}
