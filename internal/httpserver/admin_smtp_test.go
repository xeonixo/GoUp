package httpserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The test button saves the typed configuration before testing it: otherwise it would test a
// configuration that is not in use and the page would show the old values again afterwards.
func TestAdminSMTPTestSavesSettingsBeforeSending(t *testing.T) {
	s := newMonitorFormServer(t)
	if err := s.controlStore.ConfigureSecretKey("test-secret-key-for-admin-smtp"); err != nil {
		t.Fatalf("configure secret key: %v", err)
	}
	form := url.Values{
		"host":           {"127.0.0.1"},
		"port":           {"1"},
		"from_email":     {"goup@example.com"},
		"tls_mode":       {"none"},
		"test_recipient": {"ops@example.com"},
		"password":       {"secret"},
		"username":       {"mailer"},
		"from_name":      {"GoUp"},
	}
	rec := postForm(s.handleAdminSMTPSettingsTest, "/admin/settings/smtp/test", form)
	loc := rec.Header().Get("Location")
	if rec.Code != http.StatusSeeOther || !strings.Contains(loc, "error=") {
		t.Fatalf("test delivery: %d %q", rec.Code, loc)
	}
	parsed, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("parse location %q: %v", loc, err)
	}
	if msg := parsed.Query().Get("error"); !strings.HasPrefix(msg, "SMTP-Einstellungen gespeichert, aber SMTP-Test fehlgeschlagen: ") {
		t.Fatalf("error message %q does not say that the settings were saved", msg)
	}

	cfg, err := s.controlStore.GetGlobalSMTPDeliveryConfig(context.Background())
	if err != nil {
		t.Fatalf("load saved settings: %v", err)
	}
	if cfg.Settings.Host != "127.0.0.1" || cfg.Settings.Port != 1 || cfg.Settings.FromEmail != "goup@example.com" {
		t.Fatalf("typed settings were not saved: %+v", cfg.Settings)
	}
}
