package httpserver

import (
	"fmt"
	emailnotify "goup/internal/notify/email"
	store "goup/internal/store/sqlite"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

func (s *Server) handleAdminSMTPSettingsSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}

	settings, err := parseSMTPSettingsForm(r)
	if err != nil {
		http.Redirect(w, r, "/admin/?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	password := r.FormValue("password")

	if err := s.controlStore.UpsertGlobalSMTPSettings(r.Context(), settings, password); err != nil {
		s.logger.Error("save global smtp settings failed", "error", err)
		http.Redirect(w, r, "/admin/?error="+url.QueryEscape("SMTP-Einstellungen konnten nicht gespeichert werden"), http.StatusSeeOther)
		return
	}
	s.writeAudit(r, "smtp.settings.update", "system", 1, fmt.Sprintf("host=%s port=%d tls=%s", settings.Host, settings.Port, settings.TLSMode))

	http.Redirect(w, r, "/admin/?notice="+url.QueryEscape("SMTP-Einstellungen gespeichert"), http.StatusSeeOther)
}

func (s *Server) handleAdminSMTPSettingsTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}

	settings, err := parseSMTPSettingsForm(r)
	if err != nil {
		http.Redirect(w, r, "/admin/?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}

	recipient := strings.TrimSpace(r.FormValue("test_recipient"))
	if recipient == "" {
		admin, adminErr := s.controlStore.GetControlPlaneAdmin(r.Context())
		if adminErr == nil && strings.Contains(strings.TrimSpace(admin.Username), "@") {
			recipient = strings.TrimSpace(admin.Username)
		}
	}
	if recipient == "" {
		http.Redirect(w, r, "/admin/?error="+url.QueryEscape("Test-Empfänger ist erforderlich"), http.StatusSeeOther)
		return
	}

	// Save first and test the stored configuration. Testing only the typed values would test a
	// configuration that is not in use, and the page would show the old values again afterwards.
	password := strings.TrimSpace(r.FormValue("password"))
	if err := s.controlStore.UpsertGlobalSMTPSettings(r.Context(), settings, password); err != nil {
		s.logger.Error("save global smtp settings for test failed", "error", err)
		http.Redirect(w, r, "/admin/?error="+url.QueryEscape("SMTP-Einstellungen konnten nicht gespeichert werden"), http.StatusSeeOther)
		return
	}
	s.writeAudit(r, "smtp.settings.update", "system", 1, fmt.Sprintf("host=%s port=%d tls=%s", settings.Host, settings.Port, settings.TLSMode))

	cfg, cfgErr := s.controlStore.GetGlobalSMTPDeliveryConfig(r.Context())
	if cfgErr != nil {
		s.logger.Warn("load stored smtp config for test failed", "error", cfgErr)
		http.Redirect(w, r, "/admin/?error="+url.QueryEscape("SMTP-Test fehlgeschlagen: "+cfgErr.Error()), http.StatusSeeOther)
		return
	}
	if strings.TrimSpace(cfg.Settings.Host) == "" || strings.TrimSpace(cfg.Settings.FromEmail) == "" {
		http.Redirect(w, r, "/admin/?error="+url.QueryEscape("SMTP Host/Absender ist nicht konfiguriert"), http.StatusSeeOther)
		return
	}
	if strings.TrimSpace(cfg.Password) == "" {
		http.Redirect(w, r, "/admin/?error="+url.QueryEscape("SMTP Passwort ist nicht konfiguriert"), http.StatusSeeOther)
		return
	}

	body := statusPageTr(s.translationsForLanguage(s.requestLanguage(r)), "test_message.smtp", "This is a test message from the GoUp control plane. The global SMTP configuration works.")
	// Same subject characters as a real alert, so the test fails where alerts would.
	message := emailnotify.Message{To: recipient, Subject: "[TEST] GoUp SMTP Test: UP → DOWN", Body: body}
	if err := emailnotify.Send(r.Context(), cfg, message); err != nil {
		s.logger.Warn("smtp test failed", "recipient", recipient, "error", err)
		http.Redirect(w, r, "/admin/?error="+url.QueryEscape("SMTP-Einstellungen gespeichert, aber SMTP-Test fehlgeschlagen: "+err.Error()), http.StatusSeeOther)
		return
	}

	s.writeAudit(r, "smtp.settings.test", "system", 1, fmt.Sprintf("recipient=%s host=%s port=%d tls=%s", recipient, settings.Host, settings.Port, settings.TLSMode))
	http.Redirect(w, r, "/admin/?notice="+url.QueryEscape("SMTP-Einstellungen gespeichert. SMTP-Test erfolgreich versendet"), http.StatusSeeOther)
}

func parseSMTPSettingsForm(r *http.Request) (store.GlobalSMTPSettings, error) {
	port := 587
	if rawPort := strings.TrimSpace(r.FormValue("port")); rawPort != "" {
		parsedPort, err := strconv.Atoi(rawPort)
		if err != nil || parsedPort <= 0 || parsedPort > 65535 {
			return store.GlobalSMTPSettings{}, fmt.Errorf("Ungültiger SMTP-Port")
		}
		port = parsedPort
	}

	settings := store.GlobalSMTPSettings{
		Host:      strings.TrimSpace(r.FormValue("host")),
		Port:      port,
		Username:  strings.TrimSpace(r.FormValue("username")),
		FromEmail: strings.TrimSpace(r.FormValue("from_email")),
		FromName:  strings.TrimSpace(r.FormValue("from_name")),
		TLSMode:   strings.TrimSpace(r.FormValue("tls_mode")),
	}
	return settings, nil
}
