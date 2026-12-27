package httpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"goup/internal/auth"
	emailnotify "goup/internal/notify/email"
	matrixnotify "goup/internal/notify/matrix"
	store "goup/internal/store/sqlite"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func (s *Server) handleSettingsProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	user := s.currentUser(r)
	if user == nil || user.TenantID <= 0 {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	tenant, err := s.controlStore.GetTenantByID(r.Context(), user.TenantID)
	if err != nil {
		s.logger.Error("settings profile load tenant failed", "tenant_id", user.TenantID, "error", err)
		http.Error(w, "unable to load tenant", http.StatusInternalServerError)
		return
	}

	profileUser, err := s.controlStore.GetTenantUser(r.Context(), user.TenantID, user.UserID)
	if err != nil {
		s.logger.Error("settings profile load user failed", "tenant_id", user.TenantID, "user_id", user.UserID, "error", err)
		http.Error(w, "unable to load profile", http.StatusInternalServerError)
		return
	}

	notify, err := s.controlStore.GetUserNotificationSettings(r.Context(), user.TenantID, user.UserID)
	if err != nil {
		s.logger.Error("settings profile load notifications failed", "tenant_id", user.TenantID, "user_id", user.UserID, "error", err)
		http.Error(w, "unable to load notification settings", http.StatusInternalServerError)
		return
	}

	pushDevices, err := s.controlStore.ListUserPushSubscriptions(r.Context(), user.TenantID, user.UserID)
	if err != nil {
		s.logger.Warn("settings profile load push devices failed", "tenant_id", user.TenantID, "user_id", user.UserID, "error", err)
	}
	resubscribeNotice, err := s.controlStore.VAPIDNeedsResubscribeNotice(r.Context())
	if err != nil {
		s.logger.Warn("settings profile load vapid rotation notice failed", "error", err)
	}

	s.render(w, "settings_profile", pageData{
		PushDevices:             pushDeviceViews(pushDevices),
		PushResubscribeRequired: resubscribeNotice,
		Title:                   "Einstellungen · Profil · GoUp",
		UILanguage:              normalizeUILanguage(profileUser.PreferredLanguage),
		User:                    user,
		IsAdmin:                 sessionIsAdmin(user),
		CanWrite:                sessionCanWrite(user),
		AdminTenant:             tenant,
		ProfileUser:             profileUser,
		ProfileNotify:           notify,
		LanguageOptions:         languageOptions(profileUser.PreferredLanguage),
		AppBase:                 s.tenantAppBase(r),
		Notice:                  strings.TrimSpace(r.URL.Query().Get("notice")),
		Error:                   strings.TrimSpace(r.URL.Query().Get("error")),
	})
}

func (s *Server) handleSettingsProfileSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}

	user := s.currentUser(r)
	if user == nil || user.TenantID <= 0 {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	email := strings.TrimSpace(r.FormValue("email"))
	displayName := strings.TrimSpace(r.FormValue("display_name"))
	preferredLanguage := normalizeUILanguage(r.FormValue("preferred_language"))
	emailEnabled := r.FormValue("email_enabled") == "on"
	matrixEnabled := r.FormValue("matrix_enabled") == "on"
	matrixHomeserver := strings.TrimSpace(r.FormValue("matrix_homeserver_url"))
	matrixRoomID := strings.TrimSpace(r.FormValue("matrix_room_id"))
	matrixAccessToken := strings.TrimSpace(r.FormValue("matrix_access_token"))

	if matrixHomeserver != "" {
		if err := s.validateIntegrationURL(matrixHomeserver); err != nil {
			http.Redirect(w, r, s.tenantAppBase(r)+"settings/profile?error="+url.QueryEscape("Ungültige Matrix-Homeserver-URL: "+err.Error()), http.StatusSeeOther)
			return
		}
	}

	if err := s.controlStore.UpdateUserProfileForTenant(r.Context(), user.TenantID, user.UserID, email, displayName, preferredLanguage); err != nil {
		s.logger.Error("settings profile update user failed", "tenant_id", user.TenantID, "user_id", user.UserID, "error", err)
		http.Redirect(w, r, s.tenantAppBase(r)+"settings/profile?error="+url.QueryEscape("Profil konnte nicht gespeichert werden"), http.StatusSeeOther)
		return
	}

	if err := s.controlStore.SaveUserNotificationSettings(r.Context(), user.TenantID, user.UserID, emailEnabled, matrixEnabled, matrixHomeserver, matrixRoomID, matrixAccessToken); err != nil {
		s.logger.Error("settings profile save notifications failed", "tenant_id", user.TenantID, "user_id", user.UserID, "error", err)
		http.Redirect(w, r, s.tenantAppBase(r)+"settings/profile?error="+url.QueryEscape("Benachrichtigungen konnten nicht gespeichert werden"), http.StatusSeeOther)
		return
	}

	if session, err := s.sessionForRequest(r); err == nil {
		session.Email = email
		session.Name = displayName
		session.PreferredLanguage = preferredLanguage
		_ = s.sessions.SetSecure(w, *session, s.requestIsHTTPS(r))
	}

	http.Redirect(w, r, s.tenantAppBase(r)+"settings/profile?notice="+url.QueryEscape("Profil gespeichert"), http.StatusSeeOther)
}

func (s *Server) handleSettingsProfileNotifierDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}

	user := s.currentUser(r)
	if user == nil || user.TenantID <= 0 {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	kind := strings.ToLower(strings.TrimSpace(r.FormValue("kind")))
	if kind != "matrix" {
		http.Redirect(w, r, s.tenantAppBase(r)+"settings/profile?error="+url.QueryEscape("Unbekannter Benachrichtigungskanal"), http.StatusSeeOther)
		return
	}

	if err := s.controlStore.DeleteUserNotificationChannel(r.Context(), user.TenantID, user.UserID, kind); err != nil {
		s.logger.Warn("settings profile delete notifier failed", "tenant_id", user.TenantID, "user_id", user.UserID, "kind", kind, "error", err)
		http.Redirect(w, r, s.tenantAppBase(r)+"settings/profile?error="+url.QueryEscape("Benachrichtigungskanal konnte nicht gelöscht werden"), http.StatusSeeOther)
		return
	}

	http.Redirect(w, r, s.tenantAppBase(r)+"settings/profile?notice="+url.QueryEscape("Benachrichtigungskanal entfernt"), http.StatusSeeOther)
}

func (s *Server) handleSettingsProfileNotifierTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}

	user := s.currentUser(r)
	if user == nil || user.TenantID <= 0 {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	kind := strings.ToLower(strings.TrimSpace(r.PathValue("kind")))
	if !s.allowNotifierTest(user.TenantID, user.UserID, time.Now()) {
		s.profileTestOutcome(w, r, "", "Bitte kurz warten, bevor ein weiterer Test gesendet wird")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	var err error
	savedFirst := false
	switch kind {
	case "email":
		err = s.sendProfileEmailTest(ctx, r, user.TenantID, user.UserID)
	case "matrix":
		// Save first and test the stored values: the redirect afterwards shows what was saved,
		// and a channel warning must not be cleared by a configuration that is not in use.
		if saveErr := s.saveProfileMatrixFromForm(r, user); saveErr != nil {
			s.logger.Warn("settings profile save matrix for test failed", "tenant_id", user.TenantID, "user_id", user.UserID, "error", saveErr)
			s.profileTestOutcome(w, r, "", saveErr.Error())
			return
		}
		savedFirst = true
		err = s.sendProfileMatrixTest(ctx, r, user.TenantID, user.UserID)
	default:
		s.profileTestOutcome(w, r, "", "Unbekannter Benachrichtigungskanal")
		return
	}
	if err != nil {
		s.logger.Warn("settings profile notification test failed", "tenant_id", user.TenantID, "user_id", user.UserID, "kind", kind, "error", err)
		// Details are only logged; upstream errors may reveal internal hosts.
		message := "Testversand fehlgeschlagen. Details stehen im Server-Log."
		if savedFirst {
			message = "Gespeichert, aber Testversand fehlgeschlagen. Details stehen im Server-Log."
		}
		s.profileTestOutcome(w, r, "", message)
		return
	}

	s.markChannelWorking(r, kind, 0)
	s.writeAudit(r, "tenant.notification.test", "tenant", user.TenantID, fmt.Sprintf("user_id=%d kind=%s", user.UserID, kind))
	notice := "Testversand erfolgreich"
	if savedFirst {
		notice = "Gespeichert. Testversand erfolgreich."
	}
	s.profileTestOutcome(w, r, notice, "")
}

// profileTestOutcome finishes a notification test. Plain form posts go back to the profile page
// with a flash message; fetch requests (Accept: application/json) get the same outcome as JSON so
// the card keeps the typed values.
func (s *Server) profileTestOutcome(w http.ResponseWriter, r *http.Request, notice, errText string) {
	target := s.tenantAppBase(r) + "settings/profile"
	if errText != "" {
		target += "?error=" + url.QueryEscape(errText)
	} else if notice != "" {
		target += "?notice=" + url.QueryEscape(notice)
	}
	if !strings.Contains(r.Header.Get("Accept"), "application/json") {
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}
	translations := s.translationsForLanguage(s.requestLanguage(r))
	errMessage := localizeFlashMessage(translations, errText)
	status := http.StatusOK
	if errMessage != "" {
		status = http.StatusUnprocessableEntity
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":     errMessage == "",
		"notice": localizeFlashMessage(translations, notice),
		"error":  errMessage,
	})
}

// saveProfileMatrixFromForm stores the Matrix card of the profile exactly like the save button,
// so a following test message uses the configuration that is in use.
func (s *Server) saveProfileMatrixFromForm(r *http.Request, user *auth.UserSession) error {
	homeserverURL := strings.TrimSpace(r.FormValue("matrix_homeserver_url"))
	if homeserverURL != "" {
		if err := s.validateIntegrationURL(homeserverURL); err != nil {
			return fmt.Errorf("Ungültige Matrix-Homeserver-URL: %w", err)
		}
	}
	err := s.controlStore.SaveUserNotificationSettings(r.Context(), user.TenantID, user.UserID,
		r.FormValue("email_enabled") == "on", r.FormValue("matrix_enabled") == "on",
		homeserverURL, strings.TrimSpace(r.FormValue("matrix_room_id")), strings.TrimSpace(r.FormValue("matrix_access_token")))
	if err != nil {
		s.logger.Warn("settings profile save matrix failed", "tenant_id", user.TenantID, "user_id", user.UserID, "error", err)
		return fmt.Errorf("Benachrichtigungen konnten nicht gespeichert werden")
	}
	return nil
}

// markChannelWorking ends a "channel is broken" warning after a successful test message.
func (s *Server) markChannelWorking(r *http.Request, kind string, endpointID int64) {
	appStore, err := s.appStore(r)
	if err == nil {
		err = appStore.MarkNotificationChannelWorking(r.Context(), kind, endpointID)
	}
	if err != nil {
		s.logger.Warn("mark notification channel working failed", "kind", kind, "error", err)
	}
}

func (s *Server) sendProfileEmailTest(ctx context.Context, r *http.Request, tenantID, userID int64) error {
	// Test mails only go to the stored profile address of the signed-in user,
	// never to an arbitrary address from the request (prevents using the
	// global SMTP relay to mail third parties).
	profileUser, err := s.controlStore.GetTenantUser(ctx, tenantID, userID)
	if err != nil {
		return fmt.Errorf("Profil konnte nicht geladen werden")
	}
	recipient := strings.TrimSpace(profileUser.Email)
	if recipient == "" {
		return fmt.Errorf("E-Mail-Adresse fehlt")
	}
	cfg, err := s.controlStore.GetGlobalSMTPDeliveryConfig(ctx)
	if err != nil {
		return fmt.Errorf("SMTP-Konfiguration konnte nicht geladen werden: %w", err)
	}
	if strings.TrimSpace(cfg.Settings.Host) == "" || strings.TrimSpace(cfg.Settings.FromEmail) == "" {
		return fmt.Errorf("SMTP Host/Absender ist nicht konfiguriert")
	}
	if strings.TrimSpace(cfg.Password) == "" {
		return fmt.Errorf("SMTP Passwort ist nicht konfiguriert")
	}
	return emailnotify.Send(ctx, cfg, emailnotify.Message{
		To:      recipient,
		Subject: s.settingsFlash(r, "test_message.subject", "GoUp test notification"),
		Body:    s.settingsFlash(r, "test_message.email", "This is a test notification from GoUp. The email channel works."),
	})
}

func (s *Server) sendProfileMatrixTest(ctx context.Context, r *http.Request, tenantID, userID int64) error {
	settings, err := s.controlStore.GetUserNotificationSettings(ctx, tenantID, userID)
	if err != nil {
		return fmt.Errorf("Matrix-Konfiguration konnte nicht geladen werden")
	}
	homeserverURL := strings.TrimSpace(strings.TrimRight(settings.MatrixHomeserver, "/"))
	roomID := strings.TrimSpace(settings.MatrixRoomID)
	accessToken := strings.TrimSpace(settings.MatrixAccessToken)
	if homeserverURL == "" || roomID == "" || accessToken == "" {
		return fmt.Errorf("Matrix Homeserver, Room ID und Access Token sind erforderlich")
	}
	if err := s.validateIntegrationURL(homeserverURL); err != nil {
		return fmt.Errorf("Matrix Homeserver URL abgelehnt: %w", err)
	}
	client := matrixnotify.New(homeserverURL, accessToken, roomID)
	return client.SendMessage(ctx, s.settingsFlash(r, "test_message.subject", "GoUp test notification")+"\n\n"+
		s.settingsFlash(r, "test_message.matrix", "The Matrix channel works."))
}

func (s *Server) handleSettingsProfilePassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}

	user := s.currentUser(r)
	if user == nil || user.TenantID <= 0 {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	currentPassword := r.FormValue("current_password")
	newPassword := r.FormValue("new_password")
	confirmPassword := r.FormValue("confirm_password")
	if strings.TrimSpace(newPassword) == "" || strings.TrimSpace(currentPassword) == "" {
		http.Redirect(w, r, s.tenantAppBase(r)+"settings/profile?error="+url.QueryEscape("Bitte aktuelles und neues Passwort angeben"), http.StatusSeeOther)
		return
	}
	if newPassword != confirmPassword {
		http.Redirect(w, r, s.tenantAppBase(r)+"settings/profile?error="+url.QueryEscape("Passwort-Bestätigung stimmt nicht überein"), http.StatusSeeOther)
		return
	}

	if err := s.controlStore.ChangeOwnLocalPassword(r.Context(), user.TenantID, user.UserID, currentPassword, newPassword); err != nil {
		s.logger.Warn("settings profile password change failed", "tenant_id", user.TenantID, "user_id", user.UserID, "error", err)
		msg := "Passwort konnte nicht geändert werden"
		if errors.Is(err, store.ErrWrongPassword) {
			msg = "Das aktuelle Passwort ist falsch"
		}
		if errors.Is(err, store.ErrPasswordTooShort) {
			msg = fmt.Sprintf("Das neue Passwort muss mindestens %d Zeichen haben", store.MinLocalPasswordLength)
		}
		http.Redirect(w, r, s.tenantAppBase(r)+"settings/profile?error="+url.QueryEscape(msg), http.StatusSeeOther)
		return
	}
	s.writeAudit(r, "tenant_user.password.update", "tenant", user.TenantID, fmt.Sprintf("user_id=%d", user.UserID))
	s.sessions.ClearForTenant(w, user.TenantSlug)

	http.Redirect(w, r, s.tenantAppBase(r)+"login?notice="+url.QueryEscape("Passwort geändert. Bitte erneut anmelden."), http.StatusSeeOther)
}

const notifierTestCooldown = 15 * time.Second

// allowNotifierTest rate-limits notification test sends per user.
func (s *Server) allowNotifierTest(tenantID, userID int64, now time.Time) bool {
	key := fmt.Sprintf("%d:%d", tenantID, userID)
	s.notifierTestMu.Lock()
	defer s.notifierTestMu.Unlock()
	if s.notifierTestLast == nil {
		s.notifierTestLast = make(map[string]time.Time)
	}
	if last, ok := s.notifierTestLast[key]; ok && now.Sub(last) < notifierTestCooldown {
		return false
	}
	s.notifierTestLast[key] = now
	if len(s.notifierTestLast) > 4096 {
		for k, v := range s.notifierTestLast {
			if now.Sub(v) > notifierTestCooldown {
				delete(s.notifierTestLast, k)
			}
		}
	}
	return true
}
