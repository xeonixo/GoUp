package httpserver

import (
	"context"
	"database/sql"
	"fmt"
	"goup/internal/monitor"
	"goup/internal/notify/route"
	webhooknotify "goup/internal/notify/webhook"
	store "goup/internal/store/sqlite"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

func (s *Server) handleSettingsWebhooks(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.renderSettingsWebhooks(w, r, "", strings.TrimSpace(r.URL.Query().Get("notice")), strings.TrimSpace(r.URL.Query().Get("error")), nil)
}

// renderSettingsWebhooks shows the page. draft is the form of a rejected save; it takes the place
// of the empty "new webhook" form so that nothing typed is lost.
func (s *Server) renderSettingsWebhooks(w http.ResponseWriter, r *http.Request, newSecret, notice, errText string, draft *webhookFormView) {
	user := s.currentUser(r)
	if user == nil || user.TenantID <= 0 {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	tenant, err := s.controlStore.GetTenantByID(r.Context(), user.TenantID)
	if err != nil {
		s.logger.Error("settings webhooks load tenant failed", "tenant_id", user.TenantID, "error", err)
		http.Error(w, "unable to load tenant", http.StatusInternalServerError)
		return
	}
	appStore, err := s.appStore(r)
	if err != nil {
		s.logger.Error("settings webhooks resolve tenant store failed", "tenant_id", user.TenantID, "error", err)
		http.Error(w, "unable to load webhook settings", http.StatusInternalServerError)
		return
	}
	endpoints, err := appStore.ListWebhookEndpoints(r.Context())
	if err != nil {
		s.logger.Error("settings webhooks list failed", "tenant_id", user.TenantID, "error", err)
		http.Error(w, "unable to load webhook settings", http.StatusInternalServerError)
		return
	}
	secretIDs, err := s.controlStore.ListTenantNotificationEndpointSecretIDs(r.Context(), user.TenantID, webhooknotify.NotificationKind)
	if err != nil {
		s.logger.Warn("settings webhooks list secrets failed", "tenant_id", user.TenantID, "error", err)
	}
	configured := make(map[int64]struct{}, len(secretIDs))
	for _, id := range secretIDs {
		configured[id] = struct{}{}
	}
	targets, err := loadWebhookTargets(r.Context(), appStore)
	if err != nil {
		s.logger.Error("settings webhooks list monitors failed", "tenant_id", user.TenantID, "error", err)
		http.Error(w, "unable to load webhook settings", http.StatusInternalServerError)
		return
	}
	tr := s.translationsForLanguage(normalizeUILanguage(user.PreferredLanguage))
	view := webhookAdminView{Rows: make([]webhookRowView, 0, len(endpoints))}
	for i := range endpoints {
		_, endpoints[i].SecretConfigured = configured[endpoints[i].ID]
		form, problems := storedWebhookForm(endpoints[i], targets, tr)
		view.Rows = append(view.Rows, webhookRowView{WebhookEndpoint: endpoints[i], Form: form, Problems: problems})
	}
	if draft == nil {
		draft = &webhookFormView{Timeout: "10", Enabled: true, Groups: targets.groupOptions(nil), Monitors: targets.monitorOptions(nil)}
	}
	draft.Tr = tr
	view.Draft = *draft

	s.render(w, "settings_webhooks", pageData{
		Title:            "Einstellungen · WebHooks · GoUp",
		User:             user,
		AdminTenant:      tenant,
		Webhooks:         &view,
		NewWebhookSecret: newSecret,
		AppBase:          s.tenantAppBase(r),
		Notice:           notice,
		Error:            errText,
		SettingsMode:     true,
	})
}

func (s *Server) webhooksRedirect(w http.ResponseWriter, r *http.Request, kind, message string) {
	http.Redirect(w, r, s.tenantAppBase(r)+"settings/webhooks?"+kind+"="+url.QueryEscape(message), http.StatusSeeOther)
}

func (s *Server) handleSettingsWebhooksSave(w http.ResponseWriter, r *http.Request) {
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
	appStore, err := s.appStore(r)
	if err != nil {
		s.logger.Error("settings webhooks resolve tenant store failed", "tenant_id", user.TenantID, "error", err)
		s.webhooksRedirect(w, r, "error", "WebHooks konnten nicht geladen werden")
		return
	}

	endpointID, _ := strconv.ParseInt(strings.TrimSpace(r.FormValue("id")), 10, 64)
	name := strings.TrimSpace(r.FormValue("name"))
	targetURL := strings.TrimSpace(r.FormValue("url"))
	secret := strings.TrimSpace(r.FormValue("secret"))
	generateSecret := r.FormValue("generate_secret") == "1" || r.FormValue("generate_secret") == "on"
	enabled := r.FormValue("enabled") == "on"

	targets, err := loadWebhookTargets(r.Context(), appStore)
	if err != nil {
		s.logger.Error("settings webhooks list monitors failed", "tenant_id", user.TenantID, "error", err)
		s.webhooksRedirect(w, r, "error", "WebHooks konnten nicht geladen werden")
		return
	}
	// A filter may keep groups and monitors that are gone, but not gain new unknown ones.
	stored := route.Route{}
	if endpointID > 0 {
		endpoints, err := appStore.ListWebhookEndpoints(r.Context())
		if err != nil {
			s.webhooksRedirect(w, r, "error", "WebHooks konnten nicht geladen werden")
			return
		}
		for _, endpoint := range endpoints {
			if endpoint.ID == endpointID {
				stored = endpoint.Route
			}
		}
	}
	fail := func(message string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		s.renderSettingsWebhooks(w, r, "", "", message, submittedWebhookForm(r, targets))
	}

	if name == "" {
		fail(s.settingsFlash(r, "settings.webhooks.error_name", "Name: enter a name"))
		return
	}
	if _, err := webhooknotify.ValidateTargetURL(targetURL); err != nil {
		fail(err.Error())
		return
	}
	timeoutSeconds := 10
	if raw := strings.TrimSpace(r.FormValue("timeout_seconds")); raw != "" {
		timeoutSeconds, err = strconv.Atoi(raw)
	}
	if err != nil || timeoutSeconds < 1 || timeoutSeconds > 30 {
		fail(s.settingsFlash(r, "settings.webhooks.error_timeout", "Timeout: enter 1 to 30 seconds"))
		return
	}
	filter, problem := parseWebhookRouteForm(r, targets, stored)
	if problem != nil {
		fail(strings.ReplaceAll(s.settingsFlash(r, problem.key, problem.key), "{value}", problem.value))
		return
	}

	revealedSecret := ""
	if generateSecret {
		generated, genErr := webhooknotify.GenerateSigningSecret()
		if genErr != nil {
			s.logger.Error("settings webhooks generate secret failed", "tenant_id", user.TenantID, "error", genErr)
			fail("WebHook-Secret konnte nicht erzeugt werden")
			return
		}
		secret = generated
		revealedSecret = generated
	} else if secret != "" {
		if err := webhooknotify.ValidateSigningSecret(secret); err != nil {
			fail(err.Error())
			return
		}
	} else if endpointID <= 0 {
		fail("Signing-Secret ist erforderlich")
		return
	}

	id, err := appStore.UpsertWebhookEndpoint(r.Context(), store.WebhookEndpoint{
		ID:             endpointID,
		Name:           name,
		URL:            targetURL,
		Enabled:        enabled,
		TimeoutSeconds: timeoutSeconds,
		Route:          filter,
	})
	if err != nil {
		s.logger.Error("settings webhooks save endpoint failed", "tenant_id", user.TenantID, "endpoint_id", endpointID, "error", err)
		fail("WebHook konnte nicht gespeichert werden")
		return
	}
	if secret != "" {
		if err := s.controlStore.SaveTenantNotificationEndpointSecret(r.Context(), user.TenantID, id, webhooknotify.NotificationKind, secret); err != nil {
			s.logger.Error("settings webhooks save secret failed", "tenant_id", user.TenantID, "endpoint_id", id, "error", err)
			s.webhooksRedirect(w, r, "error", "WebHook-Secret konnte nicht gespeichert werden")
			return
		}
	}
	action := "tenant.webhook.create"
	if endpointID > 0 {
		action = "tenant.webhook.update"
	}
	if generateSecret && endpointID > 0 {
		action = "tenant.webhook.secret_rotate"
	}
	s.writeAudit(r, action, "tenant", user.TenantID, fmt.Sprintf("endpoint_id=%d name=%s", id, name))
	if revealedSecret != "" {
		s.renderSettingsWebhooks(w, r, revealedSecret, s.settingsFlash(r, "settings.webhooks.secret_created", "Webhook saved. Copy the signing secret now; it will not be shown again."), "", nil)
		return
	}
	s.webhooksRedirect(w, r, "notice", "WebHook gespeichert")
}

func (s *Server) handleSettingsWebhookDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	user := s.currentUser(r)
	if user == nil || user.TenantID <= 0 {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	endpointID, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || endpointID <= 0 {
		s.webhooksRedirect(w, r, "error", "Ungültiger WebHook")
		return
	}
	appStore, err := s.appStore(r)
	if err != nil {
		s.webhooksRedirect(w, r, "error", "WebHooks konnten nicht geladen werden")
		return
	}
	if err := appStore.DeleteWebhookEndpoint(r.Context(), endpointID); err != nil {
		if err != sql.ErrNoRows {
			s.logger.Warn("settings webhooks delete endpoint failed", "tenant_id", user.TenantID, "endpoint_id", endpointID, "error", err)
		}
		s.webhooksRedirect(w, r, "error", "WebHook konnte nicht gelöscht werden")
		return
	}
	if err := s.controlStore.DeleteTenantNotificationEndpointSecret(r.Context(), user.TenantID, endpointID, webhooknotify.NotificationKind); err != nil {
		s.logger.Warn("settings webhooks delete secret failed", "tenant_id", user.TenantID, "endpoint_id", endpointID, "error", err)
	}
	s.writeAudit(r, "tenant.webhook.delete", "tenant", user.TenantID, fmt.Sprintf("endpoint_id=%d", endpointID))
	s.webhooksRedirect(w, r, "notice", "WebHook gelöscht")
}

func (s *Server) handleSettingsWebhookTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	user := s.currentUser(r)
	if user == nil || user.TenantID <= 0 {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	endpointID, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || endpointID <= 0 {
		s.webhooksRedirect(w, r, "error", "Ungültiger WebHook")
		return
	}
	appStore, err := s.appStore(r)
	if err != nil {
		s.webhooksRedirect(w, r, "error", "WebHooks konnten nicht geladen werden")
		return
	}
	tenantSlug := strings.TrimSpace(user.TenantSlug)
	if tenantSlug == "" {
		tenant, tenantErr := s.controlStore.GetTenantByID(r.Context(), user.TenantID)
		if tenantErr == nil {
			tenantSlug = strings.TrimSpace(tenant.Slug)
		}
	}
	notifier := webhooknotify.NewNotifier(appStore, s.controlStore, user.TenantID)
	ctx, cancel := context.WithTimeout(r.Context(), monitor.FanoutDeliveryTimeout)
	defer cancel()
	if err := notifier.SendTest(ctx, endpointID, tenantSlug); err != nil {
		s.logger.Warn("settings webhooks test failed", "tenant_id", user.TenantID, "endpoint_id", endpointID, "error", err)
		s.webhooksRedirect(w, r, "error", "Testversand fehlgeschlagen: "+err.Error())
		return
	}
	s.markChannelWorking(r, "webhook", endpointID)
	s.writeAudit(r, "tenant.webhook.test", "tenant", user.TenantID, fmt.Sprintf("endpoint_id=%d", endpointID))
	s.webhooksRedirect(w, r, "notice", "Testversand erfolgreich")
}

func normalizeRouteSeverities(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	allowed := map[string]struct{}{
		route.SeverityDown:     {},
		route.SeverityDegraded: {},
		route.SeverityRecovery: {},
		route.SeverityReminder: {},
	}
	out := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if _, ok := allowed[value]; !ok {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}
