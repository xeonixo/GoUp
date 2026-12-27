package httpserver

import (
	"errors"
	"fmt"
	store "goup/internal/store/sqlite"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

func (s *Server) handleAdminLocalUsersList(w http.ResponseWriter, r *http.Request) {
	user := s.currentUser(r)
	id := strings.TrimSpace(r.PathValue("id"))
	tenantID, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		http.Error(w, "invalid tenant id", http.StatusBadRequest)
		return
	}

	tenant, err := s.controlStore.GetTenantByID(r.Context(), tenantID)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	tenantUsers, err := s.controlStore.ListTenantUsers(r.Context(), tenantID)
	if err != nil {
		s.logger.Error("list tenant users failed", "tenant_id", tenantID, "error", err)
		http.Error(w, "unable to load tenant users", http.StatusInternalServerError)
		return
	}

	blockedUsers, err := s.controlStore.ListBlockedTenantUsers(r.Context(), tenantID)
	if err != nil {
		s.logger.Warn("list blocked tenant users failed", "tenant_id", tenantID, "error", err)
	}

	s.render(w, "admin_local_users", pageData{
		Title:              fmt.Sprintf("Benutzer für %s · GoUp", tenant.Name),
		User:               user,
		ControlPlaneAdmin:  true,
		AdminTenant:        tenant,
		AdminTenantUsers:   tenantUsers,
		BlockedTenantUsers: blockedUsers,
		UserTokenCount:     userTokenCount(r),
		Notice:             strings.TrimSpace(r.URL.Query().Get("notice")),
		Error:              strings.TrimSpace(r.URL.Query().Get("error")),
	})
}

func (s *Server) handleAdminLocalUserForm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	user := s.currentUser(r)
	tenantIDRaw := strings.TrimSpace(r.PathValue("id"))
	tenantID, err := strconv.ParseInt(tenantIDRaw, 10, 64)
	if err != nil {
		http.Error(w, "invalid tenant id", http.StatusBadRequest)
		return
	}

	tenant, err := s.controlStore.GetTenantByID(r.Context(), tenantID)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	data := pageData{
		Title:             fmt.Sprintf("Lokaler Benutzer für %s · GoUp", tenant.Name),
		User:              user,
		ControlPlaneAdmin: true,
		AdminTenant:       tenant,
		FormAction:        fmt.Sprintf("/admin/tenants/%d/local-users/save", tenant.ID),
		Notice:            strings.TrimSpace(r.URL.Query().Get("notice")),
		Error:             strings.TrimSpace(r.URL.Query().Get("error")),
		AdminLocalUser:    store.LocalUser{TenantID: tenant.ID, Role: "viewer"},
	}

	userIDRaw := strings.TrimSpace(r.PathValue("userID"))
	if userIDRaw != "" {
		userID, err := strconv.ParseInt(userIDRaw, 10, 64)
		if err != nil {
			http.Error(w, "invalid user id", http.StatusBadRequest)
			return
		}
		localUser, err := s.controlStore.GetLocalUserByID(r.Context(), tenantID, userID)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		data.AdminLocalUser = localUser
		data.IsEdit = true
	}

	s.render(w, "admin_local_user_form", data)
}

func (s *Server) handleAdminLocalUserSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}

	tenantIDRaw := strings.TrimSpace(r.PathValue("id"))
	tenantID, err := strconv.ParseInt(tenantIDRaw, 10, 64)
	if err != nil {
		http.Error(w, "invalid tenant id", http.StatusBadRequest)
		return
	}

	userIDRaw := strings.TrimSpace(r.FormValue("user_id"))
	loginName := strings.TrimSpace(r.FormValue("login_name"))
	password := r.FormValue("password")
	email := strings.TrimSpace(r.FormValue("email"))
	displayName := strings.TrimSpace(r.FormValue("display_name"))
	role := strings.TrimSpace(r.FormValue("role"))

	if role == "" {
		role = "viewer"
	}

	if _, err := s.controlStore.EnsureLocalAuthProvider(r.Context(), tenantID, false); err != nil {
		s.logger.Error("ensure local auth provider failed", "tenant_id", tenantID, "error", err)
		http.Redirect(w, r, fmt.Sprintf("/admin/tenants/%d/local-users?error=%s", tenantID, url.QueryEscape("Lokaler Provider konnte nicht angelegt werden")), http.StatusSeeOther)
		return
	}

	if userIDRaw == "" {
		if strings.TrimSpace(password) == "" {
			http.Redirect(w, r, fmt.Sprintf("/admin/tenants/%d/local-users/new?error=%s", tenantID, url.QueryEscape("Passwort ist erforderlich")), http.StatusSeeOther)
			return
		}
		_, err := s.controlStore.CreateLocalUserForTenant(r.Context(), tenantID, loginName, password, email, displayName, role)
		if err != nil {
			s.logger.Error("create local user failed", "tenant_id", tenantID, "error", err)
			http.Redirect(w, r, fmt.Sprintf("/admin/tenants/%d/local-users/new?error=%s", tenantID, url.QueryEscape(localUserSaveErrorMessage(err, "Lokaler Benutzer konnte nicht erstellt werden"))), http.StatusSeeOther)
			return
		}
		s.writeAudit(r, "local_user.create", "tenant", tenantID, fmt.Sprintf("login=%s email=%s", loginName, email))
		http.Redirect(w, r, fmt.Sprintf("/admin/tenants/%d/local-users?notice=%s", tenantID, url.QueryEscape(s.localUserCreatedNotice(r, tenantID))), http.StatusSeeOther)
		return
	}

	userID, err := strconv.ParseInt(userIDRaw, 10, 64)
	if err != nil {
		http.Error(w, "invalid user id", http.StatusBadRequest)
		return
	}

	tokens := s.userTokenQuery(r, tenantID, userID, role)
	_, err = s.controlStore.UpdateLocalUserForTenant(r.Context(), tenantID, userID, loginName, password, email, displayName, role)
	if err != nil {
		s.logger.Error("update local user failed", "tenant_id", tenantID, "user_id", userID, "error", err)
		http.Redirect(w, r, fmt.Sprintf("/admin/tenants/%d/local-users/%d/edit?error=%s", tenantID, userID, url.QueryEscape(localUserSaveErrorMessage(err, "Lokaler Benutzer konnte nicht gespeichert werden"))), http.StatusSeeOther)
		return
	}
	s.writeAudit(r, "local_user.update", "tenant", tenantID, fmt.Sprintf("user_id=%d login=%s", userID, loginName))

	http.Redirect(w, r, fmt.Sprintf("/admin/tenants/%d/local-users?notice=%s", tenantID, url.QueryEscape("Lokaler Benutzer gespeichert")+tokens), http.StatusSeeOther)
}

func (s *Server) handleAdminLocalUserDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	tenantIDRaw := strings.TrimSpace(r.PathValue("id"))
	userIDRaw := strings.TrimSpace(r.PathValue("userID"))
	tenantID, err := strconv.ParseInt(tenantIDRaw, 10, 64)
	if err != nil {
		http.Error(w, "invalid tenant id", http.StatusBadRequest)
		return
	}
	userID, err := strconv.ParseInt(userIDRaw, 10, 64)
	if err != nil {
		http.Error(w, "invalid user id", http.StatusBadRequest)
		return
	}

	tokens := s.userTokenQuery(r, tenantID, userID, "")
	if err := s.controlStore.DeleteLocalUserFromTenant(r.Context(), tenantID, userID); err != nil {
		s.logger.Error("delete local user failed", "tenant_id", tenantID, "user_id", userID, "error", err)
		http.Redirect(w, r, fmt.Sprintf("/admin/tenants/%d/local-users?error=%s", tenantID, url.QueryEscape(localUserSaveErrorMessage(err, "Lokaler Benutzer konnte nicht entfernt werden"))), http.StatusSeeOther)
		return
	}
	s.writeAudit(r, "local_user.delete", "tenant", tenantID, fmt.Sprintf("user_id=%d", userID))

	http.Redirect(w, r, fmt.Sprintf("/admin/tenants/%d/local-users?notice=%s", tenantID, url.QueryEscape("Lokaler Benutzer entfernt")+tokens), http.StatusSeeOther)
}

func (s *Server) handleAdminTenantUserRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	tenantIDRaw := strings.TrimSpace(r.PathValue("id"))
	userIDRaw := strings.TrimSpace(r.PathValue("userID"))
	tenantID, err := strconv.ParseInt(tenantIDRaw, 10, 64)
	if err != nil {
		http.Error(w, "invalid tenant id", http.StatusBadRequest)
		return
	}
	userID, err := strconv.ParseInt(userIDRaw, 10, 64)
	if err != nil {
		http.Error(w, "invalid user id", http.StatusBadRequest)
		return
	}

	tokens := s.userTokenQuery(r, tenantID, userID, "")
	if err := s.controlStore.RemoveUserFromTenant(r.Context(), tenantID, userID); err != nil {
		s.logger.Error("remove tenant user failed", "tenant_id", tenantID, "user_id", userID, "error", err)
		http.Redirect(w, r, fmt.Sprintf("/admin/tenants/%d/local-users?error=%s", tenantID, url.QueryEscape(localUserSaveErrorMessage(err, "Benutzer konnte nicht entfernt werden"))), http.StatusSeeOther)
		return
	}
	s.writeAudit(r, "tenant_user.remove", "tenant", tenantID, fmt.Sprintf("user_id=%d", userID))

	http.Redirect(w, r, fmt.Sprintf("/admin/tenants/%d/local-users?notice=%s", tenantID, url.QueryEscape("Benutzer entfernt")+tokens), http.StatusSeeOther)
}

// localUserSaveErrorMessage maps validation errors to user-facing messages;
// everything else stays generic (details are logged).
func localUserSaveErrorMessage(err error, fallback string) string {
	if errors.Is(err, store.ErrPasswordTooShort) {
		return fmt.Sprintf("Das Passwort muss mindestens %d Zeichen haben", store.MinLocalPasswordLength)
	}
	if errors.Is(err, store.ErrLastTenantAdmin) {
		return "Das ist der letzte Admin des Tenants. Mach zuerst jemand anderen zum Admin."
	}
	return fallback
}

// localUserCreatedNotice also turns a deleted local login on again: the new
// account would be useless without it.
func (s *Server) localUserCreatedNotice(r *http.Request, tenantID int64) string {
	notice := "Lokaler Benutzer erstellt"
	enabled, err := s.controlStore.EnsureLocalAuthProvider(r.Context(), tenantID, true)
	if err != nil {
		s.logger.Error("enable local auth provider failed", "tenant_id", tenantID, "error", err)
	}
	if enabled {
		notice = "Lokaler Benutzer erstellt. Die gelöschte lokale Anmeldung ist damit wieder aktiv."
	}
	return notice
}

// userTokenQuery returns the redirect parameter with the number of API tokens
// the user created, empty if there are none or newRole keeps the user an admin.
// Call it before the change: a removed user can no longer be matched.
func (s *Server) userTokenQuery(r *http.Request, tenantID, userID int64, newRole string) string {
	if store.NormalizeTenantRole(newRole) == "admin" {
		return ""
	}
	count, err := s.controlStore.CountAPITokensCreatedBy(r.Context(), tenantID, userID)
	if err != nil {
		s.logger.Error("count api tokens of user failed", "tenant_id", tenantID, "user_id", userID, "error", err)
	}
	if count == 0 {
		return ""
	}
	return "&tokens=" + strconv.Itoa(count)
}

func userTokenCount(r *http.Request) int {
	count, _ := strconv.Atoi(r.URL.Query().Get("tokens"))
	return max(count, 0)
}

func (s *Server) handleAdminTenantUserUnblock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tenantID, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil {
		http.Error(w, "invalid tenant id", http.StatusBadRequest)
		return
	}
	userID, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("userID")), 10, 64)
	if err != nil {
		http.Error(w, "invalid user id", http.StatusBadRequest)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if err := s.controlStore.UnblockTenantUser(r.Context(), tenantID, userID, r.FormValue("role")); err != nil {
		s.logger.Error("unblock tenant user failed", "tenant_id", tenantID, "user_id", userID, "error", err)
		http.Redirect(w, r, fmt.Sprintf("/admin/tenants/%d/local-users?error=%s", tenantID, url.QueryEscape("Benutzer konnte nicht wieder hinzugefügt werden")), http.StatusSeeOther)
		return
	}
	s.writeAudit(r, "tenant_user.unblock", "tenant", tenantID, fmt.Sprintf("user_id=%d", userID))
	http.Redirect(w, r, fmt.Sprintf("/admin/tenants/%d/local-users?notice=%s", tenantID, url.QueryEscape("Benutzer wieder hinzugefügt")), http.StatusSeeOther)
}
