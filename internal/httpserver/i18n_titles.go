package httpserver

import "strings"

// pageTitleKeys maps the parts of page titles ("Einstellungen · Profil · GoUp") to translations.
// Parts that are not listed, such as tenant names, stay as they are.
var pageTitleKeys = map[string]string{
	"Control-Plane Zugriff":    "title.control_plane_access",
	"Control-Plane Setup":      "title.control_plane_setup",
	"Control-Plane Sicherheit": "title.control_plane_security",
	"Allgemein":                "title.general",
	"OIDC-Provider":            "title.oidc_providers",
	"Benutzerverwaltung":       "title.user_management",
	"Tenants verwalten":        "title.manage_tenants",
	"Tenant auswählen":         "title.select_tenant",
	"Statusänderungen":         "title.state_changes",
	"Notification-Events":      "title.notification_events",
	"Passwort zurücksetzen":    "title.reset_password",
	"Neues Passwort":           "title.new_password",
	"Monitore importieren":     "title.import_monitors",
	"Import-Vorschau":          "title.import_preview",
	"Einstellungen":            "title.settings",
	"Benutzer":                 "title.users",
	"Lokales Konto":            "title.local_account",
	"Wartungsfenster":          "title.maintenance_windows",
	"Profil":                   "title.profile",
	"Status & Metriken":        "title.status_metrics",
	"WebHooks":                 "title.webhooks",
	"Reports":                  "title.reports",
}

// pageTitlePrefixKeys maps parts that end in a tenant name; the translation repeats it as {details}.
var pageTitlePrefixKeys = map[string]string{
	"Tenant bearbeiten: ":   "title.edit_tenant",
	"Provider für ":         "title.providers_for",
	"Benutzer für ":         "title.users_for",
	"Lokaler Benutzer für ": "title.local_user_for",
	"Remote Nodes für ":     "title.remote_nodes_for",
}

func localizePageTitle(translations map[string]string, title string) string {
	parts := strings.Split(title, " · ")
	for i, part := range parts {
		if key, ok := pageTitleKeys[part]; ok {
			parts[i] = translateFlashMessage(translations, key, part, nil)
			continue
		}
		for prefix, key := range pageTitlePrefixKeys {
			if name, ok := strings.CutPrefix(part, prefix); ok {
				parts[i] = translateFlashMessage(translations, key, part, map[string]string{"details": name})
			}
		}
	}
	return strings.Join(parts, " · ")
}
