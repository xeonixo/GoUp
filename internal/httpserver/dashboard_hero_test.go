package httpserver

import (
	store "goup/internal/store/sqlite"
	"goup/web"
	"strings"
	"testing"
	"time"
)

func TestDashboardHero(t *testing.T) {
	catalog, err := loadTranslationCatalog(web.FS, "i18n")
	if err != nil {
		t.Fatal(err)
	}
	en := catalog.translations["en"]
	groups := func(statuses ...string) []monitorGroupView {
		items := make([]monitorView, len(statuses))
		for i, status := range statuses {
			items[i] = monitorView{ID: int64(i + 1), StatusLabel: status, TrendPoints: []trendPointView{{UpChecks: 49, EffectiveChecks: 50}}}
		}
		return []monitorGroupView{{Services: []monitorServiceGroupView{{Title: "Web", Monitors: items}}}}
	}
	render := func(enabled, open int, lang map[string]string, statuses ...string) string {
		hero := buildDashboardHero(groups(statuses...), store.DashboardStats{EnabledMonitorCount: enabled, OpenIncidentCount: open}, map[int64]time.Time{1: time.Unix(0, 0)}, supportedTrendRanges[0], lang)
		parts := make([]string, 0, len(hero.Headline))
		for _, part := range hero.Headline {
			parts = append(parts, part.Text)
		}
		return strings.Join(parts, ", ") + " | " + strings.Join(hero.Facts, ", ")
	}
	for _, tc := range []struct{ got, want string }{
		{render(2, 1, en, "DOWN", "UP", "PAUSED"), "1 monitor down | 1 of 2 up, 1 paused, 98.0% uptime in the last 24 h"},
		{render(3, 3, en, "DOWN", "DOWN", "DEGRADED"), "2 monitors down, 1 degraded | 0 of 3 up, 98.0% uptime in the last 24 h"},
		{render(1, 0, en, "UP"), "All monitors up | 1 of 1 up, 98.0% uptime in the last 24 h"},
		{render(0, 0, en, "PAUSED"), "No monitor is active | 1 paused, 98.0% uptime in the last 24 h"},
		{render(2, 2, catalog.translations["de"], "DOWN", "DOWN"), "2 Monitore ausgefallen | 0 von 2 erreichbar, 98.0% Verfügbarkeit in den letzten 24 Std."},
		{render(0, 0, en), " | "},
	} {
		if tc.got != tc.want {
			t.Errorf("got %q, want %q", tc.got, tc.want)
		}
	}
	for _, lang := range []string{"en", "de"} {
		for _, r := range supportedTrendRanges {
			if catalog.translations[lang]["dashboard.hero.uptime_"+r.Value] == "" {
				t.Errorf("%s: no uptime sentence for %s", lang, r.Value)
			}
		}
	}
	if got := formatHeroUptime(9999, 10000); got != "99.9%" {
		t.Errorf("formatHeroUptime rounds up: %s", got)
	}
}

func TestDashboardBoardEmptyState(t *testing.T) {
	tmpl := renderTestServer(t).templates["dashboard"]
	for canWrite, wantButton := range map[bool]bool{true: true, false: false} {
		var buf strings.Builder
		data := pageData{CanWrite: canWrite, Translations: map[string]string{}, MonitorGroups: []monitorGroupView{{}}}
		if err := tmpl.ExecuteTemplate(&buf, "dashboard_board", data); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), "board-empty-state") || strings.Contains(buf.String(), "js-open-create") != wantButton {
			t.Errorf("canWrite=%v: %s", canWrite, buf.String())
		}
	}
}
