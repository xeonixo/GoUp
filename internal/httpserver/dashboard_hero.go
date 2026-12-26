package httpserver

import (
	"fmt"
	store "goup/internal/store/sqlite"
	"strings"
	"time"
)

type heroPartView struct {
	Text  string
	Class string
}

type heroIncidentView struct {
	ID          int64
	Name        string
	Group       string
	Cause       string
	StatusLabel string
	StatusClass string
	SinceRaw    string
	Since       string
}

// dashboardHeroView is the statement above the board: what is wrong right now, and how the
// selected range went.
type dashboardHeroView struct {
	Headline  []heroPartView
	Facts     []string
	Incidents []heroIncidentView
}

// formatHeroUptime renders one rounded-down decimal; only a range without a single miss reads 100%.
func formatHeroUptime(up, effective int) string {
	value := uptimeBasisPoints(up, effective)
	if value == 10000 {
		return "100%"
	}
	return fmt.Sprintf("%d.%d%%", value/100, value/10%10)
}

func buildDashboardHero(groups []monitorGroupView, stats store.DashboardStats, incidentStarts map[int64]time.Time, selected trendRange, translations map[string]string) dashboardHeroView {
	t := func(key string, args ...any) string { return fmt.Sprintf(translations["dashboard.hero."+key], args...) }
	count := func(key string, n int) string {
		if n == 1 {
			return t(key+"_one", n)
		}
		return t(key+"_other", n)
	}

	hero := dashboardHeroView{}
	statuses := map[string]int{}
	total, up, effective := 0, 0, 0
	for _, group := range groups {
		for _, service := range group.Services {
			for _, item := range service.Monitors {
				total++
				statuses[item.StatusLabel]++
				for _, point := range item.TrendPoints {
					up += point.UpChecks
					effective += point.EffectiveChecks
				}
				if item.StatusLabel != "DOWN" && item.StatusLabel != "DEGRADED" {
					continue
				}
				cause := item.StatusSummary
				if translated := translations[cause]; translated != "" {
					cause = translated
				}
				incident := heroIncidentView{ID: item.ID, Name: item.Name, Group: service.Title, Cause: strings.TrimSpace(cause), StatusLabel: item.StatusLabel, StatusClass: item.StatusClass}
				if started, ok := incidentStarts[item.ID]; ok {
					incident.SinceRaw = started.UTC().Format(time.RFC3339)
					incident.Since = started.UTC().Format("2006-01-02 15:04 UTC")
				}
				hero.Incidents = append(hero.Incidents, incident)
			}
		}
	}

	down, degraded := statuses["DOWN"], statuses["DEGRADED"]
	enabled := stats.EnabledMonitorCount
	switch {
	case total == 0:
		return hero
	case enabled == 0:
		hero.Headline = []heroPartView{{Text: t("all_paused")}}
	case down > 0:
		hero.Headline = []heroPartView{{Text: count("down", down), Class: "is-down"}}
		if degraded > 0 {
			hero.Headline = append(hero.Headline, heroPartView{Text: t("degraded_more", degraded), Class: "is-degraded"})
		}
	case degraded > 0:
		hero.Headline = []heroPartView{{Text: count("degraded", degraded), Class: "is-degraded"}}
	case statuses["UP"] == enabled:
		hero.Headline = []heroPartView{{Text: t("all_up")}}
	case statuses["UP"] == 0 && statuses["UNKNOWN"] > 0:
		hero.Headline = []heroPartView{{Text: t("pending")}}
	default:
		hero.Headline = []heroPartView{{Text: t("no_problems")}}
	}

	if enabled > 0 {
		hero.Facts = append(hero.Facts, t("up_of", statuses["UP"], enabled))
	}
	if paused := total - enabled; paused > 0 {
		hero.Facts = append(hero.Facts, t("paused", paused))
	}
	if n := statuses["MAINTENANCE"]; n > 0 {
		hero.Facts = append(hero.Facts, t("maintenance", n))
	}
	// The rows below list the failing monitors; only say more when the incident log disagrees.
	if stats.OpenIncidentCount != len(hero.Incidents) {
		hero.Facts = append(hero.Facts, count("incidents", stats.OpenIncidentCount))
	}
	if effective > 0 {
		hero.Facts = append(hero.Facts, t("uptime_"+selected.Value, formatHeroUptime(up, effective)))
	}
	return hero
}
