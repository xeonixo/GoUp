package httpserver

import (
	"goup/internal/monitor"
	"goup/web"
	"testing"
	"time"
)

func TestGroupStatusInfoIsTranslated(t *testing.T) {
	catalog, err := loadTranslationCatalog(web.FS, "i18n")
	if err != nil {
		t.Fatal(err)
	}
	cases := [][]string{{}, {"MAINTENANCE"}, {"DOWN"}, {"UNKNOWN"}, {"UP", "DOWN"}, {"DEGRADED"}, {"UP"}, {"PAUSED"}, {"UP", "PAUSED"}}
	for _, statuses := range cases {
		items := make([]monitorView, len(statuses))
		for i, status := range statuses {
			items[i].StatusLabel = status
		}
		_, _, key := aggregateServiceStatus(items)
		for _, lang := range []string{"en", "de"} {
			if catalog.translations[lang][key] == "" {
				t.Errorf("%v: no %s translation for %q", statuses, lang, key)
			}
		}
	}
}

func TestMonitorStatusSummaryIsTranslated(t *testing.T) {
	catalog, err := loadTranslationCatalog(web.FS, "i18n")
	if err != nil {
		t.Fatal(err)
	}
	views := buildMonitorViews([]monitor.Snapshot{{Monitor: monitor.Monitor{Enabled: true}}, {}}, nil, time.Now(), supportedTrendRanges[0], nil, monitor.MaintenanceSet{})
	for _, v := range views {
		for _, lang := range []string{"en", "de"} {
			if catalog.translations[lang][v.StatusSummary] == "" {
				t.Errorf("%s: no %s translation for %q", v.StatusLabel, lang, v.StatusSummary)
			}
		}
	}
}

func TestCompactBoardLabels(t *testing.T) {
	for d, want := range map[time.Duration]string{time.Minute: "1m", time.Hour: "1h", 90 * time.Second: "1m30s", 10 * time.Second: "10s"} {
		if got := compactDuration(d); got != want {
			t.Errorf("compactDuration(%v) = %q, want %q", d, got, want)
		}
	}
	for label, want := range map[string]string{"99.95% Uptime / 24h": "99.95%", "100.00% Uptime / 7d": "100%", "Keine Daten": "—"} {
		if got := uptimeShort(label); got != want {
			t.Errorf("uptimeShort(%q) = %q, want %q", label, got, want)
		}
	}
}

func TestPausedMonitorDoesNotDegradeGroup(t *testing.T) {
	if label, _, _ := aggregateServiceStatus([]monitorView{{StatusLabel: "UP"}, {StatusLabel: "PAUSED"}}); label != "UP" {
		t.Errorf("up + paused = %s, want UP", label)
	}
	if label, _, _ := aggregateServiceStatus([]monitorView{{StatusLabel: "DOWN"}, {StatusLabel: "UP"}, {StatusLabel: "PAUSED"}}); label != "DEGRADED" {
		t.Errorf("down + up + paused = %s, want DEGRADED", label)
	}
}
