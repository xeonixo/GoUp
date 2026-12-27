package httpserver

import (
	"testing"
	"time"

	"goup/internal/monitor"
	store "goup/internal/store/sqlite"
)

// "All systems operational" must mean that the shown services are actually being checked and are
// fine: a paused service, a monitor without a result, or a listed ongoing incident is not that.
func TestStatusPageOverallWithoutCheckedServices(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	up := &monitor.Result{Status: monitor.StatusUp, CheckedAt: now.Add(-time.Minute)}
	down := &monitor.Result{Status: monitor.StatusDown, CheckedAt: now.Add(-time.Minute)}

	view := func(snapshots []monitor.Snapshot, incidents []store.StatusPageIncident) statusPageView {
		t.Helper()
		selected := make([]store.StatusPageMonitor, 0, len(snapshots))
		for _, snap := range snapshots {
			selected = append(selected, store.StatusPageMonitor{MonitorID: snap.Monitor.ID})
		}
		return buildStatusPageView(store.StatusPageSettings{Enabled: true}, selected, snapshots, nil, incidents, "Acme", nil, now, monitor.MaintenanceSet{}, "")
	}

	paused := monitor.Snapshot{Monitor: monitor.Monitor{ID: 1, Name: "api", Enabled: false}, LastResult: up}
	pausedView := view([]monitor.Snapshot{paused}, []store.StatusPageIncident{{MonitorID: 1, DisplayName: "api", StartedAt: now.Add(-time.Hour)}})
	if pausedView.OverallClass == "is-ok" || pausedView.OverallLabel != "No current checks" {
		t.Errorf("paused only: %q %q, want a neutral banner and no OK", pausedView.OverallClass, pausedView.OverallLabel)
	}

	never := monitor.Snapshot{Monitor: monitor.Monitor{ID: 2, Name: "web", Enabled: true}}
	if got := view([]monitor.Snapshot{never}, nil); got.OverallClass == "is-ok" || got.OverallLabel != "No current checks" {
		t.Errorf("never checked: %q %q", got.OverallClass, got.OverallLabel)
	}

	healthy := monitor.Snapshot{Monitor: monitor.Monitor{ID: 3, Name: "shop", Enabled: true}, LastResult: up}
	if got := view([]monitor.Snapshot{healthy, never}, nil); got.OverallClass == "is-ok" || got.OverallLabel != "Status partly unknown" {
		t.Errorf("one unknown: %q %q", got.OverallClass, got.OverallLabel)
	}

	// An ongoing incident stays listed on the page, so the banner must not contradict it.
	if got := view([]monitor.Snapshot{healthy}, []store.StatusPageIncident{{MonitorID: 3, DisplayName: "shop", StartedAt: now.Add(-time.Minute)}}); got.OverallClass == "is-ok" {
		t.Errorf("open incident with all up: %q %q", got.OverallClass, got.OverallLabel)
	}

	if got := view([]monitor.Snapshot{healthy}, nil); got.OverallClass != "is-ok" || got.OverallLabel != "All systems operational" {
		t.Errorf("all up: %q %q", got.OverallClass, got.OverallLabel)
	}

	broken := monitor.Snapshot{Monitor: monitor.Monitor{ID: 4, Name: "db", Enabled: true}, LastResult: down}
	if got := view([]monitor.Snapshot{healthy, broken}, nil); got.OverallClass != "is-partial" || got.OverallLabel != "Partial outage" {
		t.Errorf("one down: %q %q", got.OverallClass, got.OverallLabel)
	}
}
