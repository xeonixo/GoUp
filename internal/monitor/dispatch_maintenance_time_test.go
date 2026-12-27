package monitor

import (
	"context"
	"testing"
	"time"
)

// windowedMaintenanceStore evaluates a real maintenance window at the time it is asked about.
type windowedMaintenanceStore struct {
	*runnerTestStore
	window MaintenanceWindow
}

func (s *windowedMaintenanceStore) ActiveMaintenance(_ context.Context, monitorID int64, group string, at time.Time) bool {
	return s.window.Covers(monitorID, group) && s.window.ActiveAt(at)
}

// TestMaintenanceIsJudgedAtTheCheckTime covers a buffered result from a remote node: a down
// recorded inside a network maintenance window that is delivered after the window ended still
// belongs to the window and must not open an incident or alert.
func TestMaintenanceIsJudgedAtTheCheckTime(t *testing.T) {
	window := MaintenanceWindow{
		StartsAt:   time.Date(2026, 5, 12, 2, 0, 0, 0, time.UTC),
		EndsAt:     time.Date(2026, 5, 12, 3, 0, 0, 0, time.UTC),
		Recurrence: RecurrenceNone,
		Scope:      MaintenanceScopeAll,
	}
	store := &windowedMaintenanceStore{runnerTestStore: &runnerTestStore{}, window: window}
	notifier := &countingNotifier{}
	d := testDispatcher(store, notifier)
	// Delivered one minute after the window ended.
	d.now = func() time.Time { return time.Date(2026, 5, 12, 3, 1, 0, 0, time.UTC) }

	monitor := Monitor{ID: 31, NotifyOnRecovery: true, AnnouncedStatus: StatusUp}
	checkedAt := time.Date(2026, 5, 12, 2, 30, 0, 0, time.UTC)
	d.ProcessResult(context.Background(), Snapshot{Monitor: monitor, LastResult: &Result{Status: StatusUp}}, Result{MonitorID: 31, Status: StatusDown, CheckedAt: checkedAt})
	if notifier.calls != 0 {
		t.Fatalf("a result from inside the window alerted %d times", notifier.calls)
	}
	if len(store.states) != 0 {
		t.Fatalf("a result from inside the window recorded a state: %+v", store.states)
	}
	if len(store.results) != 1 || !store.results[0].InMaintenance {
		t.Fatalf("result not stored as maintenance: %+v", store.results)
	}

	// A result from after the window is real downtime again.
	d.ProcessResult(context.Background(), Snapshot{Monitor: monitor, LastResult: &Result{Status: StatusUp}}, Result{MonitorID: 31, Status: StatusDown, CheckedAt: time.Date(2026, 5, 12, 3, 30, 0, 0, time.UTC)})
	if notifier.calls != 1 {
		t.Fatalf("notifications = %d, want the outage after the window", notifier.calls)
	}
}
