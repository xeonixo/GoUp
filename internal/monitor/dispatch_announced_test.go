package monitor

import (
	"context"
	"testing"
	"time"
)

// stepResult runs one result through the dispatcher with fresh store statuses, like consecutive
// checks of the same monitor.
func stepResult(t *testing.T, d *Dispatcher, snapshot Snapshot, result Result) {
	t.Helper()
	d.ProcessResult(context.Background(), snapshot, result)
}

// TestMuteCatchUpAnnouncesUnconfirmedFailure covers "alert after N" followed by a mute: the
// catch-up marker must hold the announced status, so the outage that never passed the
// confirmation before the mute is still announced afterwards.
func TestMuteCatchUpAnnouncesUnconfirmedFailure(t *testing.T) {
	now := time.Now().UTC()
	store := &runnerTestStore{}
	notifier := &countingNotifier{}
	d := testDispatcher(store, notifier)
	d.now = func() time.Time { return now }

	monitor := Monitor{ID: 11, ConfirmAfter: 3, NotifyOnRecovery: true, AnnouncedStatus: StatusUp}
	store.recentStatuses = []Status{StatusDown, StatusUp}
	stepResult(t, d, Snapshot{Monitor: monitor, LastResult: &Result{Status: StatusUp}}, Result{MonitorID: 11, Status: StatusDown, CheckedAt: now})
	if notifier.calls != 0 {
		t.Fatalf("unconfirmed failure notified %d times", notifier.calls)
	}

	// The mute starts while the failure is still unconfirmed; the following failures are muted.
	until := now.Add(time.Hour)
	monitor.MutedUntil = &until
	store.recentStatuses = []Status{StatusDown, StatusDown, StatusUp}
	stepResult(t, d, Snapshot{Monitor: monitor, LastResult: &Result{Status: StatusDown}}, Result{MonitorID: 11, Status: StatusDown, CheckedAt: now})
	store.recentStatuses = []Status{StatusDown, StatusDown, StatusDown, StatusUp}
	stepResult(t, d, Snapshot{Monitor: monitor, LastResult: &Result{Status: StatusDown}}, Result{MonitorID: 11, Status: StatusDown, CheckedAt: now})
	if notifier.calls != 0 {
		t.Fatalf("muted monitor notified %d times", notifier.calls)
	}

	// The mute is over and the monitor is still down: one catch-up for the whole period. The
	// marker comes from the store, like it would after a restart.
	marker, ok := store.markers[11]
	if !ok {
		t.Fatalf("a suppressed transition must arm the catch-up marker")
	}
	if marker != StatusUp {
		t.Fatalf("catch-up marker = %q, want the announced status up", marker)
	}
	monitor.MutedUntil = nil
	monitor.MuteStartStatus = marker
	store.recentStatuses = []Status{StatusDown, StatusDown, StatusDown, StatusUp}
	stepResult(t, d, Snapshot{Monitor: monitor, LastResult: &Result{Status: StatusDown}}, Result{MonitorID: 11, Status: StatusDown, CheckedAt: now})
	if notifier.calls != 1 {
		t.Fatalf("notifier calls = %d, want one catch-up after the mute", notifier.calls)
	}
}

// TestFirstCheckEverDownIsAnnounced covers a monitor whose very first result is a failure: without
// a baseline nothing was announced, so the failure is news.
func TestFirstCheckEverDownIsAnnounced(t *testing.T) {
	store := &runnerTestStore{}
	var captured []Transition
	d := testDispatcher(store, notifierFunc(func(tr Transition) { captured = append(captured, tr) }))
	d.ProcessResult(context.Background(), Snapshot{Monitor: Monitor{ID: 12, NotifyOnRecovery: true}}, Result{MonitorID: 12, Status: StatusDown, CheckedAt: time.Now()})
	if len(captured) != 1 {
		t.Fatalf("notifications = %d, want 1 for the first check", len(captured))
	}
	if captured[0].Previous != StatusUnknown || captured[0].Current != StatusDown {
		t.Fatalf("unexpected transition: %+v", captured[0])
	}
	if store.announced[12] != StatusDown {
		t.Fatalf("announced status = %q, want down", store.announced[12])
	}
}

// TestFirstHealthyCheckIsOnlyTheBaseline keeps the first up result silent.
func TestFirstHealthyCheckIsOnlyTheBaseline(t *testing.T) {
	store := &runnerTestStore{}
	notifier := &countingNotifier{}
	d := testDispatcher(store, notifier)
	d.ProcessResult(context.Background(), Snapshot{Monitor: Monitor{ID: 13, NotifyOnRecovery: true}}, Result{MonitorID: 13, Status: StatusUp, CheckedAt: time.Now()})
	if notifier.calls != 0 {
		t.Fatalf("first healthy check notified %d times", notifier.calls)
	}
	if store.announced[13] != StatusUp {
		t.Fatalf("announced status = %q, want up", store.announced[13])
	}
}

// TestLoweredConfirmAfterAnnouncesPendingFailure covers "alert after" lowered while a failure
// streak is running: the streak that was never announced is still announced.
func TestLoweredConfirmAfterAnnouncesPendingFailure(t *testing.T) {
	store := &runnerTestStore{}
	notifier := &countingNotifier{}
	d := testDispatcher(store, notifier)
	monitor := Monitor{ID: 14, ConfirmAfter: 2, NotifyOnRecovery: true, AnnouncedStatus: StatusUp}
	// Three failures were seen while the threshold was 5; nothing was announced.
	store.recentStatuses = []Status{StatusDown, StatusDown, StatusDown, StatusUp}
	d.ProcessResult(context.Background(), Snapshot{Monitor: monitor, LastResult: &Result{Status: StatusDown}}, Result{MonitorID: 14, Status: StatusDown, CheckedAt: time.Now()})
	if notifier.calls != 1 {
		t.Fatalf("notifier calls = %d, want the pending outage announced", notifier.calls)
	}
}

// TestRemindersResumeAfterRecoveryInsideMaintenanceWindow covers a recovery hidden by a
// maintenance window: the outage was announced, so its reminder series must survive.
func TestRemindersResumeAfterRecoveryInsideMaintenanceWindow(t *testing.T) {
	now := time.Now().UTC()
	last := now.Add(-3 * time.Hour)
	store := &runnerTestStore{inMaintenance: true}
	notifier := &countingNotifier{}
	d := testDispatcher(store, notifier)
	d.now = func() time.Time { return now }
	monitor := Monitor{ID: 15, RemindEveryMinutes: 60, LastAlertAt: &last, NotifyOnRecovery: true, AnnouncedStatus: StatusDown}
	d.ProcessResult(context.Background(), Snapshot{Monitor: monitor, LastResult: &Result{Status: StatusDown}}, Result{MonitorID: 15, Status: StatusUp, CheckedAt: now})
	if notifier.calls != 0 {
		t.Fatalf("recovery inside the window notified %d times", notifier.calls)
	}
	for _, alert := range store.lastAlerts {
		if alert == nil {
			t.Fatalf("the suppressed recovery cleared the reminder baseline")
		}
	}

	// The window is over, the monitor is down again: the reminder series continues.
	store.inMaintenance = false
	monitor.MuteStartStatus = StatusDown
	d.ProcessResult(context.Background(), Snapshot{Monitor: monitor, LastResult: &Result{Status: StatusUp}}, Result{MonitorID: 15, Status: StatusDown, CheckedAt: now})
	if notifier.calls != 1 {
		t.Fatalf("notifier calls = %d, want one reminder for the ongoing outage", notifier.calls)
	}
}

// TestRecoveryAfterAnnouncedUnknownIsSent covers a recovery whose failure streak did not reach the
// confirmation threshold: "unknown" was announced, so the change back to up is news.
func TestRecoveryAfterAnnouncedUnknownIsSent(t *testing.T) {
	store := &runnerTestStore{}
	notifier := &countingNotifier{}
	d := testDispatcher(store, notifier)
	monitor := Monitor{ID: 16, ConfirmAfter: 3, NotifyOnRecovery: true, AnnouncedStatus: StatusUnknown}
	store.recentStatuses = []Status{StatusUp, StatusDown, StatusUnknown, StatusDown}
	d.ProcessResult(context.Background(), Snapshot{Monitor: monitor, LastResult: &Result{Status: StatusDown}}, Result{MonitorID: 16, Status: StatusUp, CheckedAt: time.Now()})
	if notifier.calls != 1 {
		t.Fatalf("notifier calls = %d, want the recovery announced", notifier.calls)
	}
}

func TestNewMonitorConfirmedFailureUsesAnnouncedStatus(t *testing.T) {
	store := &runnerTestStore{}
	var captured []Transition
	d := testDispatcher(store, notifierFunc(func(tr Transition) { captured = append(captured, tr) }))
	item := Monitor{ID: 17, ConfirmAfter: 2, NotifyOnRecovery: true}
	at := time.Now().UTC()

	store.recentStatuses = []Status{StatusDown}
	d.ProcessResult(context.Background(), Snapshot{Monitor: item}, Result{MonitorID: item.ID, Status: StatusDown, CheckedAt: at})
	store.recentStatuses = []Status{StatusDown, StatusDown}
	d.ProcessResult(context.Background(), Snapshot{Monitor: item, LastResult: &Result{Status: StatusDown}}, Result{MonitorID: item.ID, Status: StatusDown, CheckedAt: at.Add(time.Minute)})

	if len(captured) != 1 {
		t.Fatalf("notifications = %d, want the confirmed first outage", len(captured))
	}
	if captured[0].Previous != StatusUnknown || captured[0].Current != StatusDown {
		t.Fatalf("unexpected first-outage transition: %+v", captured[0])
	}
}

func TestSuppressedFirstFailureGetsOneCatchUp(t *testing.T) {
	for _, kind := range []string{"maintenance", "mute"} {
		t.Run(kind, func(t *testing.T) {
			store := &runnerTestStore{}
			var captured []Transition
			d := testDispatcher(store, notifierFunc(func(tr Transition) { captured = append(captured, tr) }))
			item := Monitor{ID: 18, NotifyOnRecovery: true}
			at := time.Now().UTC()
			if kind == "maintenance" {
				store.inMaintenance = true
			} else {
				until := at.Add(time.Hour)
				item.MutedUntil = &until
			}

			d.ProcessResult(context.Background(), Snapshot{Monitor: item}, Result{MonitorID: item.ID, Status: StatusDown, CheckedAt: at})
			if kind == "maintenance" {
				store.inMaintenance = false
			} else {
				item.MutedUntil = nil
			}
			item.MuteStartStatus = store.markers[item.ID]
			d.ProcessResult(context.Background(), Snapshot{Monitor: item, LastResult: &Result{Status: StatusDown}}, Result{MonitorID: item.ID, Status: StatusDown, CheckedAt: at.Add(time.Minute)})

			if len(captured) != 1 || !captured[0].CatchUp || captured[0].Current != StatusDown {
				t.Fatalf("notifications = %+v, want one down catch-up", captured)
			}
		})
	}
}

func TestSuppressedFirstFailureDoesNotInventRecovery(t *testing.T) {
	store := &runnerTestStore{inMaintenance: true}
	notifier := &countingNotifier{}
	d := testDispatcher(store, notifier)
	item := Monitor{ID: 19, NotifyOnRecovery: true}
	at := time.Now().UTC()
	d.ProcessResult(context.Background(), Snapshot{Monitor: item}, Result{MonitorID: item.ID, Status: StatusDown, CheckedAt: at})
	store.inMaintenance = false
	item.MuteStartStatus = store.markers[item.ID]
	d.ProcessResult(context.Background(), Snapshot{Monitor: item, LastResult: &Result{Status: StatusDown}}, Result{MonitorID: item.ID, Status: StatusUp, CheckedAt: at.Add(time.Minute)})
	if notifier.calls != 0 {
		t.Fatalf("recovery for an unannounced first outage was sent %d times", notifier.calls)
	}
}

func TestFirstHealthyResultAfterSuppressionStaysSilent(t *testing.T) {
	store := &runnerTestStore{inMaintenance: true}
	notifier := &countingNotifier{}
	d := testDispatcher(store, notifier)
	item := Monitor{ID: 20, NotifyOnRecovery: true}
	at := time.Now().UTC()
	d.ProcessResult(context.Background(), Snapshot{Monitor: item}, Result{MonitorID: item.ID, Status: StatusUp, CheckedAt: at})
	store.inMaintenance = false
	item.MuteStartStatus = store.markers[item.ID]
	d.ProcessResult(context.Background(), Snapshot{Monitor: item, LastResult: &Result{Status: StatusUp}}, Result{MonitorID: item.ID, Status: StatusUp, CheckedAt: at.Add(time.Minute)})
	if notifier.calls != 0 {
		t.Fatalf("healthy first results notified %d times", notifier.calls)
	}
}

func TestMuteCatchUpUsesAnnouncedStatus(t *testing.T) {
	for _, tc := range []struct {
		name         string
		current      Status
		wantCalls    int
		wantPrevious Status
	}{
		{name: "continuing unannounced outage", current: StatusDown, wantCalls: 1, wantPrevious: StatusUp},
		{name: "recovery of unannounced outage", current: StatusUp, wantCalls: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &runnerTestStore{}
			var captured []Transition
			d := testDispatcher(store, notifierFunc(func(tr Transition) { captured = append(captured, tr) }))
			item := Monitor{ID: 21, MuteStartStatus: StatusDown, AnnouncedStatus: StatusUp, NotifyOnRecovery: true}
			d.ProcessResult(context.Background(), Snapshot{Monitor: item, LastResult: &Result{Status: StatusDown}}, Result{MonitorID: item.ID, Status: tc.current, CheckedAt: time.Now().UTC()})
			if len(captured) != tc.wantCalls {
				t.Fatalf("notifications = %+v, want %d", captured, tc.wantCalls)
			}
			if tc.wantCalls == 1 && (!captured[0].CatchUp || captured[0].Previous != tc.wantPrevious || captured[0].Current != tc.current) {
				t.Fatalf("unexpected catch-up: %+v", captured[0])
			}
		})
	}
}
