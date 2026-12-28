package sqlite

import (
	"testing"
	"time"

	"goup/internal/monitor"
)

func TestProcessResultRefreshesAnnouncedStateAndLastAlert(t *testing.T) {
	ctx, st, id, _, snapshot, started, notifier := newGenerationFixture(t)
	oldAlert := started.Add(-time.Hour)
	snapshot.Monitor.RemindEveryMinutes = 15
	snapshot.Monitor.LastAlertAt = &oldAlert
	dispatcher := monitor.NewDispatcher(nil, st, notifier)

	dispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started, Status: monitor.StatusDown})
	dispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started.Add(time.Second), Status: monitor.StatusDown})

	if captured := notifier.captured(); len(captured) != 1 {
		t.Fatalf("notifications from one outage = %d, want exactly one: %+v", len(captured), captured)
	}
}

func TestProcessResultRefreshesMuteCatchUpState(t *testing.T) {
	ctx, st, id, _, snapshot, started, notifier := newGenerationFixture(t)
	dispatcher := monitor.NewDispatcher(nil, st, notifier)
	until := time.Now().UTC().Add(time.Hour)
	if _, err := st.SetMonitorsMutedUntil(ctx, []int64{id}, &until); err != nil {
		t.Fatalf("mute monitor: %v", err)
	}

	dispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started, Status: monitor.StatusDown})
	if captured := notifier.captured(); len(captured) != 0 {
		t.Fatalf("result arriving after mute sent notifications: %+v", captured)
	}

	if _, err := st.SetMonitorsMutedUntil(ctx, []int64{id}, nil); err != nil {
		t.Fatalf("unmute monitor: %v", err)
	}
	dispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started.Add(time.Second), Status: monitor.StatusDown})
	captured := notifier.captured()
	if len(captured) != 1 || !captured[0].CatchUp || captured[0].Previous != monitor.StatusUp || captured[0].Current != monitor.StatusDown {
		t.Fatalf("notifications after mute = %+v, want one up-to-down catch-up", captured)
	}
}
