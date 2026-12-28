package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"goup/internal/monitor"
)

// TestFutureLastResultDoesNotFreezeTheMonitor covers a host that stored a result from a wrong
// clock. The stored future timestamp must not mark every later result as stale: that froze the
// monitor (displayed status, incidents and alerts) until real time caught up.
func TestFutureLastResultDoesNotFreezeTheMonitor(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	id, err := st.CreateMonitor(ctx, CreateMonitorParams{
		Name: "api", Kind: monitor.KindHTTPS, Target: "https://example.com", Interval: time.Minute,
		Timeout: 10 * time.Second, Enabled: true, TLSMode: monitor.TLSModeTLS,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	now := time.Now().UTC()
	if err := st.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, Status: monitor.StatusUp, CheckedAt: now.Add(2 * time.Hour)}); err != nil {
		t.Fatalf("save future result: %v", err)
	}

	advances, err := st.MonitorResultAdvancesLatest(ctx, id, now)
	if err != nil {
		t.Fatalf("freshness: %v", err)
	}
	if !advances {
		t.Fatalf("a result from the corrected clock is marked stale")
	}
	if err := st.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, Status: monitor.StatusDown, CheckedAt: now}); err != nil {
		t.Fatalf("save result: %v", err)
	}
	snapshot, err := st.GetMonitorSnapshot(ctx, id)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if snapshot.LastResult == nil || snapshot.LastResult.Status != monitor.StatusDown {
		t.Fatalf("latest status = %+v, want the result from the corrected clock", snapshot.LastResult)
	}
}

func openFutureResultFixture(t *testing.T) (*Store, int64, time.Time) {
	t.Helper()
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	id, err := st.CreateMonitor(ctx, CreateMonitorParams{
		Name: "api", Kind: monitor.KindHTTPS, Target: "https://example.com", Interval: time.Minute,
		Timeout: 10 * time.Second, Enabled: true, TLSMode: monitor.TLSModeTLS,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	now := time.Now().UTC()
	for _, result := range []monitor.Result{
		{MonitorID: id, Status: monitor.StatusUp, CheckedAt: now.Add(-2 * time.Minute)},
		{MonitorID: id, Status: monitor.StatusUp, CheckedAt: now.Add(2 * time.Hour)},
		{MonitorID: id, Status: monitor.StatusDown, CheckedAt: now},
	} {
		if err := st.SaveMonitorResult(ctx, result); err != nil {
			t.Fatalf("save result: %v", err)
		}
	}
	return st, id, now
}

func TestFutureResultDoesNotHideRecentCurrentStatus(t *testing.T) {
	st, id, _ := openFutureResultFixture(t)
	statuses, err := st.RecentMonitorStatuses(context.Background(), id, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(statuses) != 2 || statuses[0] != monitor.StatusDown || statuses[1] != monitor.StatusUp {
		t.Fatalf("recent statuses = %v, want [down up]", statuses)
	}
}

func TestFutureResultDoesNotHideStateTransition(t *testing.T) {
	ctx := context.Background()
	st, id, now := openFutureResultFixture(t)
	if err := st.RecordMonitorState(ctx, id, monitor.StatusDown, "down", now); err != nil {
		t.Fatal(err)
	}
	var from, to string
	err := st.db.QueryRowContext(ctx, `SELECT from_status, to_status FROM monitor_state_events WHERE monitor_id = ?`, id).Scan(&from, &to)
	if err != nil {
		t.Fatalf("load state event: %v", err)
	}
	if from != string(monitor.StatusUp) || to != string(monitor.StatusDown) {
		t.Fatalf("state event = %s -> %s, want up -> down", from, to)
	}
}

func TestFutureResultDoesNotHideCurrentOutageStart(t *testing.T) {
	st, id, now := openFutureResultFixture(t)
	start, ok, err := st.CurrentOutageStart(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || !start.Equal(now) {
		t.Fatalf("outage start = %v, %v, want %v", start, ok, now)
	}
}

func TestFutureCurrentResultStillCounts(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id, err := st.CreateMonitor(ctx, CreateMonitorParams{
		Name: "api", Kind: monitor.KindHTTPS, Target: "https://example.com", Interval: time.Minute,
		Timeout: 10 * time.Second, Enabled: true, TLSMode: monitor.TLSModeTLS,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	future := now.Add(2 * latestResultFutureTolerance)
	for _, result := range []monitor.Result{
		{MonitorID: id, Status: monitor.StatusUp, CheckedAt: now.Add(-time.Minute)},
		{MonitorID: id, Status: monitor.StatusDown, CheckedAt: future},
	} {
		if err := st.SaveMonitorResult(ctx, result); err != nil {
			t.Fatal(err)
		}
	}
	statuses, err := st.RecentMonitorStatuses(ctx, id, 2)
	if err != nil || len(statuses) != 2 || statuses[0] != monitor.StatusDown || statuses[1] != monitor.StatusUp {
		t.Fatalf("recent statuses = %v, err=%v, want [down up]", statuses, err)
	}
	if err := st.RecordMonitorState(ctx, id, monitor.StatusDown, "down", future); err != nil {
		t.Fatal(err)
	}
	var events int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM monitor_state_events WHERE monitor_id = ?`, id).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 1 {
		t.Fatalf("state events = %d, want 1", events)
	}
	start, ok, err := st.CurrentOutageStart(ctx, id)
	if err != nil || !ok || !start.Equal(future) {
		t.Fatalf("outage start = %v, %v, err=%v, want %v", start, ok, err, future)
	}
}
