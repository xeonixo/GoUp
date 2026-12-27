package monitor

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"
)

func TestHeartbeatCheckerBoundaries(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	checker := HeartbeatChecker{now: func() time.Time { return now }}
	ago := func(d time.Duration) *time.Time { v := now.Add(-d); return &v }
	base := Monitor{ID: 1, Interval: time.Hour, Timeout: 5 * time.Minute, CreatedAt: now.Add(-48 * time.Hour), UpdatedAt: now.Add(-48 * time.Hour)}

	cases := []struct {
		name   string
		mutate func(m *Monitor)
		want   Status
	}{
		{"fresh ping", func(m *Monitor) { m.LastHeartbeatAt = ago(time.Minute) }, StatusUp},
		{"exactly at deadline", func(m *Monitor) { m.LastHeartbeatAt = ago(65 * time.Minute) }, StatusUp},
		{"one second past deadline", func(m *Monitor) { m.LastHeartbeatAt = ago(65*time.Minute + time.Second) }, StatusDown},
		{"zero grace at period", func(m *Monitor) { m.Timeout = 0; m.LastHeartbeatAt = ago(time.Hour) }, StatusUp},
		{"zero grace past period", func(m *Monitor) { m.Timeout = 0; m.LastHeartbeatAt = ago(time.Hour + time.Second) }, StatusDown},
		{"job reported failure", func(m *Monitor) { m.LastHeartbeatAt = ago(time.Minute); m.LastHeartbeatFailed = true }, StatusDown},
		{"never pinged, young monitor", func(m *Monitor) { m.CreatedAt, m.UpdatedAt = now.Add(-30*time.Minute), now.Add(-30*time.Minute) }, StatusUnknown},
		{"never pinged, at deadline", func(m *Monitor) { m.CreatedAt, m.UpdatedAt = now.Add(-65*time.Minute), now.Add(-65*time.Minute) }, StatusUnknown},
		{"never pinged, past deadline", func(m *Monitor) {
			m.CreatedAt, m.UpdatedAt = now.Add(-65*time.Minute-time.Second), now.Add(-65*time.Minute-time.Second)
		}, StatusDown},
		{"never pinged, recently edited", func(m *Monitor) { m.UpdatedAt = now.Add(-time.Minute) }, StatusUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			item := base
			tc.mutate(&item)
			got := checker.Check(context.Background(), item)
			if got.Status != tc.want {
				t.Fatalf("status = %s (%s), want %s", got.Status, got.Message, tc.want)
			}
			if got.MonitorID != 1 || !got.CheckedAt.Equal(now) {
				t.Fatalf("result not filled: %+v", got)
			}
			if got.Latency <= 0 {
				t.Fatalf("heartbeat latency = %s, want a measured non-zero duration", got.Latency)
			}
		})
	}
}

func TestHeartbeatScheduleInterval(t *testing.T) {
	if got := (Monitor{Kind: KindHeartbeat, Interval: 24 * time.Hour}).ScheduleInterval(); got != MaxHeartbeatCheckInterval {
		t.Fatalf("daily heartbeat schedule = %s", got)
	}
	if got := (Monitor{Kind: KindHeartbeat, Interval: time.Minute}).ScheduleInterval(); got != time.Minute {
		t.Fatalf("minute heartbeat schedule = %s", got)
	}
	if got := (Monitor{Kind: KindHTTPS, Interval: time.Hour}).ScheduleInterval(); got != time.Hour {
		t.Fatalf("https schedule changed: %s", got)
	}
}

func TestRunnerSchedulesDailyHeartbeatEveryMinute(t *testing.T) {
	r := NewRunner(nil, nil)
	now := time.Date(2026, 5, 1, 12, 0, 30, 0, time.UTC)
	snapshot := Snapshot{Monitor: Monitor{ID: 7, Kind: KindHeartbeat, Enabled: true, ExecutorKind: "local", Interval: 24 * time.Hour}}
	r.dueSnapshots([]Snapshot{snapshot}, now)
	state := r.schedule[7]
	if state == nil || state.interval != MaxHeartbeatCheckInterval {
		t.Fatalf("unexpected schedule state: %+v", state)
	}
	if state.nextDue.After(now.Add(MaxHeartbeatCheckInterval)) {
		t.Fatalf("next check %s is more than a minute away", state.nextDue)
	}
}

func TestHeartbeatCheckerRegisteredInRunner(t *testing.T) {
	r := NewRunner(nil, nil)
	if _, ok := r.checkers[KindHeartbeat]; !ok {
		t.Fatalf("heartbeat checker not registered")
	}
}

func TestHeartbeatCheckerFutureTimestampIsClockSkew(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	checker := HeartbeatChecker{now: func() time.Time { return now }}
	future := now.Add(time.Hour)
	item := Monitor{ID: 1, Interval: time.Hour, Timeout: 5 * time.Minute, CreatedAt: now.Add(-48 * time.Hour), UpdatedAt: now.Add(-48 * time.Hour), LastHeartbeatAt: &future}

	got := checker.Check(context.Background(), item)
	if got.Status != StatusUnknown || got.Message != HeartbeatMessageClockSkew {
		t.Fatalf("future ping = %s (%q), want unknown clock skew", got.Status, got.Message)
	}

	// A failure flag must not turn the clock problem into a plain outage either.
	item.LastHeartbeatFailed = true
	if got := checker.Check(context.Background(), item); got.Status != StatusUnknown {
		t.Fatalf("future failed ping = %s, want unknown", got.Status)
	}

	// Monitor timestamps in the future (never pinged) are a clock problem as well.
	fresh := Monitor{ID: 2, Interval: time.Hour, Timeout: 0, CreatedAt: now.Add(time.Minute), UpdatedAt: now.Add(time.Minute)}
	if got := checker.Check(context.Background(), fresh); got.Status != StatusUnknown || got.Message != HeartbeatMessageClockSkew {
		t.Fatalf("future creation = %s (%q)", got.Status, got.Message)
	}
}

func TestRunnerHeartbeatCheckTimeoutClampsOverflow(t *testing.T) {
	r := NewRunner(nil, nil)
	r.checkTimeoutGrace = 2 * time.Second
	if got := r.checkTimeout(Monitor{Kind: KindHeartbeat, Timeout: time.Duration(1<<63 - 1)}); got != MaxHeartbeatWindow {
		t.Fatalf("overflowing heartbeat check timeout = %s, want %s", got, MaxHeartbeatWindow)
	}
}

func TestHeartbeatDeadlineClampsOverflow(t *testing.T) {
	const huge = time.Duration(1 << 62)
	if got := HeartbeatDeadline(Monitor{Interval: huge, Timeout: huge}); got != MaxHeartbeatWindow {
		t.Fatalf("overflowing deadline = %d, want %d", got, MaxHeartbeatWindow)
	}
	if got := HeartbeatDeadline(Monitor{Interval: time.Hour, Timeout: -time.Minute}); got != time.Hour {
		t.Fatalf("negative grace = %d", got)
	}
	// The clamped deadline still yields sane states instead of an immediate outage.
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	ago := now.Add(-time.Minute)
	item := Monitor{ID: 1, Interval: huge, Timeout: huge, CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour), LastHeartbeatAt: &ago}
	if got := (HeartbeatChecker{now: func() time.Time { return now }}).Check(context.Background(), item); got.Status != StatusUp {
		t.Fatalf("clamped deadline status = %s (%s)", got.Status, got.Message)
	}
}

type freshnessTestStore struct {
	*runnerTestStore
	latest time.Time
}

func (s *freshnessTestStore) MonitorResultAdvancesLatest(_ context.Context, _ int64, checkedAt time.Time) (bool, error) {
	return !checkedAt.Before(s.latest), nil
}

func TestDispatcherSkipsSideEffectsForStaleResult(t *testing.T) {
	base := &runnerTestStore{}
	store := &freshnessTestStore{runnerTestStore: base, latest: time.Now().UTC()}
	dispatcher := NewDispatcher(nil, store)
	newer := &Result{MonitorID: 1, Status: StatusUp, CheckedAt: store.latest}
	snapshot := Snapshot{Monitor: Monitor{ID: 1, Kind: KindHeartbeat, Enabled: true}, LastResult: newer}

	stale := Result{MonitorID: 1, CheckedAt: store.latest.Add(-time.Minute), Status: StatusDown, Message: "stale down"}
	if !dispatcher.ProcessResult(context.Background(), snapshot, stale) {
		t.Fatalf("stale result must still be saved")
	}
	base.mu.Lock()
	saved, states := len(base.results), len(base.states)
	base.mu.Unlock()
	if saved != 1 {
		t.Fatalf("stale result history rows = %d, want 1", saved)
	}
	if states != 0 {
		t.Fatalf("stale result recorded %d state changes, want 0", states)
	}

	fresh := Result{MonitorID: 1, CheckedAt: store.latest.Add(time.Second), Status: StatusDown, Message: "fresh down"}
	if !dispatcher.ProcessResult(context.Background(), snapshot, fresh) {
		t.Fatalf("fresh result not saved")
	}
	base.mu.Lock()
	states = len(base.states)
	base.mu.Unlock()
	if states != 1 {
		t.Fatalf("fresh result state changes = %d, want 1", states)
	}

	// An already stored result uses the same gate but must not be saved again.
	storedDown := Result{MonitorID: 1, CheckedAt: store.latest.Add(2 * time.Second), Status: StatusDown, Message: "missed window"}
	if !dispatcher.ProcessStoredResult(context.Background(), snapshot, storedDown) {
		t.Fatalf("stored result not processed")
	}
	base.mu.Lock()
	defer base.mu.Unlock()
	if len(base.states) != 2 {
		t.Fatalf("stored result state changes = %d, want 2", len(base.states))
	}
	if len(base.results) != 2 {
		t.Fatalf("stored result must not be saved again, rows = %d", len(base.results))
	}
}

func TestDispatcherStoredDownIsSuppressedByNewerRecovery(t *testing.T) {
	base := &runnerTestStore{}
	recoveryAt := time.Now().UTC()
	store := &freshnessTestStore{runnerTestStore: base, latest: recoveryAt}
	notifier := &countingNotifier{}
	dispatcher := NewDispatcher(nil, store, notifier)
	recovery := &Result{MonitorID: 1, Status: StatusUp, CheckedAt: recoveryAt}
	snapshot := Snapshot{Monitor: Monitor{ID: 1, Kind: KindHeartbeat, Enabled: true}, LastResult: recovery}

	// Request A committed this missed-window down, then request B persisted and dispatched the
	// newer recovery before A resumed. A's delayed side effects must not reopen the outage.
	staleDown := Result{MonitorID: 1, CheckedAt: recoveryAt.Add(-time.Minute), Status: StatusDown, Message: "missed window"}
	if !dispatcher.ProcessStoredResult(context.Background(), snapshot, staleDown) {
		t.Fatal("stale stored result was not acknowledged")
	}
	base.mu.Lock()
	states := len(base.states)
	results := len(base.results)
	base.mu.Unlock()
	notifier.mu.Lock()
	calls := notifier.calls
	notifier.mu.Unlock()
	if states != 0 || results != 0 || calls != 0 {
		t.Fatalf("stale stored down caused side effects: states=%d results=%d notifications=%d", states, results, calls)
	}
}

func TestDispatcherStoredDownAtLatestTimestampStillDispatches(t *testing.T) {
	base := &runnerTestStore{}
	at := time.Now().UTC()
	store := &freshnessTestStore{runnerTestStore: base, latest: at}
	notifier := &countingNotifier{}
	dispatcher := NewDispatcher(nil, store, notifier)
	previous := &Result{MonitorID: 1, Status: StatusUp, CheckedAt: at}
	snapshot := Snapshot{Monitor: Monitor{ID: 1, Kind: KindHeartbeat, Enabled: true}, LastResult: previous}

	storedDown := Result{MonitorID: 1, CheckedAt: at, Status: StatusDown, Message: "missed window"}
	if !dispatcher.ProcessStoredResult(context.Background(), snapshot, storedDown) {
		t.Fatal("equal-timestamp stored result was not acknowledged")
	}
	base.mu.Lock()
	states := len(base.states)
	base.mu.Unlock()
	notifier.mu.Lock()
	calls := notifier.calls
	notifier.mu.Unlock()
	if states != 1 || calls != 1 {
		t.Fatalf("equal-timestamp down side effects: states=%d notifications=%d, want 1 each", states, calls)
	}
}

type countingChecker struct {
	mu     sync.Mutex
	calls  int
	status Status
}

func (c *countingChecker) Check(context.Context, Monitor) Result {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	return Result{Status: c.status, Message: "simulated outage"}
}

func TestRunnerDoesNotRetryHeartbeatMonitors(t *testing.T) {
	base := &runnerTestStore{}
	r := NewRunner(slog.New(slog.NewTextHandler(io.Discard, nil)), base)
	now := time.Now().UTC()

	heartbeat := &countingChecker{status: StatusDown}
	r.checkers[KindHeartbeat] = heartbeat
	snapshot := Snapshot{Monitor: Monitor{
		ID: 1, Kind: KindHeartbeat, Enabled: true, Interval: time.Hour, Timeout: 5 * time.Minute,
		RetryCount: 2, RetryInterval: time.Millisecond,
	}}
	r.runSnapshot(context.Background(), snapshot, now)
	if heartbeat.calls != 1 {
		t.Fatalf("heartbeat checker calls = %d, want 1 (no retries)", heartbeat.calls)
	}

	tcp := &countingChecker{status: StatusDown}
	r.checkers[KindTCP] = tcp
	snapshot.Monitor.Kind = KindTCP
	snapshot.Monitor.Target = "127.0.0.1:1"
	r.runSnapshot(context.Background(), snapshot, now)
	if tcp.calls != 3 {
		t.Fatalf("tcp checker calls = %d, want 3 (retries unchanged)", tcp.calls)
	}
}
