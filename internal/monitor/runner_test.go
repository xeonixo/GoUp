package monitor

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"
)

type runnerTestStore struct {
	mu      sync.Mutex
	results []Result
	states  []Result

	notificationEvents []int64 // endpoint ids of delivered/failed events
	suppressed         []int64 // monitor ids with a suppressed event
	enqueued           []NotificationRetryParams
	retryUpdates       []int64
	superseded         []int64
	rescheduled        []int64
	cleared            []int64
	snapshots          map[int64]Snapshot
	recentStatuses     []Status // newest first

	markers       map[int64]Status // SetMonitorMuteStartStatus
	announced     map[int64]Status // SetMonitorAnnouncedStatus
	lastAlerts    []*time.Time     // SetMonitorLastAlert calls, in order
	outageStart   time.Time
	inMaintenance bool
}

func (s *runnerTestStore) ActiveMaintenance(context.Context, int64, string, time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inMaintenance
}

func (s *runnerTestStore) SetMonitorMuteStartStatus(_ context.Context, monitorID int64, status Status) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.markers == nil {
		s.markers = map[int64]Status{}
	}
	s.markers[monitorID] = status
	return nil
}

func (s *runnerTestStore) SetMonitorLastAlert(_ context.Context, _ int64, at *time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastAlerts = append(s.lastAlerts, at)
	return nil
}

func (s *runnerTestStore) CurrentOutageStart(context.Context, int64) (time.Time, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.outageStart, !s.outageStart.IsZero(), nil
}

func (s *runnerTestStore) ListMonitorSnapshots(context.Context) ([]Snapshot, error) {
	return slices.Collect(maps.Values(s.snapshots)), nil
}

func (s *runnerTestStore) SaveMonitorResult(_ context.Context, result Result) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.results = append(s.results, result)
	return nil
}

func (s *runnerTestStore) RecordMonitorState(_ context.Context, monitorID int64, status Status, message string, checkedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.states = append(s.states, Result{MonitorID: monitorID, Status: status, Message: message, CheckedAt: checkedAt})
	return nil
}

func (s *runnerTestStore) RecordNotificationEvent(_ context.Context, _ int64, endpointID int64, _ string, _ *time.Time, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notificationEvents = append(s.notificationEvents, endpointID)
	return nil
}

func (s *runnerTestStore) EnqueueNotificationRetry(_ context.Context, params NotificationRetryParams) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enqueued = append(s.enqueued, params)
	return nil
}

func (s *runnerTestStore) RecordSuppressedNotificationEvent(_ context.Context, monitorID int64, _ int64, _ string, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.suppressed = append(s.suppressed, monitorID)
	return nil
}

func (s *runnerTestStore) SupersedeNotificationRetry(_ context.Context, id int64, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.superseded = append(s.superseded, id)
	return nil
}

func (s *runnerTestStore) GetMonitorSnapshot(_ context.Context, monitorID int64) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	snapshot, ok := s.snapshots[monitorID]
	if !ok {
		return Snapshot{}, sql.ErrNoRows
	}
	return snapshot, nil
}

func (s *runnerTestStore) RecentMonitorStatuses(_ context.Context, _ int64, limit int) ([]Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit > len(s.recentStatuses) {
		limit = len(s.recentStatuses)
	}
	return append([]Status(nil), s.recentStatuses[:limit]...), nil
}

func (s *runnerTestStore) SetMonitorAnnouncedStatus(_ context.Context, monitorID int64, status Status) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.announced == nil {
		s.announced = map[int64]Status{}
	}
	s.announced[monitorID] = status
	return nil
}

func (s *runnerTestStore) RescheduleNotificationRetry(_ context.Context, id int64, _ string, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rescheduled = append(s.rescheduled, id)
	return nil
}

func (s *runnerTestStore) ClearMonitorMuteStartStatus(_ context.Context, monitorID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleared = append(s.cleared, monitorID)
	return nil
}

func (s *runnerTestStore) ListDueNotificationRetries(context.Context, time.Time, int) ([]NotificationRetry, error) {
	return nil, nil
}

func (s *runnerTestStore) UpdateNotificationRetry(_ context.Context, id int64, _ bool, _ string, _ time.Time, _ bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retryUpdates = append(s.retryUpdates, id)
	return nil
}

func (s *runnerTestStore) resultCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.results)
}

func (s *runnerTestStore) lastResult() Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.results[len(s.results)-1]
}

type sequenceChecker struct {
	results []Result
}

func (c *sequenceChecker) Check(context.Context, Monitor) Result {
	if len(c.results) == 0 {
		return Result{Status: StatusUp}
	}
	result := c.results[0]
	c.results = c.results[1:]
	return result
}

type blockingChecker struct {
	unblock <-chan struct{}
}

func (c blockingChecker) Check(context.Context, Monitor) Result {
	<-c.unblock
	return Result{Status: StatusUp}
}

func TestMonitorPhaseOffsetCascadesMonitorsAcrossInterval(t *testing.T) {
	interval := time.Minute
	seen := make(map[time.Duration]struct{})
	for id := int64(1); id <= 20; id++ {
		offset := MonitorPhaseOffset(id, interval)
		if offset < 0 || offset >= interval {
			t.Fatalf("offset for monitor %d = %s, want within %s", id, offset, interval)
		}
		seen[offset] = struct{}{}
	}
	if len(seen) < 10 {
		t.Fatalf("got only %d unique phase offsets for 20 monitors", len(seen))
	}
}

func TestRunnerSchedulesFixedSlotsWithoutCompletionDrift(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	r := NewRunner(logger, &runnerTestStore{})
	now := time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	snapshot := Snapshot{
		Monitor: Monitor{ID: 7, Enabled: true, Interval: time.Minute},
	}

	firstDue := r.dueSnapshots([]Snapshot{snapshot}, now)
	if len(firstDue) > 1 {
		t.Fatalf("got %d due snapshots, want at most 1", len(firstDue))
	}

	state := r.schedule[snapshot.Monitor.ID]
	if state == nil {
		t.Fatalf("expected schedule state")
	}
	state.nextDue = now
	due := r.dueSnapshots([]Snapshot{snapshot}, now)
	if len(due) != 1 {
		t.Fatalf("got %d due snapshots, want 1", len(due))
	}
	if !due[0].dueAt.Equal(now) {
		t.Fatalf("dueAt = %s, want %s", due[0].dueAt, now)
	}

	state.nextDue = due[0].dueAt.Add(snapshot.Monitor.Interval)
	later := now.Add(4 * time.Second)
	if due := r.dueSnapshots([]Snapshot{snapshot}, later); len(due) != 0 {
		t.Fatalf("got %d due snapshots while next fixed slot is still in the future", len(due))
	}
}

func TestRunnerSkipsSlotWhenPreviousCheckStillRunning(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	r := NewRunner(logger, &runnerTestStore{})
	now := time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	snapshot := Snapshot{Monitor: Monitor{ID: 11, Enabled: true, Interval: time.Minute}}
	r.schedule[snapshot.Monitor.ID] = &monitorScheduleState{
		nextDue:  now,
		inFlight: true,
	}

	due := r.dueSnapshots([]Snapshot{snapshot}, now.Add(61*time.Second))
	if len(due) != 0 {
		t.Fatalf("got %d due snapshots while previous check is in flight", len(due))
	}
	nextDue := r.schedule[snapshot.Monitor.ID].nextDue
	if !nextDue.After(now.Add(61 * time.Second)) {
		t.Fatalf("nextDue = %s, want after overloaded time", nextDue)
	}
}

func TestRunnerUsesScheduledAtForRetryResult(t *testing.T) {
	store := &runnerTestStore{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	r := NewRunner(logger, store)
	checker := &sequenceChecker{results: []Result{
		{Status: StatusDown, CheckedAt: time.Date(2026, 5, 11, 10, 0, 5, 0, time.UTC), Message: "down"},
		{Status: StatusUp, CheckedAt: time.Date(2026, 5, 11, 10, 0, 7, 0, time.UTC), Message: "up"},
	}}
	r.checkers[KindHTTPS] = checker
	scheduledAt := time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	snapshot := Snapshot{
		Monitor: Monitor{ID: 3, Kind: KindHTTPS, Enabled: true, Timeout: time.Second, RetryCount: 1},
	}

	r.runSnapshot(context.Background(), snapshot, scheduledAt)

	if len(store.results) != 1 {
		t.Fatalf("saved %d results, want 1", len(store.results))
	}
	if !store.results[0].CheckedAt.Equal(scheduledAt) {
		t.Fatalf("saved CheckedAt = %s, want scheduled slot %s", store.results[0].CheckedAt, scheduledAt)
	}
	if store.results[0].Status != StatusUp {
		t.Fatalf("saved status = %s, want retry status up", store.results[0].Status)
	}
}

func TestRunnerClearsInFlightWhenCheckerIgnoresTimeout(t *testing.T) {
	store := &runnerTestStore{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	r := NewRunner(logger, store)
	r.checkTimeoutGrace = 10 * time.Millisecond
	unblock := make(chan struct{})
	defer close(unblock)
	r.checkers[KindHTTPS] = blockingChecker{unblock: unblock}

	now := time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	snapshot := Snapshot{
		Monitor: Monitor{
			ID:       17,
			Kind:     KindHTTPS,
			Enabled:  true,
			Interval: time.Minute,
			Timeout:  10 * time.Millisecond,
		},
	}
	r.schedule[snapshot.Monitor.ID] = &monitorScheduleState{nextDue: now}
	r.dispatchSnapshot(context.Background(), context.Background(), dueSnapshot{snapshot: snapshot, dueAt: now})

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		r.scheduleMu.Lock()
		inFlight := r.schedule[snapshot.Monitor.ID].inFlight
		r.scheduleMu.Unlock()
		if !inFlight && store.resultCount() == 1 {
			result := store.lastResult()
			if result.Status != StatusDown {
				t.Fatalf("status = %s, want down", result.Status)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}

	r.scheduleMu.Lock()
	inFlight := r.schedule[snapshot.Monitor.ID].inFlight
	r.scheduleMu.Unlock()
	t.Fatalf("monitor remained in flight after checker timeout; inFlight=%v results=%d", inFlight, store.resultCount())
}

type countingNotifier struct {
	mu    sync.Mutex
	calls int
}

func (n *countingNotifier) Enabled() bool     { return true }
func (n *countingNotifier) EndpointID() int64 { return 1 }
func (n *countingNotifier) EventType() string { return "status_transition" }
func (n *countingNotifier) Notify(context.Context, Transition) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.calls++
	return nil
}

func TestRunnerSkipsNotificationsWhileMuted(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	scheduledAt := time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	previous := &Result{Status: StatusUp, CheckedAt: scheduledAt.Add(-time.Minute)}
	mutedUntil := time.Now().Add(time.Hour)
	expired := time.Now().Add(-time.Hour)

	for _, tc := range []struct {
		name       string
		mutedUntil *time.Time
		wantCalls  int
	}{
		{"muted", &mutedUntil, 0},
		{"mute expired", &expired, 1},
		{"not muted", nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &runnerTestStore{}
			notifier := &countingNotifier{}
			r := NewRunner(logger, store, notifier)
			r.checkers[KindHTTPS] = &sequenceChecker{results: []Result{{Status: StatusDown, Message: "down"}}}
			snapshot := Snapshot{
				Monitor:    Monitor{ID: 5, Kind: KindHTTPS, Enabled: true, Timeout: time.Second, MutedUntil: tc.mutedUntil},
				LastResult: previous,
			}

			r.runSnapshot(context.Background(), snapshot, scheduledAt)

			if store.resultCount() != 1 || len(store.states) != 1 {
				t.Fatalf("muting must not skip results/state: results=%d states=%d", store.resultCount(), len(store.states))
			}
			if notifier.calls != tc.wantCalls {
				t.Fatalf("notifier calls = %d, want %d", notifier.calls, tc.wantCalls)
			}
		})
	}
}

type sleepChecker time.Duration

func (d sleepChecker) Check(_ context.Context, item Monitor) Result {
	time.Sleep(time.Duration(d))
	return Result{MonitorID: item.ID, Status: StatusUp}
}

// Workers that become free must take the next due check at once, not only in the next loop, and
// the checks that have waited longest come first.
func TestRunnerKeepsWorkersBusyWithinOneLoop(t *testing.T) {
	store := &runnerTestStore{snapshots: map[int64]Snapshot{}}
	r := NewRunner(slog.New(slog.NewTextHandler(io.Discard, nil)), store)
	r.SetWorkers(1)
	r.checkers[KindHTTPS] = sleepChecker(time.Millisecond)
	now := time.Now().UTC()
	const monitors = 20
	for id := int64(1); id <= monitors; id++ {
		store.snapshots[id] = Snapshot{Monitor: Monitor{ID: id, Kind: KindHTTPS, Enabled: true, Interval: time.Hour, Timeout: time.Second}}
		r.schedule[id] = &monitorScheduleState{interval: time.Hour, nextDue: now.Add(-time.Duration(id) * time.Second)}
	}
	r.runDueChecks(t.Context())
	for range 200 {
		if store.resultCount() == monitors {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if len(store.results) != monitors {
		t.Fatalf("%d of %d checks ran in one loop", len(store.results), monitors)
	}
	for i, result := range store.results {
		if want := int64(monitors - i); result.MonitorID != want {
			t.Fatalf("check %d was monitor %d, want %d", i, result.MonitorID, want)
		}
	}
}

// With all workers stuck, a loop ends in time for the next one, and stops at once on shutdown.
func TestRunnerLoopEndsWhenWorkersStayBusy(t *testing.T) {
	store := &runnerTestStore{snapshots: map[int64]Snapshot{}}
	r := NewRunner(slog.New(slog.NewTextHandler(io.Discard, nil)), store)
	r.SetWorkers(1)
	r.interval = 50 * time.Millisecond
	unblock := make(chan struct{})
	defer close(unblock)
	r.checkers[KindHTTPS] = blockingChecker{unblock: unblock}
	for id := int64(1); id <= 3; id++ {
		store.snapshots[id] = Snapshot{Monitor: Monitor{ID: id, Kind: KindHTTPS, Enabled: true, Interval: time.Hour, Timeout: time.Hour}}
		r.schedule[id] = &monitorScheduleState{interval: time.Hour, nextDue: time.Now().UTC().Add(-time.Second)}
	}
	start := time.Now()
	r.runDueChecks(t.Context())
	if took := time.Since(start); took < 40*time.Millisecond || took > 5*time.Second {
		t.Errorf("the loop took %s", took)
	}
	r.interval = time.Hour
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	start = time.Now()
	r.runDueChecks(ctx)
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("the loop went on for %s after the shutdown", took)
	}
}
