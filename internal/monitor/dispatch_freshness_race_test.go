package monitor

import (
	"context"
	"sync"
	"testing"
	"time"
)

// racingFreshnessStore lets a test order the writes of two racing results: the older result's
// save blocks until the newer result committed and advanced the latest columns, mirroring the
// guarded latest-column update of the sqlite store (an older result never moves it).
type racingFreshnessStore struct {
	*runnerTestStore
	olderAt time.Time

	mu     sync.Mutex
	latest time.Time

	olderSaveStarted chan struct{}
	releaseOlderSave chan struct{}
	startedOnce      sync.Once
}

func (s *racingFreshnessStore) MonitorResultAdvancesLatest(_ context.Context, _ int64, checkedAt time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.latest.After(checkedAt.UTC()), nil
}

func (s *racingFreshnessStore) SaveMonitorResult(ctx context.Context, result Result) error {
	if result.CheckedAt.Equal(s.olderAt) {
		s.startedOnce.Do(func() { close(s.olderSaveStarted) })
		<-s.releaseOlderSave
		return s.runnerTestStore.SaveMonitorResult(ctx, result)
	}
	// The newer result commits first and wins the denormalized latest columns.
	s.mu.Lock()
	s.latest = result.CheckedAt.UTC()
	s.mu.Unlock()
	return s.runnerTestStore.SaveMonitorResult(ctx, result)
}

// TestDispatcherSuppressesRacingOlderDownAfterNewerRecovery covers the interleaving where an
// older down result is accepted by the store, a newer recovery commits and dispatches while the
// older result is still on its way to the state writes, and the older goroutine then resumes.
// The older result must stay in the history but must not record a down state, reopen an incident
// or send a late alert.
func TestDispatcherSuppressesRacingOlderDownAfterNewerRecovery(t *testing.T) {
	base := &runnerTestStore{}
	olderAt := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	newerAt := olderAt.Add(30 * time.Second)
	store := &racingFreshnessStore{
		runnerTestStore:  base,
		olderAt:          olderAt,
		olderSaveStarted: make(chan struct{}),
		releaseOlderSave: make(chan struct{}),
	}
	notifier := &countingNotifier{}
	dispatcher := NewDispatcher(nil, store, notifier)
	item := Monitor{ID: 1, Kind: KindHeartbeat, Enabled: true, NotifyOnRecovery: true}

	olderSnapshot := Snapshot{
		Monitor:    item,
		LastResult: &Result{MonitorID: 1, Status: StatusUp, CheckedAt: olderAt.Add(-time.Minute)},
	}
	olderSnapshot.Monitor.AnnouncedStatus = StatusUp
	newerSnapshot := Snapshot{
		Monitor:    item,
		LastResult: &Result{MonitorID: 1, Status: StatusDown, CheckedAt: olderAt},
	}
	newerSnapshot.Monitor.AnnouncedStatus = StatusDown

	olderDone := make(chan bool, 1)
	go func() {
		olderDone <- dispatcher.ProcessResult(context.Background(), olderSnapshot,
			Result{MonitorID: 1, CheckedAt: olderAt, Status: StatusDown, Message: "older down"})
	}()

	select {
	case <-store.olderSaveStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("older result never reached its save")
	}

	// The newer recovery commits and dispatches while the older result is still saving.
	if !dispatcher.ProcessResult(context.Background(), newerSnapshot,
		Result{MonitorID: 1, CheckedAt: newerAt, Status: StatusUp, Message: "recovered"}) {
		t.Fatal("newer recovery was not processed")
	}

	close(store.releaseOlderSave)
	select {
	case ok := <-olderDone:
		if !ok {
			t.Fatal("stale older result was not acknowledged")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("older result did not finish")
	}

	base.mu.Lock()
	states := append([]Result(nil), base.states...)
	results := len(base.results)
	base.mu.Unlock()
	if results != 2 {
		t.Fatalf("history rows = %d, want 2 (both results are stored)", results)
	}
	if len(states) != 1 || states[0].Status != StatusUp {
		t.Fatalf("state writes = %+v, want only the newer recovery", states)
	}
	notifier.mu.Lock()
	calls := notifier.calls
	notifier.mu.Unlock()
	if calls != 1 {
		t.Fatalf("notifications = %d, want only the recovery announcement", calls)
	}
}

// changingFreshnessStore reports a fresh result on the first read and a superseded one on every
// later read, which is what a stored result sees when a newer recovery commits between the
// dispatcher's gate and its state writes.
type changingFreshnessStore struct {
	*runnerTestStore
	mu    sync.Mutex
	calls int
}

func (s *changingFreshnessStore) MonitorResultAdvancesLatest(_ context.Context, _ int64, _ time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	return s.calls == 1, nil
}

// TestDispatcherProcessStoredResultRechecksFreshnessBeforeSideEffects proves the freshness gate is
// read again after the save and before the state writes: a newer recovery that lands in that
// window must still suppress the stored result's incident and alert.
func TestDispatcherProcessStoredResultRechecksFreshnessBeforeSideEffects(t *testing.T) {
	base := &runnerTestStore{}
	store := &changingFreshnessStore{runnerTestStore: base}
	notifier := &countingNotifier{}
	dispatcher := NewDispatcher(nil, store, notifier)
	at := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	snapshot := Snapshot{
		Monitor:    Monitor{ID: 1, Kind: KindHeartbeat, Enabled: true, NotifyOnRecovery: true},
		LastResult: &Result{MonitorID: 1, Status: StatusUp, CheckedAt: at.Add(-2 * time.Minute)},
	}

	if !dispatcher.ProcessStoredResult(context.Background(), snapshot,
		Result{MonitorID: 1, CheckedAt: at, Status: StatusDown, Message: "missed window"}) {
		t.Fatal("stored result was not acknowledged")
	}
	if store.calls < 2 {
		t.Fatalf("freshness reads = %d, want a re-check after the save", store.calls)
	}

	base.mu.Lock()
	states := len(base.states)
	results := len(base.results)
	base.mu.Unlock()
	notifier.mu.Lock()
	calls := notifier.calls
	notifier.mu.Unlock()
	if states != 0 || results != 0 || calls != 0 {
		t.Fatalf("stale stored down caused side effects: states=%d results=%d notifications=%d",
			states, results, calls)
	}
}

// gapCommitStore reproduces the interleaving from the round-3 verification: the older result passes
// its second freshness read, then the newer recovery commits its row and advances the latest columns
// before the older result reaches RecordMonitorState. The store can only answer with what already
// committed, so the process-wide per-monitor dispatch lock has to keep the newer result's state
// write, incident and alert behind the older one's: it must never be overtaken by the older result.
type gapCommitStore struct {
	*runnerTestStore

	olderAt time.Time
	newerAt time.Time

	mu                sync.Mutex
	latest            time.Time
	events            []string
	overtak           bool
	olderStateWritten bool

	olderStateEntered chan struct{}
	releaseOlderState chan struct{}
	releaseOnce       sync.Once
	olderStateOnce    sync.Once
	newerCommitted    chan struct{}
	newerCommitOnce   sync.Once
}

func (s *gapCommitStore) release() {
	s.releaseOnce.Do(func() { close(s.releaseOlderState) })
}

func (s *gapCommitStore) MonitorResultAdvancesLatest(_ context.Context, _ int64, checkedAt time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.latest.After(checkedAt.UTC()), nil
}

func (s *gapCommitStore) SaveMonitorResult(ctx context.Context, result Result) error {
	if err := s.runnerTestStore.SaveMonitorResult(ctx, result); err != nil {
		return err
	}
	if !result.CheckedAt.Equal(s.newerAt) {
		return nil
	}
	// The newer result commits inside the older result's gap and wins the latest columns.
	s.mu.Lock()
	if s.latest.Before(s.newerAt) {
		s.latest = s.newerAt
	}
	s.mu.Unlock()
	s.newerCommitOnce.Do(func() { close(s.newerCommitted) })
	return nil
}

func (s *gapCommitStore) RecordMonitorState(ctx context.Context, monitorID int64, status Status, message string, checkedAt time.Time) error {
	older := checkedAt.Equal(s.olderAt)
	if older {
		// Hold the older result inside its state write: this is where the newer commit has
		// already landed and where the newer dispatch would overtake it without the lock.
		s.olderStateOnce.Do(func() { close(s.olderStateEntered) })
		<-s.releaseOlderState
	} else {
		s.mu.Lock()
		s.overtak = !s.olderStateWritten
		s.mu.Unlock()
	}
	err := s.runnerTestStore.RecordMonitorState(ctx, monitorID, status, message, checkedAt)
	if older {
		s.mu.Lock()
		s.events = append(s.events, "older")
		s.olderStateWritten = true
		s.mu.Unlock()
	} else {
		s.mu.Lock()
		s.events = append(s.events, "newer")
		s.mu.Unlock()
	}
	return err
}

// TestDispatcherLockKeepsNewerResultFromBeingOvertaken covers the exact interleaving the round-3
// verification found: the newer recovery commits after the older result's second freshness read but
// before its RecordMonitorState, and both run through different Dispatcher instances (runner,
// heartbeat handler, remote-node marking share the process). The monitor lock must keep the newer
// state write and its recovery announcement behind the older one's, so the monitor never ends up
// down after the recovery and no late down alert follows it.
func TestDispatcherLockKeepsNewerResultFromBeingOvertaken(t *testing.T) {
	base := &runnerTestStore{}
	olderAt := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	newerAt := olderAt.Add(30 * time.Second)
	store := &gapCommitStore{
		runnerTestStore:   base,
		olderAt:           olderAt,
		newerAt:           newerAt,
		olderStateEntered: make(chan struct{}),
		releaseOlderState: make(chan struct{}),
		newerCommitted:    make(chan struct{}),
	}
	t.Cleanup(store.release)

	olderNotifier := &countingNotifier{}
	newerNotifier := &countingNotifier{}
	olderDispatcher := NewDispatcher(nil, store, olderNotifier)
	newerDispatcher := NewDispatcher(nil, store, newerNotifier)

	item := Monitor{ID: 1, Kind: KindHeartbeat, Enabled: true, NotifyOnRecovery: true}
	olderSnapshot := Snapshot{
		Monitor:    item,
		LastResult: &Result{MonitorID: 1, Status: StatusUp, CheckedAt: olderAt.Add(-time.Minute)},
	}
	olderSnapshot.Monitor.AnnouncedStatus = StatusUp
	newerSnapshot := Snapshot{
		Monitor:    item,
		LastResult: &Result{MonitorID: 1, Status: StatusDown, CheckedAt: olderAt},
	}
	newerSnapshot.Monitor.AnnouncedStatus = StatusDown

	olderDone := make(chan bool, 1)
	go func() {
		olderDone <- olderDispatcher.ProcessResult(context.Background(), olderSnapshot,
			Result{MonitorID: 1, CheckedAt: olderAt, Status: StatusDown, Message: "older down"})
	}()

	select {
	case <-store.olderStateEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("older result never reached its state write")
	}

	// The newer recovery commits its row here, inside the gap, and then needs the monitor.
	newerDone := make(chan bool, 1)
	go func() {
		newerDone <- newerDispatcher.ProcessResult(context.Background(), newerSnapshot,
			Result{MonitorID: 1, CheckedAt: newerAt, Status: StatusUp, Message: "recovered"})
	}()
	select {
	case <-store.newerCommitted:
	case <-time.After(5 * time.Second):
		t.Fatal("newer recovery never committed its row")
	}

	select {
	case <-newerDone:
		t.Fatal("newer result finished while the older result still held the monitor's dispatch lock")
	case <-time.After(100 * time.Millisecond):
	}

	store.release()
	for name, done := range map[string]chan bool{"older": olderDone, "newer": newerDone} {
		select {
		case ok := <-done:
			if !ok {
				t.Fatalf("%s result was not acknowledged", name)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s result did not finish", name)
		}
	}

	store.mu.Lock()
	overtaken := store.overtak
	events := append([]string(nil), store.events...)
	store.mu.Unlock()
	if overtaken {
		t.Fatal("the newer result's state write ran while the older result was inside its state write")
	}
	if len(events) != 2 || events[0] != "older" || events[1] != "newer" {
		t.Fatalf("state writes = %v, want the older one before the newer recovery", events)
	}

	base.mu.Lock()
	states := append([]Result(nil), base.states...)
	results := len(base.results)
	base.mu.Unlock()
	if results != 2 {
		t.Fatalf("history rows = %d, want 2 (both results stay in the history)", results)
	}
	if len(states) != 2 || states[len(states)-1].Status != StatusUp {
		t.Fatalf("state writes = %+v, want the recovery as the final state", states)
	}
	olderNotifier.mu.Lock()
	olderCalls := olderNotifier.calls
	olderNotifier.mu.Unlock()
	newerNotifier.mu.Lock()
	newerCalls := newerNotifier.calls
	newerNotifier.mu.Unlock()
	if olderCalls != 1 || newerCalls != 1 {
		t.Fatalf("notifications = %d (down) + %d (recovery), want one each", olderCalls, newerCalls)
	}
}
