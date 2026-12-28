package monitor

import (
	"context"
	"errors"
	"testing"
	"time"
)

// routedTestStore serves a per-kind route config and fails enqueues once the context is gone, like
// the sqlite store does.
type routedTestStore struct {
	*runnerTestStore
	configJSON string
}

func (s *routedTestStore) GetNotificationEndpointConfigJSON(context.Context, string) (string, error) {
	return s.configJSON, nil
}

func (s *routedTestStore) EnqueueNotificationRetry(ctx context.Context, params NotificationRetryParams) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.runnerTestStore.EnqueueNotificationRetry(ctx, params)
}

type kindNotifier struct {
	eventType string
	calls     int
	err       error
	onNotify  func()
}

func (n *kindNotifier) Enabled() bool     { return true }
func (n *kindNotifier) EndpointID() int64 { return 4 }
func (n *kindNotifier) EventType() string { return n.eventType }
func (n *kindNotifier) Notify(context.Context, Transition) error {
	n.calls++
	if n.onNotify != nil {
		n.onNotify()
	}
	return n.err
}

type retryAfterTestError struct{ wait time.Duration }

func (e retryAfterTestError) Error() string             { return "rate limited" }
func (e retryAfterTestError) RetryAfter() time.Duration { return e.wait }

type capturedRetryUpdate struct {
	id          int64
	nextAttempt time.Time
	abandoned   bool
}

type retryCaptureStore struct {
	*runnerTestStore
	updates       []capturedRetryUpdate
	rescheduledAt []time.Time
}

func (s *retryCaptureStore) UpdateNotificationRetry(_ context.Context, id int64, _ bool, _ string, nextAttemptAt time.Time, abandoned bool) error {
	s.updates = append(s.updates, capturedRetryUpdate{id: id, nextAttempt: nextAttemptAt, abandoned: abandoned})
	return nil
}

func (s *retryCaptureStore) RescheduleNotificationRetry(_ context.Context, _ int64, _ string, nextAttemptAt time.Time) error {
	s.rescheduledAt = append(s.rescheduledAt, nextAttemptAt)
	return nil
}

const quietHoursRoute = `{"route":{"quiet_hours":{"tz":"UTC","start":"22:00","end":"07:00","mode":"suppress"}}}`

// TestQuietHoursAlertIsQueuedForTheirEnd covers an outage that starts at night: the alert must not
// be dropped, it belongs after quiet hours.
func TestQuietHoursAlertIsQueuedForTheirEnd(t *testing.T) {
	night := time.Date(2026, 5, 12, 23, 0, 0, 0, time.UTC)
	store := &routedTestStore{runnerTestStore: &runnerTestStore{}, configJSON: quietHoursRoute}
	notifier := &kindNotifier{eventType: "status_transition_email"}
	d := testDispatcher(store, notifier)
	d.now = func() time.Time { return night }

	d.ProcessResult(context.Background(), Snapshot{Monitor: Monitor{ID: 21, NotifyOnRecovery: true}, LastResult: &Result{Status: StatusUp}}, Result{MonitorID: 21, Status: StatusDown, CheckedAt: night})
	if notifier.calls != 0 {
		t.Fatalf("quiet hours delivered %d times", notifier.calls)
	}
	if len(store.enqueued) != 1 {
		t.Fatalf("queued retries = %d, want the alert kept for the end of quiet hours", len(store.enqueued))
	}
	want := time.Date(2026, 5, 13, 7, 0, 0, 0, time.UTC)
	if got := store.enqueued[0].NextAttemptAt; !got.Equal(want) {
		t.Fatalf("next attempt = %s, want %s", got, want)
	}
	if len(store.suppressed) != 1 {
		t.Fatalf("suppressed events = %v, want one", store.suppressed)
	}
	if store.announced[21] != StatusDown {
		t.Fatalf("announced status = %q, want down", store.announced[21])
	}
}

// TestQuietHoursRecoveryIsQueued keeps the recovery too: the queued DOWN alert is dropped when the
// monitor is up again, so the recovery is the one message that tells about the outage at night.
func TestQuietHoursRecoveryIsQueued(t *testing.T) {
	night := time.Date(2026, 5, 12, 23, 0, 0, 0, time.UTC)
	store := &routedTestStore{runnerTestStore: &runnerTestStore{}, configJSON: quietHoursRoute}
	notifier := &kindNotifier{eventType: "status_transition_email"}
	d := testDispatcher(store, notifier)
	d.now = func() time.Time { return night }

	snapshot := Snapshot{Monitor: Monitor{ID: 22, NotifyOnRecovery: true, AnnouncedStatus: StatusDown}, LastResult: &Result{Status: StatusDown}}

	d.ProcessResult(context.Background(), snapshot, Result{MonitorID: 22, Status: StatusUp, CheckedAt: night})
	if len(store.enqueued) != 1 || store.enqueued[0].Transition.Current != StatusUp {
		t.Fatalf("queued retries = %+v, want the recovery kept for the end of quiet hours", store.enqueued)
	}
	if notifier.calls != 0 {
		t.Fatalf("quiet hours delivered %d times", notifier.calls)
	}
}

// TestRateLimitedDeliveryIsRescheduledByRetryAfter honours the Retry-After a channel sends: the
// retry is not due at the fixed 5 minute interval but when the channel asks for it.
func TestRateLimitedDeliveryIsRescheduledByRetryAfter(t *testing.T) {
	now := time.Now().UTC()
	store := &runnerTestStore{}
	notifier := &kindNotifier{eventType: "status_transition", err: retryAfterTestError{wait: time.Minute}}
	d := testDispatcher(store, notifier)
	d.now = func() time.Time { return now }

	d.ProcessResult(context.Background(), Snapshot{Monitor: Monitor{ID: 23, NotifyOnRecovery: true, AnnouncedStatus: StatusUp}, LastResult: &Result{Status: StatusUp}}, Result{MonitorID: 23, Status: StatusDown, CheckedAt: now})
	if len(store.enqueued) != 1 {
		t.Fatalf("queued retries = %+v", store.enqueued)
	}
	if wait := store.enqueued[0].NextAttemptAt.Sub(now); wait != time.Minute {
		t.Fatalf("retry scheduled in %s, want the requested 1m", wait)
	}
}

// TestRateLimitedRetryDoesNotUseUpAnAttempt covers a burst on a rate-limited channel: the retry is
// postponed, not counted as a failed attempt, so an alert is not abandoned after three 429s.
func TestRateLimitedRetryDoesNotUseUpAnAttempt(t *testing.T) {
	store := &runnerTestStore{snapshots: map[int64]Snapshot{
		24: {Monitor: Monitor{ID: 24, Enabled: true, AnnouncedStatus: StatusDown}, LastResult: &Result{Status: StatusDown}},
	}}
	notifier := &kindNotifier{eventType: "status_transition", err: retryAfterTestError{wait: time.Minute}}
	d := testDispatcher(store, notifier)
	d.dispatchRetry(context.Background(), NotificationRetry{
		ID: 40, EndpointID: 4, EventType: "status_transition", AttemptCount: 2, MaxAttempts: 3,
		Transition: Transition{Monitor: Monitor{ID: 24}, Previous: StatusUp, Current: StatusDown},
	})
	if len(store.rescheduled) != 1 || store.rescheduled[0] != 40 {
		t.Fatalf("rescheduled = %v, want retry 40 postponed", store.rescheduled)
	}
	if len(store.retryUpdates) != 0 {
		t.Fatalf("rate limit must not use up an attempt: %v", store.retryUpdates)
	}
	if len(store.superseded) != 0 {
		t.Fatalf("rate limited retry superseded: %v", store.superseded)
	}
}

func TestRateLimitedDeliveryCapsRetryAfterAtOneHour(t *testing.T) {
	now := time.Now().UTC()
	store := &runnerTestStore{}
	notifier := &kindNotifier{eventType: "status_transition", err: retryAfterTestError{wait: 2 * time.Hour}}
	d := testDispatcher(store, notifier)
	d.now = func() time.Time { return now }

	d.ProcessResult(context.Background(), Snapshot{Monitor: Monitor{ID: 27, Enabled: true, AnnouncedStatus: StatusUp}}, Result{MonitorID: 27, Status: StatusDown, CheckedAt: now})
	if len(store.enqueued) != 1 {
		t.Fatalf("queued retries = %d, want one", len(store.enqueued))
	}
	if wait := store.enqueued[0].NextAttemptAt.Sub(now); wait != time.Hour {
		t.Fatalf("retry scheduled in %s, want the capped 1h", wait)
	}
}

func TestRateLimitedRetryCapsRetryAfterAtOneHour(t *testing.T) {
	now := time.Now().UTC()
	store := &retryCaptureStore{runnerTestStore: &runnerTestStore{snapshots: map[int64]Snapshot{
		28: {Monitor: Monitor{ID: 28, Enabled: true, AnnouncedStatus: StatusDown}},
	}}}
	notifier := &kindNotifier{eventType: "status_transition", err: retryAfterTestError{wait: 2 * time.Hour}}
	d := testDispatcher(store, notifier)
	d.now = func() time.Time { return now }
	d.dispatchRetry(context.Background(), NotificationRetry{
		ID: 42, EndpointID: 4, EventType: "status_transition", MaxAttempts: 3,
		Transition: Transition{Monitor: Monitor{ID: 28}, Previous: StatusUp, Current: StatusDown},
	})
	if len(store.rescheduledAt) != 1 || store.rescheduledAt[0].Sub(now) != time.Hour {
		t.Fatalf("rescheduled attempts = %v, want one attempt in 1h", store.rescheduledAt)
	}
}

func TestExhaustedRetryLifetime(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		name          string
		current       Status
		reminder      bool
		queuedAt      time.Time
		wantAbandoned bool
	}{
		{name: "current down alert stays pending", current: StatusDown, queuedAt: now.Add(-25 * time.Hour)},
		{name: "current recovery stays pending for 24 hours", current: StatusUp, queuedAt: now.Add(-time.Hour)},
		{name: "recovery expires after 24 hours", current: StatusUp, queuedAt: now.Add(-25 * time.Hour), wantAbandoned: true},
		{name: "reminder is abandoned at the attempt limit", current: StatusDown, reminder: true, queuedAt: now, wantAbandoned: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const monitorID = 29
			store := &retryCaptureStore{runnerTestStore: &runnerTestStore{snapshots: map[int64]Snapshot{
				monitorID: {Monitor: Monitor{ID: monitorID, Enabled: true, AnnouncedStatus: tc.current, RemindEveryMinutes: 15}},
			}}}
			notifier := &kindNotifier{eventType: "status_transition", err: errors.New("channel unavailable")}
			d := testDispatcher(store, notifier)
			d.now = func() time.Time { return now }
			d.dispatchRetry(context.Background(), NotificationRetry{
				ID: 43, EndpointID: 4, EventType: "status_transition", AttemptCount: 2, MaxAttempts: 3, QueuedAt: tc.queuedAt,
				Transition: Transition{Monitor: Monitor{ID: monitorID}, Previous: StatusUp, Current: tc.current, Reminder: tc.reminder},
			})
			if len(store.updates) != 1 {
				t.Fatalf("retry updates = %d, want one", len(store.updates))
			}
			update := store.updates[0]
			if update.abandoned != tc.wantAbandoned {
				t.Fatalf("abandoned = %v, want %v", update.abandoned, tc.wantAbandoned)
			}
			if !tc.wantAbandoned && update.nextAttempt.Sub(now) != time.Hour {
				t.Fatalf("next attempt = %s, want one hour", update.nextAttempt.Sub(now))
			}
		})
	}
}

// TestMutedMonitorDropsQueuedAlert keeps a pending DOWN alert away from the user who muted the
// monitor after it was queued.
func TestMutedMonitorDropsQueuedAlert(t *testing.T) {
	now := time.Now().UTC()
	until := now.Add(time.Hour)
	store := &runnerTestStore{snapshots: map[int64]Snapshot{
		25: {Monitor: Monitor{ID: 25, Enabled: true, MutedUntil: &until, AnnouncedStatus: StatusDown}, LastResult: &Result{Status: StatusDown}},
	}}
	notifier := &countingNotifier{}
	d := testDispatcher(store, notifier)
	d.now = func() time.Time { return now }
	d.dispatchRetry(context.Background(), NotificationRetry{
		ID: 41, EndpointID: 1, EventType: "status_transition", MaxAttempts: 3,
		Transition: Transition{Monitor: Monitor{ID: 25}, Previous: StatusUp, Current: StatusDown},
	})
	if notifier.calls != 0 {
		t.Fatalf("alert for a muted monitor was delivered %d times", notifier.calls)
	}
	if len(store.superseded) != 1 {
		t.Fatalf("superseded = %v, want the queued alert dropped", store.superseded)
	}
	// Nobody saw the outage, so the summary after the mute must still describe it.
	if marker := store.markers[25]; marker != StatusUp {
		t.Fatalf("catch-up marker = %q, want the status before the dropped alert", marker)
	}
	if announced := store.announced[25]; announced != StatusUp {
		t.Fatalf("announced status = %q, want the status before the dropped alert", announced)
	}
}

// TestPausedMonitorDropsQueuedAlert: a current alert is retried without an attempt limit, so a
// pause has to end it. An outage that outlasts the pause is announced again.
func TestPausedMonitorDropsQueuedAlert(t *testing.T) {
	store := &runnerTestStore{snapshots: map[int64]Snapshot{
		26: {Monitor: Monitor{ID: 26, AnnouncedStatus: StatusDown}, LastResult: &Result{Status: StatusDown}},
	}}
	notifier := &countingNotifier{}
	testDispatcher(store, notifier).dispatchRetry(context.Background(), NotificationRetry{
		ID: 42, EndpointID: 1, EventType: "status_transition", MaxAttempts: 3,
		Transition: Transition{Monitor: Monitor{ID: 26}, Previous: StatusUp, Current: StatusDown},
	})
	if notifier.calls != 0 || len(store.superseded) != 1 {
		t.Fatalf("paused monitor: calls=%d superseded=%v, want the queued alert dropped", notifier.calls, store.superseded)
	}
	if announced := store.announced[26]; announced != StatusUp {
		t.Fatalf("announced status = %q, want the status before the dropped alert", announced)
	}
}

// TestUnsavedUpResultLeavesNoMemoryRecord: while the database refuses writes, healthy monitors must
// not push the records of real outages out of the bounded memory.
func TestUnsavedUpResultLeavesNoMemoryRecord(t *testing.T) {
	d := testDispatcher(&runnerTestStore{})
	d.SetLockNamespace(t.Name())
	snapshot := Snapshot{Monitor: Monitor{ID: 27, Enabled: true, ConfirmAfter: 3, AnnouncedStatus: StatusUp}}
	d.evaluateTransition(context.Background(), snapshot, Result{MonitorID: 27, Status: StatusUp}, StatusUp, false)
	if _, ok := loadMemoryDispatchState(dispatchLockKey(t.Name(), 27)); ok {
		t.Fatal("an unsaved UP result without a failure streak created a memory record")
	}
}

// TestDispatchTailSurvivesShutdown covers a stop while an alert is being sent: the result is
// already stored, so the retry row must still be written instead of dying with the runner context.
func TestDispatchTailSurvivesShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	store := &routedTestStore{runnerTestStore: &runnerTestStore{}}
	notifier := &kindNotifier{eventType: "status_transition", err: errors.New("channel unavailable")}
	notifier.onNotify = cancel
	d := testDispatcher(store, notifier)

	d.ProcessResult(ctx, Snapshot{Monitor: Monitor{ID: 26, NotifyOnRecovery: true, AnnouncedStatus: StatusUp}}, Result{MonitorID: 26, Status: StatusDown, CheckedAt: time.Now()})
	if len(store.enqueued) != 1 {
		t.Fatalf("queued retries = %d, want the alert kept across the shutdown", len(store.enqueued))
	}
}

func TestMemoryDispatchStateIsBounded(t *testing.T) {
	reset := func() {
		memoryDispatchStates.Lock()
		memoryDispatchStates.items = make(map[string]memoryDispatchState)
		memoryDispatchStates.order = nil
		memoryDispatchStates.Unlock()
	}
	reset()
	t.Cleanup(reset)

	for i := 0; i < memoryDispatchStateLimit+20; i++ {
		key := dispatchLockKey("bound", int64(i))
		updateMemoryDispatchState(key, Snapshot{}, true, func(state *memoryDispatchState) {
			state.announced = StatusDown
		})
	}

	memoryDispatchStates.Lock()
	items := len(memoryDispatchStates.items)
	order := len(memoryDispatchStates.order)
	memoryDispatchStates.Unlock()
	if items != memoryDispatchStateLimit || order != memoryDispatchStateLimit {
		t.Fatalf("memory records = %d, order entries = %d, want bound %d", items, order, memoryDispatchStateLimit)
	}
}

func TestFlushMemoryDispatchStateDropsRecordAfterSuccessfulWrites(t *testing.T) {
	store := &runnerTestStore{}
	d := testDispatcher(store)
	snapshot := Snapshot{Monitor: Monitor{ID: 9901, Enabled: true, AnnouncedStatus: StatusUp}}
	key := dispatchLockKey(d.lockNamespace, snapshot.Monitor.ID)
	updateMemoryDispatchState(key, snapshot, true, func(state *memoryDispatchState) {
		state.announced = StatusDown
	})
	t.Cleanup(func() { deleteMemoryDispatchState(key) })

	flushed := d.flushMemoryDispatchState(context.Background(), snapshot)
	if flushed.Monitor.AnnouncedStatus != StatusDown {
		t.Fatalf("flushed announced status = %q, want down", flushed.Monitor.AnnouncedStatus)
	}
	if _, ok := loadMemoryDispatchState(key); ok {
		t.Fatal("memory record survived successful database writes")
	}
}

func TestSuccessfulStateWriteKeepsCounterOnlyRecord(t *testing.T) {
	store := &runnerTestStore{}
	d := testDispatcher(store)
	snapshot := Snapshot{Monitor: Monitor{ID: 9902, Enabled: true, AnnouncedStatus: StatusUp}}
	key := dispatchLockKey(d.lockNamespace, snapshot.Monitor.ID)
	updateMemoryFailureStreak(key, snapshot, 1)
	t.Cleanup(func() { deleteMemoryDispatchState(key) })

	d.setAnnouncedStatus(context.Background(), snapshot, StatusDown)
	state, ok := loadMemoryDispatchState(key)
	if !ok || !state.counterOnly {
		t.Fatalf("successful write turned the counter into a flush record: %+v", state)
	}
	if flushed := d.flushMemoryDispatchState(context.Background(), snapshot); flushed.Monitor.AnnouncedStatus != StatusUp {
		t.Fatalf("counter-only flush changed announced status to %q", flushed.Monitor.AnnouncedStatus)
	}
}

type deliveredQueryCall struct {
	endpointID int64
	eventType  string
	after      time.Time
}

type failingDeliveredQueryStore struct {
	*runnerTestStore
	calls []deliveredQueryCall
}

func (s *failingDeliveredQueryStore) HasDeliveredNotificationSince(_ context.Context, _ int64, endpointID int64, eventType string, after time.Time) (bool, error) {
	s.calls = append(s.calls, deliveredQueryCall{endpointID: endpointID, eventType: eventType, after: after})
	return false, errors.New("delivery query failed")
}

func TestDroppedRetryDeliveryQueryFailureKeepsAnnouncedStatus(t *testing.T) {
	queuedAt := time.Date(2026, 5, 12, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name      string
		checkedAt time.Time
		wantSince time.Time
	}{
		{name: "queue tail bound", checkedAt: queuedAt.Add(-time.Minute), wantSince: queuedAt.Add(-dispatchTailTimeout)},
		{name: "checked at bound", checkedAt: queuedAt.Add(-10 * time.Second), wantSince: queuedAt.Add(-10 * time.Second)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			until := queuedAt.Add(time.Hour)
			store := &failingDeliveredQueryStore{runnerTestStore: &runnerTestStore{
				snapshots: map[int64]Snapshot{77: {
					Monitor:    Monitor{ID: 77, Enabled: true, MutedUntil: &until, AnnouncedStatus: StatusDown},
					LastResult: &Result{Status: StatusDown},
				}},
				announced: map[int64]Status{77: StatusDown},
			}}
			d := testDispatcher(store, &countingNotifier{})
			d.SetLockNamespace(t.Name())
			d.now = func() time.Time { return queuedAt }
			d.dispatchRetry(context.Background(), NotificationRetry{
				ID: 78, EndpointID: 1, EventType: "status_transition", MaxAttempts: 3, QueuedAt: queuedAt,
				Transition: Transition{Monitor: Monitor{ID: 77}, Previous: StatusUp, Current: StatusDown, CheckedAt: tc.checkedAt},
			})
			if got := store.announced[77]; got != StatusDown {
				t.Fatalf("announced status = %q, want unchanged down", got)
			}
			if len(store.calls) != 2 {
				t.Fatalf("delivery queries = %d, want retry guard and baseline guard", len(store.calls))
			}
			call := store.calls[1]
			if call.endpointID != 0 || call.eventType != "" || !call.after.Equal(tc.wantSince) {
				t.Fatalf("baseline query = %+v, want any endpoint/event since %s", call, tc.wantSince)
			}
		})
	}
}
