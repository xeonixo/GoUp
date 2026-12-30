package monitor

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"
)

type failingNotifier struct {
	countingNotifier
}

func (n *failingNotifier) Notify(context.Context, Transition) error {
	n.mu.Lock()
	n.calls++
	n.mu.Unlock()
	return errors.New("boom")
}

func testDispatcher(store Store, notifiers ...Notifier) *Dispatcher {
	return NewDispatcher(slog.New(slog.NewTextHandler(io.Discard, nil)), store, notifiers...)
}

func TestDispatchRetrySupersededWhenNewerNotificationDelivered(t *testing.T) {
	// Double flap: the first DOWN alert failed and was queued, a recovery and a newer
	// DOWN alert were delivered meanwhile, and the monitor is down again — so the plain
	// status check passes. The queued alert must still not be sent: it would arrive in
	// the room after the newer messages.
	store := &deliveredSinceTestStore{
		runnerTestStore: &runnerTestStore{snapshots: map[int64]Snapshot{1: {Monitor: Monitor{ID: 1, Enabled: true, AnnouncedStatus: StatusDown}, LastResult: &Result{Status: StatusDown}}}},
		newerDelivered:  true,
	}
	notifier := &countingNotifier{}
	d := testDispatcher(store, notifier)

	d.dispatchRetry(context.Background(), NotificationRetry{
		ID: 30, EndpointID: 1, EventType: "status_transition", MaxAttempts: 3,
		Transition: Transition{Monitor: Monitor{ID: 1}, Previous: StatusUp, Current: StatusDown, CheckedAt: time.Now().Add(-time.Hour)},
	})
	if notifier.calls != 0 || len(store.superseded) != 1 || store.superseded[0] != 30 {
		t.Fatalf("overtaken retry: calls=%d superseded=%v", notifier.calls, store.superseded)
	}

	// Nothing newer was delivered: the retry goes out.
	store.newerDelivered = false
	d.dispatchRetry(context.Background(), NotificationRetry{
		ID: 31, EndpointID: 1, EventType: "status_transition", MaxAttempts: 3,
		Transition: Transition{Monitor: Monitor{ID: 1}, Previous: StatusUp, Current: StatusDown, CheckedAt: time.Now().Add(-time.Hour)},
	})
	if notifier.calls != 1 || len(store.superseded) != 1 {
		t.Fatalf("retry without newer delivery: calls=%d superseded=%v", notifier.calls, store.superseded)
	}
}

type deliveredSinceTestStore struct {
	*runnerTestStore
	newerDelivered bool
	deliveredAt    time.Time
	after          time.Time
}

func (s *deliveredSinceTestStore) HasDeliveredNotificationSince(_ context.Context, _, _ int64, _ string, after time.Time) (bool, error) {
	s.after = after
	if !s.deliveredAt.IsZero() {
		return s.deliveredAt.After(after), nil
	}
	return s.newerDelivered, nil
}

func TestDispatchRetrySupersededWhenMonitorStatusChanged(t *testing.T) {
	store := &runnerTestStore{snapshots: map[int64]Snapshot{
		1: {Monitor: Monitor{ID: 1, Enabled: true, AnnouncedStatus: StatusUp}, LastResult: &Result{Status: StatusUp}},
		2: {Monitor: Monitor{ID: 2, Enabled: true, AnnouncedStatus: StatusDown}, LastResult: &Result{Status: StatusDown}},
	}}
	notifier := &countingNotifier{}
	d := testDispatcher(store, notifier)

	// The queued alert says "down" but the monitor is up again: it must not be sent.
	d.dispatchRetry(context.Background(), NotificationRetry{
		ID: 10, EndpointID: 1, EventType: "status_transition", MaxAttempts: 3,
		Transition: Transition{Monitor: Monitor{ID: 1}, Previous: StatusUp, Current: StatusDown},
	})
	if notifier.calls != 0 || len(store.superseded) != 1 || store.superseded[0] != 10 {
		t.Fatalf("stale retry: calls=%d superseded=%v", notifier.calls, store.superseded)
	}
	if len(store.retryUpdates) != 0 {
		t.Fatalf("superseded retry must not be counted as an attempt: %v", store.retryUpdates)
	}

	// Still down: the retry is sent.
	d.dispatchRetry(context.Background(), NotificationRetry{
		ID: 11, EndpointID: 1, EventType: "status_transition", MaxAttempts: 3,
		Transition: Transition{Monitor: Monitor{ID: 2}, Previous: StatusUp, Current: StatusDown},
	})
	if notifier.calls != 1 || len(store.superseded) != 1 {
		t.Fatalf("current retry: calls=%d superseded=%v", notifier.calls, store.superseded)
	}

	// Deleted monitor: superseded as well.
	d.dispatchRetry(context.Background(), NotificationRetry{
		ID: 12, EndpointID: 1, EventType: "status_transition", MaxAttempts: 3,
		Transition: Transition{Monitor: Monitor{ID: 99}, Previous: StatusUp, Current: StatusDown},
	})
	if notifier.calls != 1 || len(store.superseded) != 2 {
		t.Fatalf("deleted monitor retry: calls=%d superseded=%v", notifier.calls, store.superseded)
	}
}

func TestMutedTransitionIsRecordedAsSuppressed(t *testing.T) {
	store := &runnerTestStore{}
	notifier := &countingNotifier{}
	d := testDispatcher(store, notifier)
	until := time.Now().Add(time.Hour)
	snapshot := Snapshot{
		Monitor:    Monitor{ID: 5, MutedUntil: &until, MuteStartStatus: StatusUp, AnnouncedStatus: StatusUp},
		LastResult: &Result{Status: StatusUp},
	}
	d.ProcessResult(context.Background(), snapshot, Result{MonitorID: 5, Status: StatusDown, CheckedAt: time.Now()})
	if notifier.calls != 0 {
		t.Fatalf("muted monitor notified %d times", notifier.calls)
	}
	if len(store.suppressed) != 1 || store.suppressed[0] != 5 {
		t.Fatalf("suppressed events = %v, want one for monitor 5", store.suppressed)
	}
	if len(store.cleared) != 0 {
		t.Fatalf("catch-up marker must survive an active mute")
	}
}

func TestMuteCatchUpNotification(t *testing.T) {
	expired := time.Now().Add(-time.Minute)
	for _, tc := range []struct {
		name      string
		mutedUntl *time.Time
		start     Status
		last      Status
		current   Status
		notifyRec bool
		wantCalls int
		wantClear bool
	}{
		{"down since mute start", &expired, StatusUp, StatusDown, StatusDown, true, 1, true},
		{"unmuted manually", nil, StatusUp, StatusDown, StatusDown, true, 1, true},
		{"unchanged status", &expired, StatusUp, StatusUp, StatusUp, true, 0, true},
		{"recovered during mute", &expired, StatusDown, StatusDown, StatusUp, true, 1, true},
		{"recovered, recovery notices off", &expired, StatusDown, StatusDown, StatusUp, false, 0, true},
		{"no pending marker, no transition", &expired, "", StatusUp, StatusUp, true, 0, false},
		{"regular transition replaced by catch-up", nil, StatusDown, StatusUp, StatusDown, true, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &runnerTestStore{}
			notifier := &countingNotifier{}
			d := testDispatcher(store, notifier)
			announced := tc.start
			if announced == "" {
				announced = tc.last
			}
			snapshot := Snapshot{
				Monitor:    Monitor{ID: 6, MutedUntil: tc.mutedUntl, MuteStartStatus: tc.start, NotifyOnRecovery: tc.notifyRec, AnnouncedStatus: announced},
				LastResult: &Result{Status: tc.last},
			}
			d.ProcessResult(context.Background(), snapshot, Result{MonitorID: 6, Status: tc.current, CheckedAt: time.Now()})
			if notifier.calls != tc.wantCalls {
				t.Fatalf("notifier calls = %d, want %d", notifier.calls, tc.wantCalls)
			}
			if got := len(store.cleared) == 1; got != tc.wantClear {
				t.Fatalf("marker cleared = %v, want %v", got, tc.wantClear)
			}
		})
	}
}

func TestMuteCatchUpTransitionContent(t *testing.T) {
	store := &runnerTestStore{}
	var captured Transition
	d := testDispatcher(store, notifierFunc(func(tr Transition) { captured = tr }))
	snapshot := Snapshot{
		Monitor:    Monitor{ID: 6, MuteStartStatus: StatusUp, NotifyOnRecovery: true, AnnouncedStatus: StatusUp},
		LastResult: &Result{Status: StatusDown},
	}
	d.ProcessResult(context.Background(), snapshot, Result{MonitorID: 6, Status: StatusDown, CheckedAt: time.Now(), Message: "still down"})
	if !captured.CatchUp || captured.Previous != StatusUp || captured.Current != StatusDown {
		t.Fatalf("unexpected catch-up transition: %+v", captured)
	}
}

type notifierFunc func(Transition)

func (f notifierFunc) Enabled() bool     { return true }
func (f notifierFunc) EndpointID() int64 { return 1 }
func (f notifierFunc) EventType() string { return "status_transition" }
func (f notifierFunc) Notify(_ context.Context, tr Transition) error {
	f(tr)
	return nil
}

func TestBuildConfirmedTransition(t *testing.T) {
	now := time.Now()
	monitor := Monitor{ID: 1, ConfirmAfter: 3, NotifyOnRecovery: true}
	result := func(status Status) Result { return Result{Status: status, CheckedAt: now} }
	snap := func(announced Status) Snapshot {
		return Snapshot{Monitor: monitor, LastResult: &Result{Status: announced}}
	}

	// announced is the status the routes last learned about, not the latest raw result.
	for _, tc := range []struct {
		name         string
		announced    Status
		current      Status
		statuses     []Status // newest first, including current
		wantOK       bool
		wantSettled  bool
		wantPrevious Status
	}{
		{"first failure waits", StatusUp, StatusDown, []Status{StatusDown, StatusUp, StatusUp, StatusUp}, false, false, ""},
		{"second failure waits", StatusUp, StatusDown, []Status{StatusDown, StatusDown, StatusUp, StatusUp}, false, false, ""},
		{"third failure announces", StatusUp, StatusDown, []Status{StatusDown, StatusDown, StatusDown, StatusUp}, true, true, StatusUp},
		{"fourth failure is old news", StatusDown, StatusDown, []Status{StatusDown, StatusDown, StatusDown, StatusDown}, false, true, ""},
		{"mixed failure states count", StatusUp, StatusDegraded, []Status{StatusDegraded, StatusDown, StatusDown, StatusUp}, true, true, StatusUp},
		{"down becomes degraded after announcement", StatusDown, StatusDegraded, []Status{StatusDegraded, StatusDown, StatusDown, StatusDown}, true, true, StatusDown},
		{"recovery after announced failure", StatusDown, StatusUp, []Status{StatusUp, StatusDown, StatusDown, StatusDown}, true, true, StatusDown},
		{"recovery from unannounced failure is silent", StatusUp, StatusUp, []Status{StatusUp, StatusDown, StatusDown, StatusUp}, false, true, ""},
		{"blip never announced", StatusUp, StatusUp, []Status{StatusUp, StatusUp, StatusUp, StatusUp}, false, true, ""},
		{"leaving unknown is announced", StatusUnknown, StatusUp, []Status{StatusUp, StatusUnknown}, true, true, StatusUnknown},
		{"new monitor: unconfirmed first failure waits", "", StatusDown, []Status{StatusDown}, false, false, ""},
		{"new monitor: confirmed first failure announces", "", StatusDown, []Status{StatusDown, StatusDown, StatusDown}, true, true, StatusUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transition, ok, settled := buildConfirmedTransition(snap(tc.announced), tc.announced, result(tc.current), tc.statuses, 3)
			if ok != tc.wantOK || settled != tc.wantSettled {
				t.Fatalf("ok=%v settled=%v, want ok=%v settled=%v", ok, settled, tc.wantOK, tc.wantSettled)
			}
			if ok && (transition.Previous != tc.wantPrevious || transition.Current != tc.current) {
				t.Fatalf("transition %s -> %s, want %s -> %s", transition.Previous, transition.Current, tc.wantPrevious, tc.current)
			}
		})
	}
}

func TestConfirmAfterOneKeepsImmediateBehaviour(t *testing.T) {
	store := &runnerTestStore{}
	notifier := &countingNotifier{}
	d := testDispatcher(store, notifier)
	snapshot := Snapshot{Monitor: Monitor{ID: 2, ConfirmAfter: 1, AnnouncedStatus: StatusUp}, LastResult: &Result{Status: StatusUp}}
	d.ProcessResult(context.Background(), snapshot, Result{MonitorID: 2, Status: StatusDown, CheckedAt: time.Now()})
	if notifier.calls != 1 {
		t.Fatalf("notifier calls = %d, want 1", notifier.calls)
	}
}

func TestConfirmAfterDelaysAlertUntilStreakReached(t *testing.T) {
	store := &runnerTestStore{}
	notifier := &countingNotifier{}
	d := testDispatcher(store, notifier)
	monitor := Monitor{ID: 2, ConfirmAfter: 2, NotifyOnRecovery: true, AnnouncedStatus: StatusUp}

	// First failure: statuses[0] is the freshly saved result.
	store.recentStatuses = []Status{StatusDown, StatusUp, StatusUp}
	d.ProcessResult(context.Background(), Snapshot{Monitor: monitor, LastResult: &Result{Status: StatusUp}}, Result{MonitorID: 2, Status: StatusDown, CheckedAt: time.Now()})
	if notifier.calls != 0 {
		t.Fatalf("first failure notified")
	}
	// Second consecutive failure reaches the threshold.
	store.recentStatuses = []Status{StatusDown, StatusDown, StatusUp}
	d.ProcessResult(context.Background(), Snapshot{Monitor: monitor, LastResult: &Result{Status: StatusDown}}, Result{MonitorID: 2, Status: StatusDown, CheckedAt: time.Now()})
	if notifier.calls != 1 {
		t.Fatalf("notifier calls = %d, want 1 after threshold", notifier.calls)
	}
}

func TestFailedDeliveryIsQueuedForRetry(t *testing.T) {
	store := &runnerTestStore{}
	notifier := &failingNotifier{}
	d := testDispatcher(store, notifier)
	snapshot := Snapshot{Monitor: Monitor{ID: 3, Enabled: true, AnnouncedStatus: StatusUp}, LastResult: &Result{Status: StatusUp}}
	d.ProcessResult(context.Background(), snapshot, Result{MonitorID: 3, Status: StatusDown, CheckedAt: time.Now()})
	if len(store.enqueued) != 1 || store.enqueued[0].MonitorID != 3 {
		t.Fatalf("enqueued retries = %+v", store.enqueued)
	}
}

func TestRetryUsesQueuedTimeForDeliveredSinceGuard(t *testing.T) {
	checkedAt := time.Date(2026, 5, 12, 10, 1, 0, 0, time.UTC)
	queuedAt := checkedAt.Add(time.Minute)
	store := &deliveredSinceTestStore{
		runnerTestStore: &runnerTestStore{snapshots: map[int64]Snapshot{
			1: {Monitor: Monitor{ID: 1, Enabled: true, AnnouncedStatus: StatusDown}, LastResult: &Result{Status: StatusDown}},
		}},
		// This recovery was delivered after the buffered check but before the
		// failed DOWN delivery was queued. It must not supersede that DOWN retry.
		deliveredAt: queuedAt.Add(-time.Second),
	}
	notifier := &countingNotifier{}
	d := testDispatcher(store, notifier)
	d.dispatchRetry(context.Background(), NotificationRetry{
		ID: 32, EndpointID: 1, EventType: "status_transition", MaxAttempts: 3, QueuedAt: queuedAt,
		Transition: Transition{Monitor: Monitor{ID: 1}, Previous: StatusUp, Current: StatusDown, CheckedAt: checkedAt},
	})
	if notifier.calls != 1 || len(store.superseded) != 0 {
		t.Fatalf("retry calls=%d superseded=%v, want the queued DOWN delivered", notifier.calls, store.superseded)
	}
	if !store.after.Equal(queuedAt) {
		t.Fatalf("delivered-since timestamp = %s, want queue time %s", store.after, queuedAt)
	}
}

func TestRetryComparesStatusWithAnnouncedBaseline(t *testing.T) {
	store := &runnerTestStore{snapshots: map[int64]Snapshot{
		1: {Monitor: Monitor{ID: 1, Enabled: true, AnnouncedStatus: StatusUp, ConfirmAfter: 3}, LastResult: &Result{Status: StatusDown}},
	}}
	notifier := &countingNotifier{}
	d := testDispatcher(store, notifier)
	d.dispatchRetry(context.Background(), NotificationRetry{
		ID: 33, EndpointID: 1, EventType: "status_transition", MaxAttempts: 3,
		Transition: Transition{Monitor: Monitor{ID: 1}, Previous: StatusDown, Current: StatusUp, CheckedAt: time.Now().UTC()},
	})
	if notifier.calls != 1 || len(store.superseded) != 0 {
		t.Fatalf("recovery retry calls=%d superseded=%v, want delivery despite an unconfirmed raw DOWN", notifier.calls, store.superseded)
	}
}

type retryOrderNotifier struct {
	mu           sync.Mutex
	completed    []Status
	retryStarted chan struct{}
	releaseRetry chan struct{}
	recoverySent chan struct{}
	startOnce    sync.Once
	recoveryOnce sync.Once
}

func (n *retryOrderNotifier) Enabled() bool     { return true }
func (n *retryOrderNotifier) EndpointID() int64 { return 1 }
func (n *retryOrderNotifier) EventType() string { return "status_transition" }
func (n *retryOrderNotifier) Notify(_ context.Context, tr Transition) error {
	if tr.Current == StatusDown {
		n.startOnce.Do(func() { close(n.retryStarted) })
		<-n.releaseRetry
	}
	n.mu.Lock()
	n.completed = append(n.completed, tr.Current)
	n.mu.Unlock()
	if tr.Current == StatusUp {
		n.recoveryOnce.Do(func() { close(n.recoverySent) })
	}
	return nil
}

func (n *retryOrderNotifier) statuses() []Status {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]Status(nil), n.completed...)
}

func TestRetryDeliverySharesMonitorDispatchLock(t *testing.T) {
	store := &runnerTestStore{snapshots: map[int64]Snapshot{
		1: {Monitor: Monitor{ID: 1, Enabled: true, AnnouncedStatus: StatusDown, NotifyOnRecovery: true}, LastResult: &Result{Status: StatusDown}},
	}}
	notifier := &retryOrderNotifier{
		retryStarted: make(chan struct{}),
		releaseRetry: make(chan struct{}),
		recoverySent: make(chan struct{}),
	}
	d := testDispatcher(store, notifier)
	retryDone := make(chan struct{})
	go func() {
		d.dispatchRetry(context.Background(), NotificationRetry{
			ID: 34, EndpointID: 1, EventType: "status_transition", MaxAttempts: 3, QueuedAt: time.Now().UTC(),
			Transition: Transition{Monitor: Monitor{ID: 1}, Previous: StatusUp, Current: StatusDown, CheckedAt: time.Now().UTC()},
		})
		close(retryDone)
	}()
	select {
	case <-notifier.retryStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("retry delivery did not start")
	}

	recoveryDone := make(chan bool, 1)
	go func() {
		recoveryDone <- d.ProcessResult(context.Background(), Snapshot{
			Monitor: Monitor{ID: 1, AnnouncedStatus: StatusDown, NotifyOnRecovery: true}, LastResult: &Result{Status: StatusDown},
		}, Result{MonitorID: 1, Status: StatusUp, CheckedAt: time.Now().UTC()})
	}()
	select {
	case <-notifier.recoverySent:
		t.Error("recovery was delivered while the retried DOWN was still in flight")
	case <-time.After(100 * time.Millisecond):
	}
	close(notifier.releaseRetry)
	select {
	case <-retryDone:
	case <-time.After(5 * time.Second):
		t.Fatal("retry delivery did not finish")
	}
	select {
	case ok := <-recoveryDone:
		if !ok {
			t.Fatal("recovery result was not saved")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("recovery did not finish")
	}
	if got := notifier.statuses(); len(got) != 2 || got[0] != StatusDown || got[1] != StatusUp {
		t.Errorf("delivery completion order = %v, want [down up]", got)
	}
}

type timeoutFanoutNotifier struct {
	eventType       string
	allTimeout      time.Duration
	endpointTimeout time.Duration
}

func (n *timeoutFanoutNotifier) Enabled() bool     { return true }
func (n *timeoutFanoutNotifier) EndpointID() int64 { return 0 }
func (n *timeoutFanoutNotifier) EventType() string { return n.eventType }
func (n *timeoutFanoutNotifier) Notify(ctx context.Context, _ Transition) error {
	n.endpointTimeout = contextTimeout(ctx)
	return nil
}
func (n *timeoutFanoutNotifier) NotifyAll(ctx context.Context, _ Transition) ([]FanoutDeliveryResult, error) {
	n.allTimeout = contextTimeout(ctx)
	return nil, nil
}
func (n *timeoutFanoutNotifier) NotifyEndpoint(ctx context.Context, _ int64, _ Transition) error {
	n.endpointTimeout = contextTimeout(ctx)
	return nil
}

type timeoutNotifier struct {
	eventType string
	timeout   time.Duration
}

func (n *timeoutNotifier) Enabled() bool     { return true }
func (n *timeoutNotifier) EndpointID() int64 { return 1 }
func (n *timeoutNotifier) EventType() string { return n.eventType }
func (n *timeoutNotifier) Notify(ctx context.Context, _ Transition) error {
	n.timeout = contextTimeout(ctx)
	return nil
}

func contextTimeout(ctx context.Context) time.Duration {
	deadline, ok := ctx.Deadline()
	if !ok {
		return -1
	}
	return time.Until(deadline)
}

func requireContextTimeout(t *testing.T, got, want time.Duration) {
	t.Helper()
	if got < want-time.Second || got > want+time.Second {
		t.Fatalf("context timeout = %s, want approximately %s", got, want)
	}
}

func TestDispatchFanoutTransitionAllowsSlowWebhook(t *testing.T) {
	notifier := &timeoutFanoutNotifier{eventType: "status_transition_webhook"}
	dispatcher := testDispatcher(&runnerTestStore{}, notifier)
	dispatcher.dispatchFanoutTransition(context.Background(), 1, notifier, Transition{})
	requireContextTimeout(t, notifier.allTimeout, 35*time.Second)
}

func TestDispatchRetryAllowsSlowWebhook(t *testing.T) {
	store := &runnerTestStore{snapshots: map[int64]Snapshot{
		1: {Monitor: Monitor{ID: 1, Enabled: true, AnnouncedStatus: StatusDown}, LastResult: &Result{Status: StatusDown}},
	}}
	notifier := &timeoutFanoutNotifier{eventType: "status_transition_webhook"}
	dispatcher := testDispatcher(store, notifier)
	dispatcher.dispatchRetry(context.Background(), NotificationRetry{
		ID: 1, EndpointID: 9, EventType: notifier.eventType, MaxAttempts: 3,
		Transition: Transition{Monitor: Monitor{ID: 1}, Previous: StatusUp, Current: StatusDown},
	})
	requireContextTimeout(t, notifier.endpointTimeout, 35*time.Second)
}

func TestDispatchRetryKeepsStandardNotifierTimeout(t *testing.T) {
	store := &runnerTestStore{snapshots: map[int64]Snapshot{
		1: {Monitor: Monitor{ID: 1, Enabled: true, AnnouncedStatus: StatusDown}, LastResult: &Result{Status: StatusDown}},
	}}
	notifier := &timeoutNotifier{eventType: "status_transition"}
	dispatcher := testDispatcher(store, notifier)
	dispatcher.dispatchRetry(context.Background(), NotificationRetry{
		ID: 1, EndpointID: 1, EventType: notifier.eventType, MaxAttempts: 3,
		Transition: Transition{Monitor: Monitor{ID: 1}, Previous: StatusUp, Current: StatusDown},
	})
	requireContextTimeout(t, notifier.timeout, 5*time.Second)
}

func TestDispatchTailTimeoutLeavesTimeAfterFanout(t *testing.T) {
	ordinaryChannelsBudget := FanoutDeliveryTimeout + 4*5*time.Second
	if ordinaryChannelsBudget >= dispatchTailTimeout {
		t.Fatalf("dispatch tail timeout = %s, want more than %s", dispatchTailTimeout, ordinaryChannelsBudget)
	}
}
