package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"goup/internal/monitor"
)

type retryIntegrationNotifier struct {
	mu          sync.Mutex
	endpointID  int64
	fail        bool
	transitions []monitor.Transition
}

func (n *retryIntegrationNotifier) Enabled() bool     { return true }
func (n *retryIntegrationNotifier) EndpointID() int64 { return n.endpointID }
func (n *retryIntegrationNotifier) EventType() string { return "retry_integration" }

func (n *retryIntegrationNotifier) Notify(_ context.Context, transition monitor.Transition) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.transitions = append(n.transitions, transition)
	if n.fail {
		return errors.New("channel unavailable")
	}
	return nil
}

func (n *retryIntegrationNotifier) reset(fail bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.fail = fail
	n.transitions = nil
}

func (n *retryIntegrationNotifier) captured() []monitor.Transition {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]monitor.Transition(nil), n.transitions...)
}

func TestDroppedQueuedAlertRestoresAnnouncedBaseline(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	endpointID, err := st.EnsureSystemNotificationEndpoint(ctx, "retry-integration", "retry-integration", `{}`, true)
	if err != nil {
		t.Fatalf("create endpoint: %v", err)
	}
	notifier := &retryIntegrationNotifier{endpointID: endpointID, fail: true}
	dispatcher := monitor.NewDispatcher(nil, st, notifier)

	newMonitor := func(name string) int64 {
		t.Helper()
		id, err := st.CreateMonitor(ctx, CreateMonitorParams{
			Name: name, Kind: monitor.KindTCP, Target: "127.0.0.1:1",
			Interval: time.Minute, Timeout: time.Second, Enabled: true, NotifyOnRecovery: true,
		})
		if err != nil {
			t.Fatalf("create monitor %s: %v", name, err)
		}
		if err := st.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, CheckedAt: time.Now().UTC().Add(-time.Minute), Status: monitor.StatusUp}); err != nil {
			t.Fatalf("save baseline for %s: %v", name, err)
		}
		if err := st.SetMonitorAnnouncedStatus(ctx, id, monitor.StatusUp); err != nil {
			t.Fatalf("announce baseline for %s: %v", name, err)
		}
		return id
	}

	windowDown := newMonitor("window-still-down")
	windowUp := newMonitor("window-recovered")
	muteDown := newMonitor("mute-still-down")
	muteUp := newMonitor("mute-recovered")
	allIDs := []int64{windowDown, windowUp, muteDown, muteUp}
	for _, id := range allIDs {
		snapshot, err := st.GetMonitorSnapshot(ctx, id)
		if err != nil {
			t.Fatalf("load monitor %d: %v", id, err)
		}
		if !dispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: time.Now().UTC(), Status: monitor.StatusDown, Message: "down"}) {
			t.Fatalf("process initial down for monitor %d", id)
		}
	}

	now := time.Now().UTC()
	windowID, err := st.CreateMaintenanceWindow(ctx, monitor.MaintenanceWindow{
		Title: "retry drop", StartsAt: now.Add(-time.Minute), EndsAt: now.Add(time.Hour),
		Scope: monitor.MaintenanceScopeMonitors, MonitorIDs: []int64{windowDown, windowUp},
	})
	if err != nil {
		t.Fatalf("create maintenance window: %v", err)
	}
	until := now.Add(time.Hour)
	if _, err := st.SetMonitorsMutedUntil(ctx, []int64{muteDown, muteUp}, &until); err != nil {
		t.Fatalf("mute monitors: %v", err)
	}
	if _, err := st.db.ExecContext(ctx, `UPDATE notification_retries SET next_attempt_at = ? WHERE status = 'pending'`, now.Add(-time.Minute)); err != nil {
		t.Fatalf("make retries due: %v", err)
	}

	retryCtx, cancelRetries := context.WithCancel(ctx)
	retriesDone := make(chan struct{})
	go func() {
		dispatcher.RunRetries(retryCtx)
		close(retriesDone)
	}()
	defer func() {
		cancelRetries()
		<-retriesDone
	}()

	deadline := time.Now().Add(35 * time.Second)
	for {
		var dropped int
		if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM notification_retries WHERE status = 'superseded'`).Scan(&dropped); err != nil {
			t.Fatalf("count dropped retries: %v", err)
		}
		if dropped == len(allIDs) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d queued alerts were dropped", dropped, len(allIDs))
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancelRetries()
	<-retriesDone

	if err := st.DeleteMaintenanceWindow(ctx, windowID); err != nil {
		t.Fatalf("end maintenance window: %v", err)
	}
	if _, err := st.SetMonitorsMutedUntil(ctx, []int64{muteDown, muteUp}, nil); err != nil {
		t.Fatalf("end mute: %v", err)
	}
	notifier.reset(false)

	for _, item := range []struct {
		id     int64
		status monitor.Status
	}{
		{id: windowDown, status: monitor.StatusDown},
		{id: windowUp, status: monitor.StatusUp},
		{id: muteDown, status: monitor.StatusDown},
		{id: muteUp, status: monitor.StatusUp},
	} {
		snapshot, err := st.GetMonitorSnapshot(ctx, item.id)
		if err != nil {
			t.Fatalf("load monitor %d after suppression: %v", item.id, err)
		}
		dispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: item.id, CheckedAt: time.Now().UTC(), Status: item.status})
	}

	captured := notifier.captured()
	if len(captured) != 2 {
		t.Fatalf("notifications after suppression = %+v, want exactly one down summary for maintenance and one for mute", captured)
	}
	seen := map[int64]bool{}
	for _, transition := range captured {
		seen[transition.Monitor.ID] = true
		if transition.Current != monitor.StatusDown || !transition.CatchUp || transition.Previous != monitor.StatusUp {
			t.Errorf("unexpected catch-up: %+v", transition)
		}
	}
	if !seen[windowDown] || !seen[muteDown] || seen[windowUp] || seen[muteUp] {
		t.Fatalf("catch-up monitors = %v, want only %d and %d", seen, windowDown, muteDown)
	}
}

func TestCurrentAlertsRetryHourlyAfterAttemptLimit(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	endpointID, err := st.EnsureSystemNotificationEndpoint(ctx, "retry-integration", "retry-integration", `{}`, true)
	if err != nil {
		t.Fatalf("create endpoint: %v", err)
	}
	notifier := &retryIntegrationNotifier{endpointID: endpointID, fail: true}
	dispatcher := monitor.NewDispatcher(nil, st, notifier)
	dispatcher.SetLockNamespace(t.Name())

	monitorIDs := make([]int64, 0, 3)
	for _, name := range []string{"first", "second", "third"} {
		id, err := st.CreateMonitor(ctx, CreateMonitorParams{
			Name: name, Kind: monitor.KindTCP, Target: "127.0.0.1:1",
			Interval: time.Minute, Timeout: time.Second, Enabled: true, NotifyOnRecovery: true,
		})
		if err != nil {
			t.Fatalf("create monitor %s: %v", name, err)
		}
		monitorIDs = append(monitorIDs, id)
		if err := st.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, CheckedAt: time.Now().UTC().Add(-time.Minute), Status: monitor.StatusUp}); err != nil {
			t.Fatalf("save baseline for %s: %v", name, err)
		}
		if err := st.SetMonitorAnnouncedStatus(ctx, id, monitor.StatusUp); err != nil {
			t.Fatalf("announce baseline for %s: %v", name, err)
		}
		snapshot, err := st.GetMonitorSnapshot(ctx, id)
		if err != nil {
			t.Fatalf("load monitor %s: %v", name, err)
		}
		if !dispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: time.Now().UTC(), Status: monitor.StatusDown}) {
			t.Fatalf("process initial down for %s", name)
		}
	}
	if captured := notifier.captured(); len(captured) != 3 {
		t.Fatalf("initial delivery attempts = %d, want three", len(captured))
	}
	if _, err := st.db.ExecContext(ctx, `
UPDATE notification_retries
SET attempt_count = max_attempts - 1, next_attempt_at = ?
WHERE status = 'pending'`, time.Now().UTC().Add(-time.Minute)); err != nil {
		t.Fatalf("make retries exhausted and due: %v", err)
	}

	runUntil := func(query string) {
		retryCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			dispatcher.RunRetries(retryCtx)
			close(done)
		}()
		deadline := time.Now().Add(35 * time.Second)
		for {
			var count int
			if err := st.db.QueryRowContext(ctx, query).Scan(&count); err != nil {
				cancel()
				<-done
				t.Fatalf("count retry state: %v", err)
			}
			if count == 3 {
				break
			}
			if time.Now().After(deadline) {
				cancel()
				<-done
				t.Fatalf("retry state did not reach three rows")
			}
			time.Sleep(20 * time.Millisecond)
		}
		cancel()
		<-done
	}
	runUntil(`SELECT COUNT(*) FROM notification_retries WHERE attempt_count >= max_attempts`)

	var pending, abandoned int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM notification_retries WHERE status = 'pending'`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM notification_retries WHERE status = 'abandoned'`).Scan(&abandoned); err != nil {
		t.Fatal(err)
	}
	if pending != 3 || abandoned != 0 {
		t.Fatalf("after exhaustion pending=%d abandoned=%d, want 3/0", pending, abandoned)
	}
	var nextAttempt time.Time
	if err := st.db.QueryRowContext(ctx, `SELECT next_attempt_at FROM notification_retries WHERE status = 'pending' ORDER BY next_attempt_at ASC LIMIT 1`).Scan(&nextAttempt); err != nil {
		t.Fatal(err)
	}
	if wait := time.Until(nextAttempt); wait < 59*time.Minute || wait > 61*time.Minute {
		t.Fatalf("next retry in %s, want approximately one hour", wait)
	}

	deliveries, err := st.ListChannelDeliveries(ctx, time.Now().UTC().Add(time.Minute))
	if err != nil {
		t.Fatalf("list channel deliveries: %v", err)
	}
	failures := 0
	for _, delivery := range deliveries {
		if delivery.EndpointID == endpointID {
			failures = delivery.Failures
		}
	}
	if failures != 3 {
		t.Fatalf("channel-health failures = %d, want three", failures)
	}

	if err := st.EnqueueNotificationRetry(ctx, monitor.NotificationRetryParams{
		MonitorID: monitorIDs[0], EndpointID: endpointID, EventType: "retry_integration", MaxAttempts: 3,
		NextAttemptAt: time.Now().UTC().Add(-time.Minute),
		Transition:    monitor.Transition{Monitor: monitor.Monitor{ID: monitorIDs[0]}, Previous: monitor.StatusUp, Current: monitor.StatusDown},
	}); err != nil {
		t.Fatalf("enqueue old abandoned row: %v", err)
	}
	var abandonedID int64
	if err := st.db.QueryRowContext(ctx, `SELECT id FROM notification_retries ORDER BY id DESC LIMIT 1`).Scan(&abandonedID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `UPDATE notification_retries SET status = 'abandoned', attempt_count = max_attempts WHERE id = ?`, abandonedID); err != nil {
		t.Fatal(err)
	}
	due, err := st.ListDueNotificationRetries(ctx, time.Now().UTC().Add(2*time.Hour), 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, retry := range due {
		if retry.ID == abandonedID {
			t.Fatal("previously abandoned retry became due again")
		}
	}

	notifier.reset(false)
	if _, err := st.db.ExecContext(ctx, `UPDATE notification_retries SET next_attempt_at = ? WHERE status = 'pending'`, time.Now().UTC().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	runUntil(`SELECT COUNT(*) FROM notification_retries WHERE status = 'succeeded'`)
	if captured := notifier.captured(); len(captured) != 3 {
		t.Fatalf("deliveries after channel recovery = %d, want three", len(captured))
	}
}
