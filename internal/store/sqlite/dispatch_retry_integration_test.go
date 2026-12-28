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

type multiChannelRetryNotifier struct {
	*retryIntegrationNotifier
	eventType string
}

func (n *multiChannelRetryNotifier) EventType() string { return n.eventType }

func TestDroppedQueuedAlertPreservesDeliveryToAnotherChannel(t *testing.T) {
	for _, suppression := range []string{"mute", "maintenance", "pause"} {
		for _, recovered := range []bool{false, true} {
			name := suppression + "/still-down"
			if recovered {
				name = suppression + "/recovered"
			}
			t.Run(name, func(t *testing.T) {
				ctx := context.Background()
				st, err := Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
				if err != nil {
					t.Fatalf("open store: %v", err)
				}
				t.Cleanup(func() { st.Close() })

				matrixEndpoint, err := st.EnsureSystemNotificationEndpoint(ctx, "matrix", "multi-channel-matrix", `{}`, true)
				if err != nil {
					t.Fatalf("create matrix endpoint: %v", err)
				}
				emailEndpoint, err := st.EnsureSystemNotificationEndpoint(ctx, "email", "multi-channel-email", `{}`, true)
				if err != nil {
					t.Fatalf("create email endpoint: %v", err)
				}
				matrix := &multiChannelRetryNotifier{
					retryIntegrationNotifier: &retryIntegrationNotifier{endpointID: matrixEndpoint},
					eventType:                "status_transition",
				}
				email := &multiChannelRetryNotifier{
					retryIntegrationNotifier: &retryIntegrationNotifier{endpointID: emailEndpoint, fail: true},
					eventType:                "status_transition_email",
				}
				dispatcher := monitor.NewDispatcher(nil, st, matrix, email)
				dispatcher.SetLockNamespace(t.Name())

				id, err := st.CreateMonitor(ctx, CreateMonitorParams{
					Name: "multi-channel", Kind: monitor.KindTCP, Target: "127.0.0.1:1",
					Interval: time.Minute, Timeout: time.Second, Enabled: true, NotifyOnRecovery: true,
				})
				if err != nil {
					t.Fatalf("create monitor: %v", err)
				}
				started := time.Now().UTC()
				if err := st.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, CheckedAt: started.Add(-time.Minute), Status: monitor.StatusUp}); err != nil {
					t.Fatalf("save baseline: %v", err)
				}
				if err := st.SetMonitorAnnouncedStatus(ctx, id, monitor.StatusUp); err != nil {
					t.Fatalf("announce baseline: %v", err)
				}
				snapshot, err := st.GetMonitorSnapshot(ctx, id)
				if err != nil {
					t.Fatalf("load baseline: %v", err)
				}
				if !dispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started, Status: monitor.StatusDown}) {
					t.Fatal("process initial down")
				}
				if captured := matrix.captured(); len(captured) != 1 || captured[0].Current != monitor.StatusDown {
					t.Fatalf("initial matrix deliveries = %+v, want one down", captured)
				}
				if captured := email.captured(); len(captured) != 1 {
					t.Fatalf("initial email attempts = %d, want one", len(captured))
				}

				now := time.Now().UTC()
				var windowID int64
				switch suppression {
				case "mute":
					until := now.Add(time.Hour)
					if _, err := st.SetMonitorsMutedUntil(ctx, []int64{id}, &until); err != nil {
						t.Fatalf("mute monitor: %v", err)
					}
				case "maintenance":
					windowID, err = st.CreateMaintenanceWindow(ctx, monitor.MaintenanceWindow{
						Title: "multi-channel retry", StartsAt: now.Add(-time.Minute), EndsAt: now.Add(time.Hour),
						Scope: monitor.MaintenanceScopeMonitors, MonitorIDs: []int64{id},
					})
					if err != nil {
						t.Fatalf("create maintenance window: %v", err)
					}
				case "pause":
					if err := st.SetMonitorEnabled(ctx, id, false); err != nil {
						t.Fatalf("pause monitor: %v", err)
					}
				}
				if _, err := st.db.ExecContext(ctx, `UPDATE notification_retries SET next_attempt_at = ? WHERE status = 'pending'`, now.Add(-time.Minute)); err != nil {
					t.Fatalf("make retry due: %v", err)
				}
				runMultiChannelRetryUntilDropped(t, ctx, st, dispatcher)

				if recovered && suppression != "pause" {
					snapshot, err = st.GetMonitorSnapshot(ctx, id)
					if err != nil {
						t.Fatalf("load suppressed recovery: %v", err)
					}
					if !dispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started.Add(time.Minute), Status: monitor.StatusUp}) {
						t.Fatal("process recovery during suppression")
					}
				}

				switch suppression {
				case "mute":
					if _, err := st.SetMonitorsMutedUntil(ctx, []int64{id}, nil); err != nil {
						t.Fatalf("unmute monitor: %v", err)
					}
				case "maintenance":
					if err := st.DeleteMaintenanceWindow(ctx, windowID); err != nil {
						t.Fatalf("end maintenance window: %v", err)
					}
				case "pause":
					if err := st.SetMonitorEnabled(ctx, id, true); err != nil {
						t.Fatalf("resume monitor: %v", err)
					}
				}

				finalStatus := monitor.StatusDown
				if recovered {
					finalStatus = monitor.StatusUp
				}
				for attempt := 2; attempt <= 3; attempt++ {
					snapshot, err = st.GetMonitorSnapshot(ctx, id)
					if err != nil {
						t.Fatalf("load final result: %v", err)
					}
					if !dispatcher.ProcessResult(ctx, snapshot, monitor.Result{
						MonitorID: id, CheckedAt: started.Add(time.Duration(attempt) * time.Minute), Status: finalStatus,
					}) {
						t.Fatal("process final result")
					}
				}

				want := 1
				if recovered {
					want = 2
				}
				captured := matrix.captured()
				if len(captured) != want {
					t.Fatalf("matrix deliveries = %+v, want %d (initial down and no duplicate outage/recovery)", captured, want)
				}
				if recovered {
					if captured[1].Previous != monitor.StatusDown || captured[1].Current != monitor.StatusUp {
						t.Fatalf("recovery delivery = %+v, want down to up", captured[1])
					}
					if suppression != "pause" && !captured[1].CatchUp {
						t.Fatalf("recovery after %s was not a catch-up: %+v", suppression, captured[1])
					}
				}
			})
		}
	}
}

func runMultiChannelRetryUntilDropped(t *testing.T, ctx context.Context, st *Store, dispatcher *monitor.Dispatcher) {
	t.Helper()
	retryCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		dispatcher.RunRetries(retryCtx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()

	deadline := time.Now().Add(10 * time.Second)
	for {
		var status string
		if err := st.db.QueryRowContext(ctx, `SELECT status FROM notification_retries ORDER BY id DESC LIMIT 1`).Scan(&status); err != nil {
			t.Fatalf("load retry status: %v", err)
		}
		if status == "superseded" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("retry status = %q, want superseded", status)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
