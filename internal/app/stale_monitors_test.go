package app

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"goup/internal/monitor"
	"goup/internal/notify"
	store "goup/internal/store/sqlite"
)

type staleAlertSpy struct {
	mu          sync.Mutex
	transitions []monitor.Transition
}

func (s *staleAlertSpy) Enabled() bool     { return true }
func (s *staleAlertSpy) EndpointID() int64 { return 7 }
func (s *staleAlertSpy) EventType() string { return "status_transition" }
func (s *staleAlertSpy) Notify(_ context.Context, transition monitor.Transition) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.transitions = append(s.transitions, transition)
	return nil
}

func (s *staleAlertSpy) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.transitions)
}

func useStaleAlertSpy(t *testing.T) *staleAlertSpy {
	t.Helper()
	spy := &staleAlertSpy{}
	original := staleMonitorNotifierBuilder
	staleMonitorNotifierBuilder = func(context.Context, *store.ControlPlaneStore, *store.Store, notify.Options) ([]monitor.Notifier, error) {
		return []monitor.Notifier{spy}, nil
	}
	t.Cleanup(func() { staleMonitorNotifierBuilder = original })
	return spy
}

func (e *heartbeatTestEnv) seedResult(t *testing.T, monitorID int64, checkedAt time.Time, status monitor.Status) {
	t.Helper()
	if err := e.appStore.SaveMonitorResult(context.Background(), monitor.Result{
		MonitorID: monitorID, CheckedAt: checkedAt, Status: status, Message: "ok",
	}); err != nil {
		t.Fatalf("save result: %v", err)
	}
}

// A monitor whose results stopped stays green otherwise: a node that died with
// the server, a hung worker, a broken dispatcher. The safety net must notice
// without using the runner or the dispatcher, for local monitors too.
func TestStaleMonitorWatchMarksGreenMonitorsUnknown(t *testing.T) {
	env := newHeartbeatTestEnv(t)
	ctx := context.Background()
	now := time.Now().UTC()
	spy := useStaleAlertSpy(t)

	remoteID := env.createAssignedMonitor(t, "remote-web", time.Minute)
	localID, err := env.appStore.CreateMonitor(ctx, store.CreateMonitorParams{
		Name: "local-web", Kind: monitor.KindHTTPS, Target: "https://example.com",
		Interval: time.Minute, Timeout: 5 * time.Second, Enabled: true, TLSMode: monitor.TLSModeTLS,
	})
	if err != nil {
		t.Fatalf("create local monitor: %v", err)
	}
	freshID := env.createAssignedMonitor(t, "fresh", time.Minute)
	disabledID := env.createAssignedMonitor(t, "paused", time.Minute)
	if err := env.appStore.SetMonitorEnabled(ctx, disabledID, false); err != nil {
		t.Fatalf("disable monitor: %v", err)
	}
	now = now.Add(20 * time.Minute)
	env.seedResult(t, remoteID, now.Add(-20*time.Minute), monitor.StatusUp)
	env.seedResult(t, localID, now.Add(-20*time.Minute), monitor.StatusUp)
	env.seedResult(t, freshID, now.Add(-30*time.Second), monitor.StatusUp)
	env.seedResult(t, disabledID, now.Add(-20*time.Minute), monitor.StatusUp)

	// The startup grace keeps a restart from alarming everything at once.
	env.app.staleWatchStartedAt = now.Add(-time.Minute)
	env.app.checkStaleMonitors(ctx, now)
	if got := env.lastResultStatus(t, remoteID); got != monitor.StatusUp {
		t.Fatalf("startup grace marked a monitor: %q", got)
	}

	env.app.staleWatchStartedAt = now.Add(-time.Hour)
	env.app.checkStaleMonitors(ctx, now)
	if got := env.lastResultStatus(t, remoteID); got != monitor.StatusUnknown {
		t.Fatalf("remote monitor without fresh results = %q, want unknown", got)
	}
	if got := env.lastResultStatus(t, localID); got != monitor.StatusUnknown {
		t.Fatalf("local monitor without fresh results = %q, want unknown (no runner involved)", got)
	}
	if got := env.lastResultStatus(t, freshID); got != monitor.StatusUp {
		t.Fatalf("fresh monitor = %q, want up", got)
	}
	if got := env.lastResultStatus(t, disabledID); got != monitor.StatusUp {
		t.Fatalf("paused monitor = %q, want untouched", got)
	}
	if spy.count() != 2 {
		t.Fatalf("admin warnings = %d, want one per stale monitor (2)", spy.count())
	}

	// Steady state: no new result row and no second warning, also long after
	// the marker itself became older than the staleness window. The healthy
	// monitor keeps delivering in the meantime.
	env.app.checkStaleMonitors(ctx, now.Add(time.Minute))
	env.seedResult(t, freshID, now.Add(9*time.Minute), monitor.StatusUp)
	env.app.checkStaleMonitors(ctx, now.Add(10*time.Minute))
	if spy.count() != 2 {
		t.Fatalf("admin warnings repeated: %d", spy.count())
	}
	results, err := env.appStore.ListMonitorResults(ctx, remoteID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("result rows for the stale monitor = %d, want 2 (original + marker)", len(results))
	}
}

func TestStaleMonitorWatchResumedMonitorGetsFreshWindow(t *testing.T) {
	env := newHeartbeatTestEnv(t)
	ctx := context.Background()
	spy := useStaleAlertSpy(t)
	monitorID := env.createAssignedMonitor(t, "resumed", 10*time.Minute)
	if err := env.appStore.SetMonitorEnabled(ctx, monitorID, false); err != nil {
		t.Fatal(err)
	}
	if err := env.appStore.SetMonitorEnabled(ctx, monitorID, true); err != nil {
		t.Fatal(err)
	}
	resumedAt := time.Now().UTC()
	env.seedResult(t, monitorID, resumedAt.Add(-time.Hour), monitor.StatusUp)
	env.app.staleWatchStartedAt = resumedAt.Add(-time.Hour)

	env.app.checkStaleMonitors(ctx, resumedAt.Add(time.Minute))
	if got := env.lastResultStatus(t, monitorID); got != monitor.StatusUp {
		t.Fatalf("resumed monitor = %q, want up during its fresh window", got)
	}

	env.app.checkStaleMonitors(ctx, resumedAt.Add(51*time.Minute))
	if got := env.lastResultStatus(t, monitorID); got != monitor.StatusUnknown {
		t.Fatalf("monitor without checks after its window = %q, want unknown", got)
	}
	if got := spy.count(); got != 1 {
		t.Fatalf("admin warnings = %d, want 1", got)
	}
}

func TestStaleMonitorWatchStartupWindowStartsAtWatchStart(t *testing.T) {
	env := newHeartbeatTestEnv(t)
	ctx := context.Background()
	useStaleAlertSpy(t)
	monitorID := env.createAssignedMonitor(t, "restart", time.Minute)
	startedAt := time.Now().UTC()
	env.seedResult(t, monitorID, startedAt.Add(-time.Hour), monitor.StatusUp)
	env.app.staleWatchStartedAt = startedAt

	env.app.checkStaleMonitors(ctx, startedAt.Add(3*time.Minute))
	if got := env.lastResultStatus(t, monitorID); got != monitor.StatusUp {
		t.Fatalf("monitor during startup window = %q, want up", got)
	}

	env.app.checkStaleMonitors(ctx, startedAt.Add(6*time.Minute))
	if got := env.lastResultStatus(t, monitorID); got != monitor.StatusUnknown {
		t.Fatalf("monitor still without checks = %q, want unknown", got)
	}
}

// A node clock ahead of the server stamps results into the future; the monitor
// must still become unknown once it stops delivering, instead of staying green
// until real time catches up.
func TestStaleMonitorWatchMarksFutureDatedResultStale(t *testing.T) {
	env := newHeartbeatTestEnv(t)
	ctx := context.Background()
	now := time.Now().UTC()
	useStaleAlertSpy(t)
	monitorID := env.createAssignedMonitor(t, "future-clock", time.Minute)
	env.seedResult(t, monitorID, now.Add(5*time.Minute), monitor.StatusUp)

	env.app.staleWatchStartedAt = now.Add(-time.Hour)
	env.app.checkStaleMonitors(ctx, now)
	// Five minutes of skew is inside the accepted window, so this is not stale yet.
	if got := env.lastResultStatus(t, monitorID); got != monitor.StatusUp {
		t.Fatalf("future-dated fresh result = %q, want up", got)
	}

	later := now.Add(20 * time.Minute)
	env.app.checkStaleMonitors(ctx, later)
	if got := env.lastResultStatus(t, monitorID); got != monitor.StatusUnknown {
		t.Fatalf("monitor with a future-dated result = %q, want unknown once the window passed", got)
	}
}

func reactivateTenantForStaleTest(t *testing.T, env *heartbeatTestEnv) time.Time {
	t.Helper()
	ctx := context.Background()
	tenant, err := env.cp.GetTenantByID(ctx, env.tenantID)
	if err != nil {
		t.Fatalf("load tenant: %v", err)
	}
	if err := env.cp.DeactivateTenant(ctx, env.tenantID); err != nil {
		t.Fatalf("deactivate tenant: %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	if _, err := env.cp.UpdateTenant(ctx, env.tenantID, tenant.Name, tenant.DBPath, true); err != nil {
		t.Fatalf("reactivate tenant: %v", err)
	}
	return time.Now().UTC()
}

func staleWindowMidpoint(t *testing.T, earlier, later time.Time, interval time.Duration) time.Time {
	t.Helper()
	window := remoteNodeMonitorStalenessWindow(monitor.Monitor{Interval: interval})
	early := earlier.Add(window)
	late := later.Add(window)
	if !late.After(early) {
		t.Fatalf("timestamps do not leave a distinct staleness window: earlier=%s later=%s", earlier, later)
	}
	return early.Add(late.Sub(early) / 2)
}

func TestStaleMonitorWatchReactivatedTenantGetsFreshWindow(t *testing.T) {
	env := newHeartbeatTestEnv(t)
	ctx := context.Background()
	useStaleAlertSpy(t)
	monitorID := env.createAssignedMonitor(t, "reactivated", time.Minute)
	env.seedResult(t, monitorID, time.Now().UTC().Add(-time.Hour), monitor.StatusUp)
	snapshot, err := env.appStore.GetMonitorSnapshot(ctx, monitorID)
	if err != nil {
		t.Fatalf("load monitor: %v", err)
	}
	env.app.staleWatchStartedAt = snapshot.Monitor.UpdatedAt.Add(-time.Hour)
	reactivatedAt := reactivateTenantForStaleTest(t, env)
	now := staleWindowMidpoint(t, snapshot.Monitor.UpdatedAt, reactivatedAt, time.Minute)

	env.app.checkStaleMonitors(ctx, now)
	if got := env.lastResultStatus(t, monitorID); got != monitor.StatusUp {
		t.Fatalf("monitor after tenant reactivation = %q, want up during its fresh window", got)
	}
	env.app.checkStaleMonitors(ctx, reactivatedAt.Add(6*time.Minute))
	if got := env.lastResultStatus(t, monitorID); got != monitor.StatusUnknown {
		t.Fatalf("monitor after reactivation grace = %q, want unknown", got)
	}
}

func TestRemoteNodeMonitorStalenessWindowRetryBudget(t *testing.T) {
	const maxDuration = time.Duration(1<<63 - 1)
	for _, tc := range []struct {
		name string
		item monitor.Monitor
		want time.Duration
	}{
		{
			name: "retries",
			item: monitor.Monitor{Interval: time.Minute, Timeout: 5 * time.Second, RetryCount: 5, RetryInterval: time.Minute},
			want: 16*time.Minute + 24*time.Second,
		},
		{
			name: "heartbeat",
			item: monitor.Monitor{Kind: monitor.KindHeartbeat, Interval: time.Minute, Timeout: 5 * time.Second, RetryCount: 5, RetryInterval: time.Minute},
			want: 5 * time.Minute,
		},
		{
			name: "saturates",
			item: monitor.Monitor{Interval: time.Minute, Timeout: 5 * time.Second, RetryCount: 5, RetryInterval: maxDuration},
			want: maxDuration,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := remoteNodeMonitorStalenessWindow(tc.item); got != tc.want {
				t.Fatalf("window = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestStaleMonitorWatchDoesNotOvertakeRetryResult(t *testing.T) {
	env := newHeartbeatTestEnv(t)
	env.app.logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()
	admin := useStaleAlertSpy(t)
	const retryCount = 5
	monitorID, err := env.appStore.CreateMonitor(ctx, store.CreateMonitorParams{
		Name: "web", Kind: monitor.KindHTTPS, Target: "https://example.com",
		Interval: time.Minute, Timeout: 5 * time.Second, Enabled: true, TLSMode: monitor.TLSModeTLS,
		RetryCount: retryCount, RetryInterval: time.Minute, ConfirmAfter: 2,
	})
	if err != nil {
		t.Fatal(err)
	}

	base := time.Now().UTC().Add(-6 * time.Hour).Truncate(time.Minute)
	tenant, err := env.cp.GetTenantByID(ctx, env.tenantID)
	if err != nil {
		t.Fatal(err)
	}
	old := base.Add(-time.Hour)
	for path, query := range map[string]string{
		tenant.DBPath: `UPDATE monitors SET updated_at=?`,
		filepath.Join(filepath.Dir(tenant.DBPath), "controlplane.db"): `UPDATE tenants SET updated_at=?`,
	} {
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(query, old); err != nil {
			db.Close()
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
	env.app.staleWatchStartedAt = old
	users := &staleAlertSpy{}
	dispatcher := monitor.NewDispatcher(env.app.logger, env.appStore, users)
	env.seedResult(t, monitorID, base, monitor.StatusUp)
	if err := env.appStore.RecordMonitorState(ctx, monitorID, monitor.StatusUp, "ok", base); err != nil {
		t.Fatal(err)
	}

	runDuration := retryCount*time.Minute + time.Second
	slot := base.Add(time.Minute)
	for now := base; now.Before(base.Add(4 * time.Hour)); now = now.Add(time.Second) {
		if now.Second() == 30 {
			env.app.checkStaleMonitors(ctx, now)
		}
		if now.Equal(slot.Add(runDuration)) {
			snapshot, err := env.appStore.GetMonitorSnapshot(ctx, monitorID)
			if err != nil {
				t.Fatal(err)
			}
			dispatcher.ProcessResult(ctx, snapshot, monitor.Result{
				MonitorID: monitorID, CheckedAt: slot, Status: monitor.StatusDown, Message: "refused",
			})
			for !slot.After(now) {
				slot = slot.Add(time.Minute)
			}
		}
	}

	if got := users.count(); got != 1 {
		t.Errorf("DOWN alerts = %d, want 1", got)
	}
	if got := admin.count(); got != 0 {
		t.Errorf("false stale warnings = %d, want 0", got)
	}
}

func TestStaleMonitorWatchMarksRetriedMonitorUnknownWhenChecksStop(t *testing.T) {
	env := newHeartbeatTestEnv(t)
	ctx := context.Background()
	spy := useStaleAlertSpy(t)
	monitorID, err := env.appStore.CreateMonitor(ctx, store.CreateMonitorParams{
		Name: "retried", Kind: monitor.KindHTTPS, Target: "https://example.com",
		Interval: time.Minute, Timeout: 5 * time.Second, Enabled: true, TLSMode: monitor.TLSModeTLS,
		RetryCount: 5, RetryInterval: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	env.seedResult(t, monitorID, now, monitor.StatusUp)
	snapshot, err := env.appStore.GetMonitorSnapshot(ctx, monitorID)
	if err != nil {
		t.Fatal(err)
	}
	env.app.staleWatchStartedAt = now.Add(-time.Hour)
	env.app.checkStaleMonitors(ctx, now.Add(remoteNodeMonitorStalenessWindow(snapshot.Monitor)+time.Minute))
	if got := env.lastResultStatus(t, monitorID); got != monitor.StatusUnknown {
		t.Fatalf("monitor that stopped being checked = %q, want unknown", got)
	}
	if got := spy.count(); got != 1 {
		t.Fatalf("admin warnings = %d, want 1", got)
	}
}
