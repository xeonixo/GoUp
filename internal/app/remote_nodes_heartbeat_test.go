package app

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"goup/internal/config"
	"goup/internal/monitor"
	"goup/internal/notify"
	store "goup/internal/store/sqlite"
)

type heartbeatTestEnv struct {
	app      *App
	cp       *store.ControlPlaneStore
	appStore *store.Store
	tenantID int64
	node     store.RemoteNode
}

func newHeartbeatTestEnv(t *testing.T) *heartbeatTestEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	cp, err := store.OpenControlPlane(ctx, filepath.Join(dir, "controlplane.db"))
	if err != nil {
		t.Fatalf("open control plane: %v", err)
	}
	t.Cleanup(func() { _ = cp.Close() })
	tenant, err := cp.CreateTenant(ctx, "acme", "Acme", filepath.Join(dir, "acme.db"))
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	appStore, err := store.Open(ctx, filepath.Join(dir, "acme.db"))
	if err != nil {
		t.Fatalf("open tenant store: %v", err)
	}
	t.Cleanup(func() { _ = appStore.Close() })
	node, _, err := cp.CreateRemoteNode(ctx, tenant.ID, "edge", 120)
	if err != nil {
		t.Fatalf("create remote node: %v", err)
	}
	tenantStores := store.NewTenantStoreManager(cp, tenant, appStore)
	app := &App{
		logger:       slog.New(slog.NewTextHandler(os.Stdout, nil)),
		config:       config.Config{BaseURL: "http://127.0.0.1:8080"},
		controlStore: cp,
		tenantStores: tenantStores,
		remoteNodeUp: make(map[string]bool),
	}
	return &heartbeatTestEnv{
		app:      app,
		cp:       cp,
		appStore: appStore,
		tenantID: tenant.ID,
		node:     node,
	}
}

func (e *heartbeatTestEnv) createAssignedMonitor(t *testing.T, name string, interval time.Duration) int64 {
	t.Helper()
	ctx := context.Background()
	monitorID, err := e.appStore.CreateMonitor(ctx, store.CreateMonitorParams{
		Name:         name,
		ExecutorKind: "remote",
		ExecutorRef:  e.node.NodeID,
		Kind:         monitor.KindHTTPS,
		Target:       "https://example.com",
		Interval:     interval,
		Timeout:      5 * time.Second,
		Enabled:      true,
		TLSMode:      monitor.TLSModeTLS,
	})
	if err != nil {
		t.Fatalf("create monitor: %v", err)
	}
	return monitorID
}

func (e *heartbeatTestEnv) eventsOfType(t *testing.T, eventType string) []store.RemoteNodeEvent {
	t.Helper()
	events, err := e.cp.ListRecentRemoteNodeEventsByTenant(context.Background(), e.tenantID, 100)
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	var out []store.RemoteNodeEvent
	for _, event := range events {
		if event.EventType == eventType {
			out = append(out, event)
		}
	}
	return out
}

func (e *heartbeatTestEnv) lastResultStatus(t *testing.T, monitorID int64) monitor.Status {
	t.Helper()
	snapshots, err := e.appStore.ListMonitorSnapshotsByIDs(context.Background(), []int64{monitorID})
	if err != nil || len(snapshots) != 1 {
		t.Fatalf("load snapshot: snapshots=%d err=%v", len(snapshots), err)
	}
	if snapshots[0].LastResult == nil {
		t.Fatalf("monitor %d has no last result", monitorID)
	}
	return snapshots[0].LastResult.Status
}

// A node that was already offline before a restart must not re-fire offline
// alerts on the first sweep; the first sweep only seeds state.
func TestHeartbeatWatchSeedsFirstSweepWithoutTransitions(t *testing.T) {
	env := newHeartbeatTestEnv(t)
	ctx := context.Background()
	now := time.Now().UTC()

	monitorID := env.createAssignedMonitor(t, "web", time.Minute)
	if err := env.appStore.SaveMonitorResult(ctx, monitor.Result{
		MonitorID: monitorID, CheckedAt: now.Add(-time.Minute), Status: monitor.StatusUp, Message: "ok",
	}); err != nil {
		t.Fatalf("save result: %v", err)
	}
	// Node offline since before the "restart".
	if err := env.cp.TouchRemoteNodeLastSeen(ctx, env.node.ID, now.Add(-10*time.Minute)); err != nil {
		t.Fatalf("touch last seen: %v", err)
	}

	env.app.checkRemoteNodesHeartbeat(ctx)
	if len(env.eventsOfType(t, "status_offline")) != 0 {
		t.Fatal("first sweep must not record offline events")
	}
	if up, ok := env.app.remoteNodeUp[env.node.NodeID]; !ok || up {
		t.Fatalf("first sweep must seed offline state, got %v", env.app.remoteNodeUp)
	}
	if got := env.lastResultStatus(t, monitorID); got != monitor.StatusUp {
		t.Fatalf("first sweep must not mark monitors unknown, got %q", got)
	}

	// Steady offline state stays silent.
	env.app.checkRemoteNodesHeartbeat(ctx)
	if len(env.eventsOfType(t, "status_offline")) != 0 {
		t.Fatal("steady offline state must stay silent after seeding")
	}

	// Recovery fires a normal online transition.
	if err := env.cp.TouchRemoteNodeLastSeen(ctx, env.node.ID, now); err != nil {
		t.Fatalf("touch last seen: %v", err)
	}
	env.app.checkRemoteNodesHeartbeat(ctx)
	if len(env.eventsOfType(t, "status_online")) != 1 {
		t.Fatalf("expected one status_online event after recovery, got %d", len(env.eventsOfType(t, "status_online")))
	}
	if up := env.app.remoteNodeUp[env.node.NodeID]; !up {
		t.Fatal("node state must be online after recovery")
	}
}

func TestHeartbeatWatchPrunesDeletedNodesFromUpMap(t *testing.T) {
	env := newHeartbeatTestEnv(t)
	ctx := context.Background()
	if err := env.cp.TouchRemoteNodeLastSeen(ctx, env.node.ID, time.Now().UTC()); err != nil {
		t.Fatalf("touch last seen: %v", err)
	}
	env.app.remoteNodeUp["rn_deleted_long_ago"] = true

	env.app.checkRemoteNodesHeartbeat(ctx)
	if _, ok := env.app.remoteNodeUp["rn_deleted_long_ago"]; ok {
		t.Fatal("state of deleted nodes must be pruned from the up map")
	}
	if _, ok := env.app.remoteNodeUp[env.node.NodeID]; !ok {
		t.Fatal("state of existing nodes must be kept")
	}
}

// A reachable node whose monitors stopped receiving results must surface as
// unknown, with hysteresis so a steady state does not re-fire every sweep.
func TestHeartbeatWatchMarksStaleMonitorsOfOnlineNode(t *testing.T) {
	env := newHeartbeatTestEnv(t)
	ctx := context.Background()
	now := time.Now().UTC()

	if err := env.cp.TouchRemoteNodeLastSeen(ctx, env.node.ID, now); err != nil {
		t.Fatalf("touch last seen: %v", err)
	}
	staleID := env.createAssignedMonitor(t, "stale", time.Minute)          // window: 5 min
	freshID := env.createAssignedMonitor(t, "fresh", time.Minute)          // window: 5 min
	slowID := env.createAssignedMonitor(t, "slow-interval", 2*time.Minute) // window: 10 min
	for _, item := range []struct {
		id  int64
		age time.Duration
	}{
		{staleID, 10 * time.Minute}, // older than 5 min -> stale
		{freshID, time.Minute},      // fresh -> keep
		{slowID, 6 * time.Minute},   // within 10 min window -> keep
	} {
		if err := env.appStore.SaveMonitorResult(ctx, monitor.Result{
			MonitorID: item.id, CheckedAt: now.Add(-item.age), Status: monitor.StatusUp, Message: "ok",
		}); err != nil {
			t.Fatalf("save result: %v", err)
		}
	}

	env.app.checkRemoteNodesHeartbeat(ctx) // seeds
	if got := env.lastResultStatus(t, staleID); got != monitor.StatusUp {
		t.Fatalf("seed sweep must not mark monitors, got %q", got)
	}

	env.app.checkRemoteNodesHeartbeat(ctx) // marks
	if got := env.lastResultStatus(t, staleID); got != monitor.StatusUnknown {
		t.Fatalf("stale monitor must be unknown, got %q", got)
	}
	if got := env.lastResultStatus(t, freshID); got != monitor.StatusUp {
		t.Fatalf("fresh monitor must stay up, got %q", got)
	}
	if got := env.lastResultStatus(t, slowID); got != monitor.StatusUp {
		t.Fatalf("monitor within its 5x interval window must stay up, got %q", got)
	}
	if events := env.eventsOfType(t, "monitor_stale"); len(events) != 1 {
		t.Fatalf("expected one monitor_stale event, got %d", len(events))
	}
	if events := env.eventsOfType(t, "status_offline"); len(events) != 0 {
		t.Fatal("an online node must not produce offline events")
	}

	// Hysteresis: another sweep must not re-mark or re-announce.
	env.app.checkRemoteNodesHeartbeat(ctx)
	if events := env.eventsOfType(t, "monitor_stale"); len(events) != 1 {
		t.Fatalf("monitor_stale event must not repeat, got %d", len(events))
	}
	results, err := env.appStore.ListMonitorResults(ctx, staleID, 10)
	if err != nil || len(results) != 2 {
		t.Fatalf("expected exactly 2 results for stale monitor, got %d (err %v)", len(results), err)
	}
}

// Once the node delivers fresh results again, a monitor that went unknown can
// recover and go stale again (state transition, not a one-way latch).
func TestHeartbeatWatchStaleMarkerRecovers(t *testing.T) {
	env := newHeartbeatTestEnv(t)
	ctx := context.Background()
	now := time.Now().UTC()

	if err := env.cp.TouchRemoteNodeLastSeen(ctx, env.node.ID, now); err != nil {
		t.Fatalf("touch last seen: %v", err)
	}
	monitorID := env.createAssignedMonitor(t, "web", time.Minute)
	if err := env.appStore.SaveMonitorResult(ctx, monitor.Result{
		MonitorID: monitorID, CheckedAt: now.Add(-10 * time.Minute), Status: monitor.StatusUp, Message: "ok",
	}); err != nil {
		t.Fatalf("save result: %v", err)
	}

	env.app.checkRemoteNodesHeartbeat(ctx) // seed
	env.app.checkRemoteNodesHeartbeat(ctx) // mark stale
	if got := env.lastResultStatus(t, monitorID); got != monitor.StatusUnknown {
		t.Fatalf("stale monitor must be unknown, got %q", got)
	}

	// The node reports again. Note: the recovery result must be newer than the
	// unknown marker — the store keeps the latest result monotonic, which is
	// exactly why back-dated agent results cannot recover a stale monitor.
	recovered := time.Now().UTC().Add(2 * time.Second)
	if err := env.appStore.SaveMonitorResult(ctx, monitor.Result{
		MonitorID: monitorID, CheckedAt: recovered, Status: monitor.StatusUp, Message: "ok",
	}); err != nil {
		t.Fatalf("save result: %v", err)
	}
	env.app.checkRemoteNodesHeartbeat(ctx)
	if got := env.lastResultStatus(t, monitorID); got != monitor.StatusUp {
		t.Fatalf("recovered monitor must be up, got %q", got)
	}
}

func TestHeartbeatMonitorMarkingSkipsDispatcherBuildFailure(t *testing.T) {
	env := newHeartbeatTestEnv(t)
	ctx := context.Background()
	monitorID := env.createAssignedMonitor(t, "web", time.Minute)
	previousAt := time.Now().UTC().Add(-10 * time.Minute)
	if err := env.appStore.SaveMonitorResult(ctx, monitor.Result{
		MonitorID: monitorID, CheckedAt: previousAt, Status: monitor.StatusUp, Message: "ok",
	}); err != nil {
		t.Fatal(err)
	}
	original := remoteNodeMonitorNotifierBuilder
	remoteNodeMonitorNotifierBuilder = func(context.Context, *store.ControlPlaneStore, *store.Store, notify.Options) ([]monitor.Notifier, error) {
		return nil, errors.New("forced notifier construction failure")
	}
	t.Cleanup(func() { remoteNodeMonitorNotifierBuilder = original })

	env.app.markRemoteNodeMonitorsUnknown(ctx, env.appStore, env.node, time.Now().UTC())
	if got := env.lastResultStatus(t, monitorID); got != monitor.StatusUp {
		t.Fatalf("monitor status = %s after dispatcher construction failure, want unchanged up", got)
	}
	results, err := env.appStore.ListMonitorResults(ctx, monitorID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 {
		t.Fatalf("result rows = %d after dispatcher construction failure, want the original row only", len(results))
	}
}
