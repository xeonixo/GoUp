package app

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	monitorrunner "goup/internal/monitor"
	"goup/internal/notify"
	store "goup/internal/store/sqlite"
)

var remoteNodeMonitorNotifierBuilder = notify.Build

func (a *App) runRemoteNodeHeartbeatWatch(ctx context.Context) {
	a.checkRemoteNodesHeartbeat(ctx)
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.checkRemoteNodesHeartbeat(ctx)
		}
	}
}

func (a *App) checkRemoteNodesHeartbeat(ctx context.Context) {
	nodes, err := a.controlStore.ListAllEnabledRemoteNodes(ctx)
	if err != nil {
		a.logger.Warn("list remote nodes for heartbeat watch failed", "error", err)
		return
	}
	// A deactivated tenant serves no remote nodes: its store is closed to them,
	// so watching them would only log errors every sweep.
	tenants, err := a.controlStore.GetAllTenants(ctx)
	if err != nil {
		a.logger.Warn("list tenants for remote node heartbeat watch failed", "error", err)
		return
	}
	activeTenants := make(map[int64]bool, len(tenants))
	for _, tenant := range tenants {
		activeTenants[tenant.ID] = tenant.Active
	}
	nodes = slices.DeleteFunc(nodes, func(node store.RemoteNode) bool { return !activeTenants[node.TenantID] })
	a.pruneRemoteNodeUpState(nodes)
	now := time.Now().UTC()
	if a.remoteWatchStartedAt.IsZero() {
		a.remoteWatchStartedAt = now
	}
	if a.nodeUpAt == nil {
		a.nodeUpAt = make(map[string]time.Time)
	}
	if !a.remoteNodeHeartbeatSeeded {
		// First sweep after start: only record the current state. Nodes that were
		// already offline before the restart must not re-fire offline alerts and
		// unknown markings.
		for _, node := range nodes {
			currentUp := node.IsOnline(now)
			a.remoteNodeUp[node.NodeID] = currentUp
			if currentUp {
				a.nodeUpAt[node.NodeID] = now
			} else {
				delete(a.nodeUpAt, node.NodeID)
			}
		}
		a.remoteNodeHeartbeatSeeded = true
		return
	}
	for _, node := range nodes {
		currentUp := node.IsOnline(now)
		previousUp, seen := a.remoteNodeUp[node.NodeID]
		a.remoteNodeUp[node.NodeID] = currentUp
		if !seen {
			// Node first observed by this process (created after start): seed it
			// without transitions, like the restart sweep.
			if currentUp {
				a.nodeUpAt[node.NodeID] = now
			} else {
				delete(a.nodeUpAt, node.NodeID)
			}
			continue
		}
		if currentUp && !previousUp {
			a.nodeUpAt[node.NodeID] = now
		}
		if !currentUp {
			delete(a.nodeUpAt, node.NodeID)
		}
		if currentUp {
			// The node is reachable, but its monitors may still be starving: mark
			// stale monitors as unknown. Hysteretic per monitor via the stored
			// status, so a steady state does not re-fire every sweep.
			a.checkRemoteNodeMonitorStaleness(ctx, node, now)
		}
		if previousUp == currentUp {
			continue
		}

		appStore, storeErr := a.tenantStores.StoreForTenant(ctx, node.TenantID)
		if storeErr != nil {
			a.logger.Warn("resolve tenant store for remote node heartbeat failed", "tenant_id", node.TenantID, "node_id", node.NodeID, "error", storeErr)
			continue
		}
		tenant, tenantErr := a.controlStore.GetTenantByID(ctx, node.TenantID)
		if tenantErr != nil {
			continue
		}
		transition := monitorrunner.Transition{
			Monitor: monitorrunner.Monitor{
				Name:   "Remote Node " + strings.TrimSpace(node.Name),
				Kind:   monitorrunner.Kind("remote-node"),
				Target: node.NodeID,
			},
			CheckedAt:    now,
			ResultDetail: fmt.Sprintf("last_seen=%v timeout=%ds", node.LastSeenAt, node.HeartbeatTimeoutSeconds),
		}
		if !currentUp {
			transition.Previous = monitorrunner.StatusUp
			transition.Current = monitorrunner.StatusDown
			a.markRemoteNodeMonitorsUnknown(ctx, appStore, node, now)
		} else {
			transition.Previous = monitorrunner.StatusDown
			transition.Current = monitorrunner.StatusUp
		}
		eventType := "status_online"
		if transition.Current == monitorrunner.StatusDown {
			eventType = "status_offline"
		}
		if err := a.controlStore.InsertRemoteNodeEvent(ctx, node.TenantID, node.NodeID, eventType, "control-plane", "GoUp", transition.ResultDetail, now); err != nil {
			a.logger.Warn("record remote node heartbeat status event failed", "node_id", node.NodeID, "event_type", eventType, "error", err)
		}
		notifiers, buildErr := notify.Build(ctx, a.controlStore, appStore, notify.Options{
			TenantID:   node.TenantID,
			TenantSlug: tenant.Slug,
			BaseURL:    a.config.BaseURL,
			AdminOnly:  true,
		})
		if buildErr != nil {
			// Accepted trade-off: the event row above is the audit trail, the node-level alert is
			// best effort (a monitor-status alert must never be lost, which is why the marking
			// paths below fail closed instead).
			a.logger.Warn("build notifiers for remote node heartbeat failed", "tenant_id", node.TenantID, "error", buildErr)
			continue
		}
		for _, notifier := range notifiers {
			if notifier == nil || !notifier.Enabled() {
				continue
			}
			notifyCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := notifier.Notify(notifyCtx, transition)
			cancel()
			if err != nil && err != monitorrunner.ErrNoRecipients {
				a.logger.Warn("remote node heartbeat notification failed", "node_id", node.NodeID, "endpoint_id", notifier.EndpointID(), "error", err)
			}
		}
	}
}

// pruneRemoteNodeUpState drops map entries of nodes that no longer exist so the
// map does not grow without bound over the process lifetime.
func (a *App) pruneRemoteNodeUpState(nodes []store.RemoteNode) {
	if len(a.remoteNodeUp) == 0 && len(a.nodeUpAt) == 0 {
		return
	}
	live := make(map[string]struct{}, len(nodes))
	for _, node := range nodes {
		live[node.NodeID] = struct{}{}
	}
	for nodeID := range a.remoteNodeUp {
		if _, ok := live[nodeID]; !ok {
			delete(a.remoteNodeUp, nodeID)
		}
	}
	for nodeID := range a.nodeUpAt {
		if _, ok := live[nodeID]; !ok {
			delete(a.nodeUpAt, nodeID)
		}
	}
}

// remoteNodeMonitorStalenessWindow is how long a monitor of an online node may
// show its last result before it is marked unknown. In addition to the base
// window, allow twice the worst-case duration of a run, including retries, so
// a result stamped with its start time cannot be overtaken by a stale marker.
// Heartbeat monitors are never retried and get no extra allowance. All
// arithmetic saturates instead of overflowing for extreme configurations.
func remoteNodeMonitorStalenessWindow(item monitorrunner.Monitor) time.Duration {
	const maxDuration = time.Duration(1<<63 - 1)
	add := func(left, right time.Duration) time.Duration {
		if left < 0 {
			left = 0
		}
		if right < 0 {
			right = 0
		}
		if right > maxDuration-left {
			return maxDuration
		}
		return left + right
	}
	multiply := func(value time.Duration, count int64) time.Duration {
		if value <= 0 || count <= 0 {
			return 0
		}
		if count > int64(maxDuration)/int64(value) {
			return maxDuration
		}
		return value * time.Duration(count)
	}

	window := multiply(item.Interval, 5)
	if window < 5*time.Minute {
		window = 5 * time.Minute
	}
	if item.Kind == monitorrunner.KindHeartbeat {
		return window
	}
	retries := int64(item.RetryCount)
	if retries < 0 {
		retries = 0
	}
	attempts := retries + 1
	if attempts <= 0 {
		return maxDuration
	}
	timeout := item.Timeout
	if timeout < 0 {
		timeout = 0
	}
	timeout = add(timeout, 2*time.Second)
	runDuration := add(multiply(item.RetryInterval, retries), multiply(timeout, attempts))
	return add(window, multiply(runDuration, 2))
}

// checkRemoteNodeMonitorStaleness marks monitors of a reachable node as unknown
// when their last stored result is older than remoteNodeMonitorStalenessWindow.
// The node stays "online" (last_seen is fresh) while its reports are all being rejected,
// so monitor staleness is the only reliable signal.
func (a *App) checkRemoteNodeMonitorStaleness(ctx context.Context, node store.RemoteNode, now time.Time) {
	watchStartedAt := a.remoteWatchStartedAt
	if returnedAt := a.nodeUpAt[node.NodeID]; returnedAt.After(watchStartedAt) {
		watchStartedAt = returnedAt
	}
	if a.controlStore != nil {
		tenant, err := a.controlStore.GetTenantByID(ctx, node.TenantID)
		if err != nil {
			a.logger.Warn("load tenant for remote node staleness check failed", "tenant_id", node.TenantID, "node_id", node.NodeID, "error", err)
		} else if tenant.UpdatedAt.After(watchStartedAt) {
			watchStartedAt = tenant.UpdatedAt
		}
	}
	appStore, err := a.tenantStores.StoreForTenant(ctx, node.TenantID)
	if err != nil {
		a.logger.Warn("resolve tenant store for remote node staleness check failed", "tenant_id", node.TenantID, "node_id", node.NodeID, "error", err)
		return
	}
	assigned, err := appStore.ListMonitorsByExecutor(ctx, "remote", node.NodeID)
	if err != nil {
		a.logger.Warn("list monitors for stale remote node check failed", "tenant_id", node.TenantID, "node_id", node.NodeID, "error", err)
		return
	}
	if len(assigned) == 0 {
		return
	}
	ids := make([]int64, 0, len(assigned))
	for _, item := range assigned {
		ids = append(ids, item.ID)
	}
	snapshots, err := appStore.ListMonitorSnapshotsByIDs(ctx, ids)
	if err != nil {
		a.logger.Warn("load monitor snapshots for stale remote node check failed", "tenant_id", node.TenantID, "node_id", node.NodeID, "error", err)
		return
	}
	previousByID := make(map[int64]*monitorrunner.Result, len(snapshots))
	for i := range snapshots {
		if snapshots[i].LastResult == nil {
			continue
		}
		result := *snapshots[i].LastResult
		previousByID[snapshots[i].Monitor.ID] = &result
	}

	stale := make([]monitorrunner.Monitor, 0, len(snapshots))
	for _, snapshot := range snapshots {
		if monitorIsStale(ctx, appStore, snapshot, watchStartedAt, now) {
			stale = append(stale, snapshot.Monitor)
		}
	}
	if len(stale) == 0 {
		return
	}

	nodeName := strings.TrimSpace(node.Name)
	if nodeName == "" {
		nodeName = strings.TrimSpace(node.NodeID)
	}
	message := fmt.Sprintf("remote node %s is online but stopped delivering results; monitor state is unknown", nodeName)
	dispatcher, err := a.buildTenantDispatcher(ctx, appStore, node.TenantID)
	if err != nil {
		a.logger.Warn("build dispatcher for remote monitor staleness marking failed", "tenant_id", node.TenantID, "node_id", node.NodeID, "error", err)
		return
	}
	marked := dispatchRemoteNodeUnknownResults(ctx, dispatcher, stale, previousByID, message, now)
	if marked == 0 {
		return
	}
	if err := a.controlStore.InsertRemoteNodeEvent(ctx, node.TenantID, node.NodeID, "monitor_stale", "control-plane", "GoUp", fmt.Sprintf("marked_unknown=%d", marked), now); err != nil {
		a.logger.Warn("record remote node stale monitors event failed", "node_id", node.NodeID, "error", err)
	}
}

func (a *App) markRemoteNodeMonitorsUnknown(ctx context.Context, appStore *store.Store, node store.RemoteNode, checkedAt time.Time) {
	if appStore == nil {
		return
	}
	if checkedAt.IsZero() {
		checkedAt = time.Now().UTC()
	}
	assigned, err := appStore.ListMonitorsByExecutor(ctx, "remote", node.NodeID)
	if err != nil {
		a.logger.Warn("list monitors for offline remote node failed", "tenant_id", node.TenantID, "node_id", node.NodeID, "error", err)
		return
	}
	if len(assigned) == 0 {
		return
	}
	ids := make([]int64, 0, len(assigned))
	for _, item := range assigned {
		ids = append(ids, item.ID)
	}
	snapshots, err := appStore.ListMonitorSnapshotsByIDs(ctx, ids)
	if err != nil {
		a.logger.Warn("load monitor snapshots for offline remote node failed", "tenant_id", node.TenantID, "node_id", node.NodeID, "error", err)
		return
	}
	previousByID := make(map[int64]*monitorrunner.Result, len(snapshots))
	for i := range snapshots {
		if snapshots[i].LastResult == nil {
			continue
		}
		result := *snapshots[i].LastResult
		previousByID[snapshots[i].Monitor.ID] = &result
	}

	nodeName := strings.TrimSpace(node.Name)
	if nodeName == "" {
		nodeName = strings.TrimSpace(node.NodeID)
	}
	message := fmt.Sprintf("remote node %s is offline; monitor state is unknown", nodeName)
	// The shared dispatcher saves the result and announces the change with the same
	// notifier set, mute handling and retry queue as the local runner. Construction failure
	// skips the whole path rather than saving results whose alerts would be dropped.
	dispatcher, err := a.buildTenantDispatcher(ctx, appStore, node.TenantID)
	if err != nil {
		a.logger.Warn("build dispatcher for remote monitor offline marking failed", "tenant_id", node.TenantID, "node_id", node.NodeID, "error", err)
		return
	}
	dispatchRemoteNodeUnknownResults(ctx, dispatcher, assigned, previousByID, message, checkedAt)
}

// buildTenantDispatcher assembles the tenant-scoped dispatcher shared by the
// offline and staleness marking paths.
func (a *App) buildTenantDispatcher(ctx context.Context, appStore *store.Store, tenantID int64) (*monitorrunner.Dispatcher, error) {
	if a.controlStore == nil {
		return nil, fmt.Errorf("control store is not configured")
	}
	tenant, err := a.controlStore.GetTenantByID(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("load tenant %d: %w", tenantID, err)
	}
	notifiers, err := remoteNodeMonitorNotifierBuilder(ctx, a.controlStore, appStore, notify.Options{
		TenantID:   tenantID,
		TenantSlug: tenant.Slug,
		BaseURL:    a.config.BaseURL,
	})
	if err != nil {
		return nil, fmt.Errorf("build notifiers for tenant %d: %w", tenantID, err)
	}
	return monitorrunner.NewTenantDispatcher(a.logger, appStore, tenantID, notifiers...), nil
}

// dispatchRemoteNodeUnknownResults saves an unknown result for each monitor that
// is not already unknown and returns how many monitors were newly marked.
func dispatchRemoteNodeUnknownResults(ctx context.Context, dispatcher *monitorrunner.Dispatcher, assigned []monitorrunner.Monitor, previousByID map[int64]*monitorrunner.Result, message string, checkedAt time.Time) int {
	marked := 0
	for _, item := range assigned {
		previous := previousByID[item.ID]
		if previous != nil && previous.Status == monitorrunner.StatusUnknown {
			continue
		}
		result := monitorrunner.Result{
			MonitorID: item.ID,
			CheckedAt: checkedAt.UTC(),
			Status:    monitorrunner.StatusUnknown,
			Message:   message,
		}
		// A node whose clock runs ahead stamped its last result in the future (the report path
		// accepts a small skew). The unknown must still be the newer result, or the freshness gate
		// drops it and the monitors of the dead node stay green.
		if previous != nil && !result.CheckedAt.After(previous.CheckedAt) {
			result.CheckedAt = previous.CheckedAt.Add(time.Nanosecond)
		}
		if dispatcher.ProcessResult(ctx, monitorrunner.Snapshot{Monitor: item, LastResult: previous}, result) {
			marked++
		}
	}
	return marked
}
