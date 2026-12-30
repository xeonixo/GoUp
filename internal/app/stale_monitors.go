package app

import (
	"context"
	"fmt"
	"time"

	monitorrunner "goup/internal/monitor"
	"goup/internal/notify"
	store "goup/internal/store/sqlite"
)

const (
	// staleMonitorSweepInterval is how often the safety net looks at the
	// monitors; it is independent of the runner tick.
	staleMonitorSweepInterval = time.Minute
	// staleMonitorStartupGrace gives the runner time to check everything once
	// after a restart, so a longer downtime does not alarm every monitor.
	staleMonitorStartupGrace = 3 * time.Minute
	staleMonitorAlertTimeout = 5 * time.Second
)

// staleMonitorNotifierBuilder is notify.Build, replaceable in tests.
var staleMonitorNotifierBuilder = notify.Build

// runStaleMonitorWatch is the safety net for monitoring that died silently:
// a hung worker, a dispatcher that never runs, a node that went down with the
// server. It reads the tenant databases on its own and does not go through the
// runner or the dispatcher, so both can be stuck without hiding the problem.
func (a *App) runStaleMonitorWatch(ctx context.Context) {
	a.staleWatchStartedAt = time.Now().UTC()
	ticker := time.NewTicker(staleMonitorSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.checkStaleMonitors(ctx, time.Now().UTC())
		}
	}
}

func (a *App) checkStaleMonitors(ctx context.Context, now time.Time) {
	if a.controlStore == nil || a.tenantStores == nil {
		return
	}
	if a.staleWatchStartedAt.IsZero() || now.Sub(a.staleWatchStartedAt) < staleMonitorStartupGrace {
		return
	}
	tenants, err := a.controlStore.GetAllTenants(ctx)
	if err != nil {
		a.logger.Warn("list tenants for stale monitor check failed", "error", err)
		return
	}
	for _, tenant := range tenants {
		if !tenant.Active || !tenantHasAppDatabase(tenant.DBPath) {
			continue
		}
		watchStartedAt := a.staleWatchStartedAt
		if tenant.UpdatedAt.After(watchStartedAt) {
			watchStartedAt = tenant.UpdatedAt
		}
		tenantStore, err := a.tenantStores.StoreForTenant(ctx, tenant.ID)
		if err != nil {
			a.logger.Warn("resolve tenant store for stale monitor check failed", "tenant", tenant.Slug, "error", err)
			continue
		}
		snapshots, err := tenantStore.ListMonitorSnapshots(ctx)
		if err != nil {
			a.logger.Warn("list monitors for stale monitor check failed", "tenant", tenant.Slug, "error", err)
			continue
		}
		stale := make([]monitorrunner.Snapshot, 0)
		for _, snapshot := range snapshots {
			if monitorIsStale(ctx, tenantStore, snapshot, watchStartedAt, now) {
				stale = append(stale, snapshot)
			}
		}
		if len(stale) == 0 {
			continue
		}
		notifiers, buildErr := staleMonitorNotifierBuilder(ctx, a.controlStore, tenantStore, notify.Options{
			TenantID:   tenant.ID,
			TenantSlug: tenant.Slug,
			BaseURL:    a.config.BaseURL,
			AdminOnly:  true,
		})
		if buildErr != nil {
			// The state below is still marked: the UI and /readyz follow the data.
			a.logger.Warn("build notifiers for stale monitor warning failed", "tenant", tenant.Slug, "error", buildErr)
			notifiers = nil
		}
		for _, snapshot := range stale {
			a.markMonitorStale(ctx, tenant, tenantStore, snapshot, notifiers, now)
		}
	}
}

// monitorIsStale reports whether an enabled monitor has exceeded its
// remoteNodeMonitorStalenessWindow since the latest of its last result, watch
// start, tenant activation and monitor update. The window includes the retry
// budget so an in-flight run is not marked stale. Already unknown monitors are
// skipped: the state is the memory that keeps a steady state from re-alarming.
func monitorIsStale(ctx context.Context, tenantStore *store.Store, snapshot monitorrunner.Snapshot, watchStartedAt, now time.Time) bool {
	if !snapshot.Monitor.Enabled || snapshot.LastResult == nil {
		return false
	}
	if snapshot.LastResult.Status == monitorrunner.StatusUnknown {
		return false
	}
	since := snapshot.LastResult.CheckedAt
	if watchStartedAt.After(since) {
		since = watchStartedAt
	}
	if snapshot.Monitor.UpdatedAt.After(since) {
		since = snapshot.Monitor.UpdatedAt
	}
	if now.Sub(since) <= remoteNodeMonitorStalenessWindow(snapshot.Monitor) {
		return false
	}
	// Inside a maintenance window nothing is announced and the window keeps
	// its catch-up marker; marking the state there would disturb it.
	if checker, ok := any(tenantStore).(monitorrunner.MaintenanceChecker); ok && checker != nil {
		if checker.ActiveMaintenance(ctx, snapshot.Monitor.ID, snapshot.Monitor.Group, now) {
			return false
		}
	}
	return true
}

// markMonitorStale stores one unknown result per stale episode and tells the
// tenant admins, who are the ones able to fix a dead node or a stuck server.
func (a *App) markMonitorStale(ctx context.Context, tenant store.Tenant, tenantStore *store.Store, snapshot monitorrunner.Snapshot, notifiers []monitorrunner.Notifier, now time.Time) {
	last := snapshot.LastResult
	checkedAt := now
	message := fmt.Sprintf("no fresh check result since %s; the monitor is not being checked",
		last.CheckedAt.UTC().Format(time.RFC3339))
	result := monitorrunner.Result{
		MonitorID: snapshot.Monitor.ID,
		CheckedAt: checkedAt,
		Status:    monitorrunner.StatusUnknown,
		Message:   message,
	}
	if err := tenantStore.SaveMonitorResult(ctx, result); err != nil {
		a.logger.Error("save stale monitor marker failed", "tenant", tenant.Slug, "monitor_id", snapshot.Monitor.ID, "error", err)
		return
	}
	if err := tenantStore.RecordMonitorState(ctx, snapshot.Monitor.ID, monitorrunner.StatusUnknown, message, checkedAt); err != nil {
		a.logger.Error("record stale monitor state failed", "tenant", tenant.Slug, "monitor_id", snapshot.Monitor.ID, "error", err)
	}
	a.logger.Warn("monitor has no fresh results, marked unknown",
		"tenant", tenant.Slug,
		"monitor_id", snapshot.Monitor.ID,
		"monitor", snapshot.Monitor.Name,
		"last_checked_at", last.CheckedAt.UTC().Format(time.RFC3339),
	)
	if snapshot.Monitor.IsMuted(now) {
		return
	}
	transition := monitorrunner.Transition{
		Monitor:      snapshot.Monitor,
		Previous:     last.Status,
		Current:      monitorrunner.StatusUnknown,
		CheckedAt:    checkedAt,
		ResultDetail: message,
	}
	for _, notifier := range notifiers {
		if notifier == nil || !notifier.Enabled() {
			continue
		}
		notifyCtx, cancel := context.WithTimeout(ctx, staleMonitorAlertTimeout)
		err := notifier.Notify(notifyCtx, transition)
		cancel()
		if err != nil && err != monitorrunner.ErrNoRecipients {
			a.logger.Warn("stale monitor warning failed", "tenant", tenant.Slug, "monitor_id", snapshot.Monitor.ID, "endpoint_id", notifier.EndpointID(), "error", err)
		}
	}
}
