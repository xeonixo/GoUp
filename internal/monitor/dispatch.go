package monitor

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"goup/internal/notify/route"
)

// Dispatcher turns check results into persisted state and notifications. The local runner and the
// remote-node report path share it, so both use the same notifier set, mute handling,
// flapping protection and persistent retry queue.
type Dispatcher struct {
	logger              *slog.Logger
	store               Store
	notifiers           []Notifier
	notifyMaxRetries    int
	notifyRetryInterval time.Duration
	maintenance         MaintenanceChecker
	now                 func() time.Time
	lockNamespace       string
}

func NewDispatcher(logger *slog.Logger, store Store, notifiers ...Notifier) *Dispatcher {
	return newDispatcher(logger, store, "", notifiers...)
}

// NewTenantDispatcher namespaces the per-monitor dispatch lock with the tenant. Monitor IDs
// are per-tenant SQLite sequences, so without the namespace the same numeric ID in two
// tenants would serialize against each other process-wide.
func NewTenantDispatcher(logger *slog.Logger, store Store, tenantID int64, notifiers ...Notifier) *Dispatcher {
	return newDispatcher(logger, store, strconv.FormatInt(tenantID, 10), notifiers...)
}

func newDispatcher(logger *slog.Logger, store Store, lockNamespace string, notifiers ...Notifier) *Dispatcher {
	if logger == nil {
		logger = slog.Default()
	}
	d := &Dispatcher{
		logger:              logger,
		store:               store,
		notifiers:           notifiers,
		notifyMaxRetries:    3,
		notifyRetryInterval: 5 * time.Minute,
		now:                 time.Now,
		lockNamespace:       lockNamespace,
	}
	if checker, ok := store.(MaintenanceChecker); ok {
		d.maintenance = checker
	}
	return d
}

func (d *Dispatcher) inMaintenance(ctx context.Context, item Monitor, now time.Time) bool {
	return d.maintenance != nil && d.maintenance.ActiveMaintenance(ctx, item.ID, item.Group, now)
}

// ResultFreshnessChecker tells whether a result would still advance the monitor's latest status.
// The sqlite store implements it; stores that do not are processed without the staleness gate.
type ResultFreshnessChecker interface {
	MonitorResultAdvancesLatest(ctx context.Context, monitorID int64, checkedAt time.Time) (bool, error)
}

// HeartbeatResultStore conditionally persists a push result if its monitor generation is still
// current. The boolean is false when rotation, pause, a kind switch or a newer ping won the race.
type HeartbeatResultStore interface {
	SaveHeartbeatResult(ctx context.Context, result Result, token string) (bool, error)
}

type MonitorResultGenerationStore interface {
	SaveMonitorResultIfCurrent(ctx context.Context, result Result, checkHash string) (bool, error)
}

// monitorDispatchLocks serializes the state-changing tail of result processing per monitor. Every
// Dispatcher in the process (runner, heartbeat handler, remote-node report path) shares it. The
// store's state writes (RecordMonitorState, incidents, notifications) carry no checked_at
// predicate, so the freshness re-read alone leaves a window open: a newer result could commit
// between that read and the older result's state write, and the older result would then overwrite
// the newer state, reopen an ended incident and send a late alert. Holding the monitor's lock from
// the re-read through the last side effect makes concurrent results decide the state in commit
// order instead. Entries are kept for the life of the process; monitor IDs are bounded.
//
// Notifier implementations run while the monitor's lock is held: they must never
// synchronously trigger result dispatch for the same monitor (self-deadlock on this
// non-reentrant mutex); asynchronous paths merely wait for the lock to be released.
var monitorDispatchLocks sync.Map // map[string]*sync.Mutex, key namespace|monitorID

// dispatchLockKey builds the process-wide lock key. The namespace separates tenants:
// monitor IDs are per-tenant sequences, so the same numeric ID in two tenants must not
// share a lock.
func dispatchLockKey(namespace string, monitorID int64) string {
	return namespace + "|" + strconv.FormatInt(monitorID, 10)
}

// lockMonitorDispatch locks the side effects of one monitor and returns the release function.
func lockMonitorDispatch(namespace string, monitorID int64) func() {
	key := dispatchLockKey(namespace, monitorID)
	value, _ := monitorDispatchLocks.LoadOrStore(key, &sync.Mutex{})
	mu := value.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// LockMonitorDispatch exposes the per-monitor dispatch lock for callers outside this
// package that persist results and state directly (manual "check now"). The namespace is
// the tenant identifier, so the manual check shares the lock with the tenant's runner,
// heartbeat and remote-node paths. Acquire it before saving and hold it until every state
// write is done.
func LockMonitorDispatch(namespace string, monitorID int64) func() {
	return lockMonitorDispatch(namespace, monitorID)
}

const memoryDispatchStateLimit = 256

type memoryDispatchState struct {
	announced          Status
	lastAlertAt        *time.Time
	failureStreak      int
	failureStreakValid bool
	counterOnly        bool
}

var memoryDispatchStates = struct {
	sync.Mutex
	items map[string]memoryDispatchState
	order []string
}{items: make(map[string]memoryDispatchState)}

func loadMemoryDispatchState(key string) (memoryDispatchState, bool) {
	memoryDispatchStates.Lock()
	defer memoryDispatchStates.Unlock()
	state, ok := memoryDispatchStates.items[key]
	return state, ok
}

func updateMemoryDispatchState(key string, base Snapshot, create bool, update func(*memoryDispatchState)) {
	memoryDispatchStates.Lock()
	defer memoryDispatchStates.Unlock()
	updateMemoryDispatchStateLocked(key, base, create, false, update)
}

func updateMemoryFailureStreak(key string, base Snapshot, streak int) {
	memoryDispatchStates.Lock()
	defer memoryDispatchStates.Unlock()
	updateMemoryDispatchStateLocked(key, base, true, true, func(state *memoryDispatchState) {
		state.failureStreak = streak
		state.failureStreakValid = true
	})
}

func updateMemoryDispatchStateLocked(key string, base Snapshot, create, counterOnlyOnCreate bool, update func(*memoryDispatchState)) {
	state, ok := memoryDispatchStates.items[key]
	if !ok {
		if !create {
			return
		}
		state = memoryDispatchState{announced: base.Monitor.AnnouncedStatus, lastAlertAt: base.Monitor.LastAlertAt, counterOnly: counterOnlyOnCreate}
		if len(memoryDispatchStates.order) >= memoryDispatchStateLimit {
			oldest := memoryDispatchStates.order[0]
			delete(memoryDispatchStates.items, oldest)
			memoryDispatchStates.order = memoryDispatchStates.order[1:]
		}
		memoryDispatchStates.order = append(memoryDispatchStates.order, key)
	}
	update(&state)
	memoryDispatchStates.items[key] = state
}

func deleteMemoryDispatchState(key string) {
	memoryDispatchStates.Lock()
	defer memoryDispatchStates.Unlock()
	deleteMemoryDispatchStateLocked(key)
}

func dropMemoryFailureCounter(key string) {
	memoryDispatchStates.Lock()
	defer memoryDispatchStates.Unlock()
	if state, ok := memoryDispatchStates.items[key]; ok && state.counterOnly {
		deleteMemoryDispatchStateLocked(key)
	}
}

func deleteMemoryDispatchStateLocked(key string) {
	delete(memoryDispatchStates.items, key)
	for i, candidate := range memoryDispatchStates.order {
		if candidate == key {
			memoryDispatchStates.order = append(memoryDispatchStates.order[:i], memoryDispatchStates.order[i+1:]...)
			break
		}
	}
}

func (d *Dispatcher) setAnnouncedStatus(ctx context.Context, snapshot Snapshot, status Status) {
	err := d.store.SetMonitorAnnouncedStatus(ctx, snapshot.Monitor.ID, status)
	key := dispatchLockKey(d.lockNamespace, snapshot.Monitor.ID)
	updateMemoryDispatchState(key, snapshot, err != nil, func(state *memoryDispatchState) {
		state.announced = status
		if err != nil {
			state.counterOnly = false
		}
	})
	if err != nil {
		d.logger.Error("record announced status failed", "monitor_id", snapshot.Monitor.ID, "error", err)
	}
}

func (d *Dispatcher) setLastAlert(ctx context.Context, snapshot Snapshot, at *time.Time) {
	err := d.store.SetMonitorLastAlert(ctx, snapshot.Monitor.ID, at)
	key := dispatchLockKey(d.lockNamespace, snapshot.Monitor.ID)
	updateMemoryDispatchState(key, snapshot, err != nil, func(state *memoryDispatchState) {
		state.lastAlertAt = at
		if err != nil {
			state.counterOnly = false
		}
	})
	if err != nil {
		d.logger.Error("record last alert failed", "monitor_id", snapshot.Monitor.ID, "error", err)
	}
}

func (d *Dispatcher) flushMemoryDispatchState(ctx context.Context, snapshot Snapshot) Snapshot {
	key := dispatchLockKey(d.lockNamespace, snapshot.Monitor.ID)
	state, ok := loadMemoryDispatchState(key)
	if !ok || state.counterOnly {
		return snapshot
	}
	snapshot.Monitor.AnnouncedStatus = state.announced
	snapshot.Monitor.LastAlertAt = state.lastAlertAt
	announcedErr := d.store.SetMonitorAnnouncedStatus(ctx, snapshot.Monitor.ID, state.announced)
	lastAlertErr := d.store.SetMonitorLastAlert(ctx, snapshot.Monitor.ID, state.lastAlertAt)
	if announcedErr == nil && lastAlertErr == nil {
		deleteMemoryDispatchState(key)
		return snapshot
	}
	updateMemoryDispatchState(key, snapshot, true, func(state *memoryDispatchState) {
		state.announced = snapshot.Monitor.AnnouncedStatus
		state.lastAlertAt = snapshot.Monitor.LastAlertAt
	})
	if announcedErr != nil {
		d.logger.Error("flush memory announced status failed", "monitor_id", snapshot.Monitor.ID, "error", announcedErr)
	}
	if lastAlertErr != nil {
		d.logger.Error("flush memory last alert failed", "monitor_id", snapshot.Monitor.ID, "error", lastAlertErr)
	}
	return snapshot
}

// resultHandling selects the optional parts of result processing.
type resultHandling struct {
	// save persists the result first; stored results were already persisted by their writer.
	save bool
	// gate skips side effects when a newer latest result has already superseded this one.
	gate bool
	// heartbeatToken enables the conditional generation check for push results.
	heartbeatToken string
}

// ProcessResult persists a check result, records the state change and sends the resulting
// notification. snapshot is the monitor with its result from before this check. It reports
// whether the result could be saved.
func (d *Dispatcher) ProcessResult(ctx context.Context, snapshot Snapshot, result Result) bool {
	return d.processResult(ctx, snapshot, result, resultHandling{save: true, gate: true})
}

// ProcessStoredResult runs only the state and notification side effects of a result that the
// store already persisted (heartbeat missed-window results). The freshness gate still applies:
// a newer result may have committed and dispatched while this result waited for its turn.
func (d *Dispatcher) ProcessStoredResult(ctx context.Context, snapshot Snapshot, result Result) bool {
	return d.processResult(ctx, snapshot, result, resultHandling{gate: true})
}

// ProcessHeartbeatResult persists and dispatches a push result only if its token, enabled state,
// kind and ping generation are still current. The conditional store write is the linearization
// point: a later rotation or pause cannot retract an already accepted result.
func (d *Dispatcher) ProcessHeartbeatResult(ctx context.Context, snapshot Snapshot, result Result, token string) bool {
	return d.processResult(ctx, snapshot, result, resultHandling{save: true, gate: true, heartbeatToken: token})
}

func (d *Dispatcher) processResult(ctx context.Context, snapshot Snapshot, result Result, handling resultHandling) (ok bool) {
	saveFailed := false
	defer func() {
		if saveFailed {
			ok = false
		}
	}()
	now := d.now()
	// Maintenance belongs to the check time, not to the arrival time: a buffered result from a
	// remote node that arrives after the window ended still belongs to the window.
	inMaintenance := d.inMaintenance(ctx, snapshot.Monitor, result.CheckedAt)
	result.InMaintenance = inMaintenance

	// The first gate runs before saving: the saved result becomes the latest one itself.
	stale := false
	if handling.gate {
		stale = d.resultIsStale(ctx, result)
	}

	if handling.save {
		if handling.heartbeatToken != "" {
			saver, ok := d.store.(HeartbeatResultStore)
			if !ok {
				d.logger.Error("save heartbeat result failed: store has no generation guard", "monitor_id", snapshot.Monitor.ID)
				return false
			}
			saved, err := saver.SaveHeartbeatResult(ctx, result, handling.heartbeatToken)
			if err != nil {
				d.logger.Error("save monitor result failed", "monitor_id", snapshot.Monitor.ID, "error", err)
				if ctx.Err() != nil {
					return false
				}
				saveFailed = true
			}
			if err == nil && !saved {
				d.logger.Info("heartbeat result generation changed: state and notifications skipped",
					"monitor_id", snapshot.Monitor.ID,
					"checked_at", result.CheckedAt.UTC().Format(time.RFC3339Nano),
				)
				return true
			}
		} else if saver, ok := d.store.(MonitorResultGenerationStore); ok {
			checkHash := result.CheckHash
			if checkHash == "" {
				checkHash = snapshot.Monitor.CheckSettingsHash()
			}
			saved, err := saver.SaveMonitorResultIfCurrent(ctx, result, checkHash)
			if err != nil {
				d.logger.Error("save monitor result failed", "monitor_id", snapshot.Monitor.ID, "error", err)
				if ctx.Err() != nil {
					return false
				}
				saveFailed = true
			}
			if err == nil && !saved {
				d.logger.Info("monitor generation changed: result and notifications skipped",
					"monitor_id", snapshot.Monitor.ID,
					"checked_at", result.CheckedAt.UTC().Format(time.RFC3339Nano),
				)
				return true
			}
		} else if err := d.store.SaveMonitorResult(ctx, result); err != nil {
			d.logger.Error("save monitor result failed", "monitor_id", snapshot.Monitor.ID, "error", err)
			if ctx.Err() != nil {
				return false
			}
			saveFailed = true
		}
	}

	// The result is stored: the tail must survive a shutdown. With the canceled runner context
	// the alert and its retry row would both be dropped, and the next check would only see
	// down == down, so the outage would stay unannounced for good.
	ctx, cancelTail := context.WithTimeout(context.WithoutCancel(ctx), dispatchTailTimeout)
	defer cancelTail()

	// The lock is taken after the save so the history stays monotonic, and it is held from the
	// freshness re-read below through the last state, incident and notification side effect: a
	// result that saves while this one holds the lock waits here, and a result that saved before
	// this one was dispatched has already advanced the latest columns.
	unlock := lockMonitorDispatch(d.lockNamespace, snapshot.Monitor.ID)
	defer unlock()

	// Re-read the freshness after the save and immediately before the state writes below. Those
	// writes (and the incident and alert they cause) are not guarded by checked_at themselves, so
	// a newer result that committed while this one was being saved must still suppress them;
	// otherwise a stale down can reopen an incident after a recovery and send a late alert.
	if handling.gate && !stale {
		stale = d.resultIsStale(ctx, result)
	}

	if stale {
		// The result stays in the history, but a newer one already decided the state: recording
		// the state again or announcing an incident would report a past that already ended.
		d.logger.Info("stale check result: state and notifications skipped",
			"monitor_id", snapshot.Monitor.ID,
			"checked_at", result.CheckedAt.UTC().Format(time.RFC3339Nano),
			"status", result.Status,
		)
		return true
	}

	if fresh, err := d.store.GetMonitorSnapshot(ctx, snapshot.Monitor.ID); err != nil {
		d.logger.Warn("refresh monitor dispatch state failed; using check snapshot", "monitor_id", snapshot.Monitor.ID, "error", err)
	} else if !fresh.Monitor.Enabled {
		// Paused while this result waited for the lock: an incident opened now would never close.
		return true
	} else {
		snapshot.Monitor.AnnouncedStatus = fresh.Monitor.AnnouncedStatus
		snapshot.Monitor.MuteStartStatus = fresh.Monitor.MuteStartStatus
		snapshot.Monitor.MutedUntil = fresh.Monitor.MutedUntil
		snapshot.Monitor.LastAlertAt = fresh.Monitor.LastAlertAt
	}
	if !saveFailed {
		dropMemoryFailureCounter(dispatchLockKey(d.lockNamespace, snapshot.Monitor.ID))
	}
	snapshot = d.flushMemoryDispatchState(ctx, snapshot)

	// Downtime inside a maintenance window must not open incidents or state events; a recovery
	// still closes an incident that was already open.
	if !inMaintenance || result.Status == StatusUp {
		if err := d.store.RecordMonitorState(ctx, snapshot.Monitor.ID, result.Status, result.Message, result.CheckedAt); err != nil {
			d.logger.Error("record monitor state failed", "monitor_id", snapshot.Monitor.ID, "error", err)
		}
	}

	announced := snapshot.announcedStatus()
	transition, hasTransition, settled := d.evaluateTransition(ctx, snapshot, result, announced, !saveFailed)

	// Inside a maintenance window nothing is announced. The announced status from before the
	// window is kept as the catch-up marker (shared with mute), so one summary follows afterwards
	// if the status differs.
	if inMaintenance {
		if hasTransition {
			d.recordSuppressed(ctx, transition, "maintenance")
			d.markSuppressed(ctx, snapshot, announced)
		}
		return true
	}

	// Muted monitors still record results and state changes; only notifications are skipped,
	// but the suppressed transition is logged and a catch-up is sent once the mute is over.
	if snapshot.Monitor.IsMuted(now) {
		if hasTransition {
			d.recordSuppressed(ctx, transition, "muted")
			d.markSuppressed(ctx, snapshot, announced)
		}
		return true
	}

	if !settled {
		// An unconfirmed failure: decide on the catch-up with a later result.
		return true
	}

	if snapshot.Monitor.MuteStartStatus != "" {
		if err := d.store.ClearMonitorMuteStartStatus(ctx, snapshot.Monitor.ID); err != nil {
			d.logger.Error("clear mute catch-up marker failed", "monitor_id", snapshot.Monitor.ID, "error", err)
		}
		// The catch-up replaces any regular transition of this very check and is
		// measured against the announced baseline, not a possibly stale raw marker.
		// Empty means no baseline was ever announced; unknown is only its display
		// predecessor, not a recovery that routes were told about.
		hasTransition = false
		previous := announced
		if previous == "" {
			previous = StatusUnknown
		}
		if result.Status != previous && !(result.Status == StatusUp && (!snapshot.Monitor.NotifyOnRecovery || announced == "")) {
			transition = Transition{
				Monitor:      snapshot.Monitor,
				Previous:     previous,
				Current:      result.Status,
				CheckedAt:    result.CheckedAt,
				ResultDetail: result.Message,
				CatchUp:      true,
			}
			hasTransition = true
		}
	}

	if hasTransition {
		d.dispatchTransition(ctx, transition)
		d.markAnnounced(ctx, snapshot, transition, now)
		return true
	}

	// No news for the routes. Adopt a differing status silently (a recovery with recovery
	// notices off, or a change no route wants) so the next change is measured from it, but leave
	// the reminder series alone: nothing was announced, so nothing may be reminded.
	if result.Status != announced {
		d.adoptStatus(ctx, snapshot, result.Status)
	}
	d.maybeRemind(ctx, snapshot, result, now)
	return true
}

// FanoutDeliveryTimeout bounds webhook fan-out deliveries, whose per-endpoint
// client timeout may be as high as 30 seconds.
const FanoutDeliveryTimeout = 35 * time.Second

// dispatchTailTimeout bounds the state and notification work after a result was saved, so a
// shutdown cannot drop a stored outage's alert. It leaves the ordinary 5-second
// delivery budget and scheduling overhead after a fan-out call that uses its full timeout.
const dispatchTailTimeout = FanoutDeliveryTimeout + 10*time.Second

// announcedStatus is the status the notification routes last learned about. Empty means that
// no status was ever announced; the latest raw result is not a substitute for that baseline.
func (s Snapshot) announcedStatus() Status {
	return s.Monitor.AnnouncedStatus
}

// markAnnounced records that the notification routes now know about this status change and keeps
// the reminder series in step: an announced down starts it, any other announced status ends it.
func (d *Dispatcher) markAnnounced(ctx context.Context, snapshot Snapshot, transition Transition, at time.Time) {
	snapshot.Monitor.AnnouncedStatus = transition.Current
	d.setAnnouncedStatus(ctx, snapshot, transition.Current)
	if transition.Current == StatusDown {
		d.markAlerted(ctx, snapshot, at)
		return
	}
	d.clearLastAlert(ctx, snapshot)
}

// adoptStatus records a status change no route wanted. It starts no reminder series, because
// nothing was announced that could be reminded of.
func (d *Dispatcher) adoptStatus(ctx context.Context, snapshot Snapshot, status Status) {
	snapshot.Monitor.AnnouncedStatus = status
	d.setAnnouncedStatus(ctx, snapshot, status)
	if status != StatusDown {
		d.clearLastAlert(ctx, snapshot)
	}
}

func (d *Dispatcher) clearLastAlert(ctx context.Context, snapshot Snapshot) {
	if snapshot.Monitor.LastAlertAt == nil {
		state, ok := loadMemoryDispatchState(dispatchLockKey(d.lockNamespace, snapshot.Monitor.ID))
		if !ok || state.lastAlertAt == nil {
			return
		}
	}
	d.setLastAlert(ctx, snapshot, nil)
}

// markSuppressed arms the catch-up marker with the status that was announced before a mute or a
// maintenance window hid changes.
func (d *Dispatcher) markSuppressed(ctx context.Context, snapshot Snapshot, announced Status) {
	if snapshot.Monitor.MuteStartStatus != "" {
		return
	}
	if announced == "" {
		// The marker column uses empty for "no catch-up pending", so represent a
		// never-announced baseline with unknown until the catch-up is handled.
		announced = StatusUnknown
	}
	if err := d.store.SetMonitorMuteStartStatus(ctx, snapshot.Monitor.ID, announced); err != nil {
		d.logger.Error("set catch-up marker failed", "monitor_id", snapshot.Monitor.ID, "error", err)
	}
}

// resultIsStale reports whether the result would not advance the monitor's latest status. It
// fails open (not stale) when the store cannot answer, so a read error cannot swallow an alert.
func (d *Dispatcher) resultIsStale(ctx context.Context, result Result) bool {
	checker, ok := d.store.(ResultFreshnessChecker)
	if !ok || checker == nil {
		return false
	}
	advanced, err := checker.MonitorResultAdvancesLatest(ctx, result.MonitorID, result.CheckedAt)
	if err != nil {
		d.logger.Warn("check result freshness failed", "monitor_id", result.MonitorID, "error", err)
		return false
	}
	return !advanced
}

func (d *Dispatcher) markAlerted(ctx context.Context, snapshot Snapshot, at time.Time) {
	at = at.UTC()
	snapshot.Monitor.LastAlertAt = &at
	d.setLastAlert(ctx, snapshot, &at)
}

// maybeRemind repeats the down alert of an ongoing, already announced outage once the
// monitor's reminder interval has passed since the last announcement. The timestamp is
// persisted before sending, so a restart or a failing channel never causes a reminder burst.
func (d *Dispatcher) maybeRemind(ctx context.Context, snapshot Snapshot, result Result, now time.Time) {
	interval := snapshot.Monitor.RemindInterval()
	last := snapshot.Monitor.LastAlertAt
	if interval <= 0 || last == nil || result.Status != StatusDown {
		return
	}
	// Only an announced outage is reminded; a failure that never reached the routes stays quiet.
	if snapshot.announcedStatus() != StatusDown {
		return
	}
	if now.Before(last.Add(interval)) {
		return
	}

	since := *last
	if start, ok, err := d.store.CurrentOutageStart(ctx, snapshot.Monitor.ID); err != nil {
		d.logger.Warn("load outage start failed", "monitor_id", snapshot.Monitor.ID, "error", err)
	} else if ok && start.Before(since) {
		since = start
	}
	duration := result.CheckedAt.Sub(since)
	if duration < 0 {
		duration = 0
	}

	d.markAlerted(ctx, snapshot, now)
	d.dispatchTransition(ctx, Transition{
		Monitor:        snapshot.Monitor,
		Previous:       StatusDown,
		Current:        StatusDown,
		CheckedAt:      result.CheckedAt,
		ResultDetail:   result.Message,
		Reminder:       true,
		OutageDuration: duration,
	})
}

// recordSuppressed logs a transition that was not announced. One event is written per
// transition, attached to the first plain notifier (endpoint ids are required by the schema).
func (d *Dispatcher) recordSuppressed(ctx context.Context, transition Transition, reason string) {
	for _, notifier := range d.notifiers {
		if notifier == nil || !notifier.Enabled() || notifier.EndpointID() <= 0 {
			continue
		}
		if _, isFanout := notifier.(FanoutNotifier); isFanout {
			continue
		}
		if err := d.store.RecordSuppressedNotificationEvent(ctx, transition.Monitor.ID, notifier.EndpointID(), notifier.EventType(), reason); err != nil {
			d.logger.Error("record suppressed notification event failed", "monitor_id", transition.Monitor.ID, "error", err)
		}
		return
	}
}

// notificationRouteSource optionally exposes per-kind endpoint config for route filtering.
type notificationRouteSource interface {
	GetNotificationEndpointConfigJSON(ctx context.Context, kind string) (string, error)
}

// dispatchTransition sends a transition to every enabled notifier and queues failed deliveries.
func (d *Dispatcher) dispatchTransition(ctx context.Context, transition Transition) {
	monitorID := transition.Monitor.ID
	now := d.now()
	for _, notifier := range d.notifiers {
		if notifier == nil || !notifier.Enabled() {
			continue
		}

		if fanout, ok := notifier.(FanoutNotifier); ok {
			d.dispatchFanoutTransition(ctx, monitorID, fanout, transition)
			continue
		}

		decision, quietEnd := d.systemRouteDecision(ctx, notifier.EventType(), transition, now)
		if decision == routeQuiet {
			// Nothing is dropped at night: the alert is queued for the end of quiet hours, and a
			// recovery that overtakes it supersedes it. A reminder would only repeat an outage
			// that was already announced, so it is not postponed.
			if !transition.Reminder {
				d.recordSuppressed(ctx, transition, "quiet hours")
				d.enqueueRetryAt(ctx, monitorID, notifier.EndpointID(), notifier.EventType(), transition, quietEnd)
			}
			continue
		}
		if decision == routeSkip {
			continue
		}

		notifyCtx, notifyCancel := context.WithTimeout(ctx, 5*time.Second)
		err := notifier.Notify(notifyCtx, transition)
		notifyCancel()

		// No recipients configured – nothing was sent, don't pollute the log.
		if errors.Is(err, ErrNoRecipients) {
			continue
		}

		var deliveredAt *time.Time
		errorMessage := ""
		if err == nil {
			now := time.Now().UTC()
			deliveredAt = &now
		} else {
			errorMessage = err.Error()
		}

		if recordErr := d.store.RecordNotificationEvent(ctx, monitorID, notifier.EndpointID(), notifier.EventType(), deliveredAt, errorMessage); recordErr != nil {
			d.logger.Error("record notification event failed", "monitor_id", monitorID, "endpoint_id", notifier.EndpointID(), "error", recordErr)
		}

		if err != nil {
			d.logger.Error("send transition notification failed", "monitor_id", monitorID, "endpoint_id", notifier.EndpointID(), "error", err)
			d.enqueueRetry(ctx, monitorID, notifier.EndpointID(), notifier.EventType(), transition, retryDelay(err, d.notifyRetryInterval))
		}
	}
}

// routeDecision tells what a notifier's route does with a transition right now.
type routeDecision int

const (
	routeDeliver routeDecision = iota
	// routeQuiet blocks the delivery only because of quiet hours: it belongs after them.
	routeQuiet
	// routeSkip means the route does not want this monitor's event at all.
	routeSkip
)

// systemRouteDecision applies the per-kind route config. quietEnd is the end of the running
// quiet-hours window for routeQuiet.
func (d *Dispatcher) systemRouteDecision(ctx context.Context, eventType string, transition Transition, now time.Time) (routeDecision, time.Time) {
	kind := systemNotificationKind(eventType)
	if kind == "" {
		return routeDeliver, time.Time{}
	}
	src, ok := d.store.(notificationRouteSource)
	if !ok || src == nil {
		return routeDeliver, time.Time{}
	}
	configJSON, err := src.GetNotificationEndpointConfigJSON(ctx, kind)
	if err != nil {
		d.logger.Warn("load notification route config failed", "kind", kind, "error", err)
		return routeDeliver, time.Time{}
	}
	rt, err := route.Parse([]byte(configJSON))
	if err != nil {
		d.logger.Warn("parse notification route config failed", "kind", kind, "error", err)
		return routeDeliver, time.Time{}
	}
	severity := route.SeverityOf(string(transition.Previous), string(transition.Current), transition.Reminder)
	if rt.Matches(transition.Monitor.Group, transition.Monitor.ID, severity, now) {
		return routeDeliver, time.Time{}
	}
	if !rt.SuppressedByQuietHours(transition.Monitor.Group, transition.Monitor.ID, severity, now) {
		return routeSkip, time.Time{}
	}
	if end, ok := rt.QuietHoursEnd(now); ok {
		return routeQuiet, end
	}
	return routeQuiet, now.Add(d.notifyRetryInterval)
}

func systemNotificationKind(eventType string) string {
	switch eventType {
	case "status_transition_email":
		return "email"
	case "status_transition":
		return "matrix"
	case "status_transition_webpush":
		return "webpush"
	default:
		return ""
	}
}
