package monitor

import (
	"context"
	"errors"
	"log/slog"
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
}

func NewDispatcher(logger *slog.Logger, store Store, notifiers ...Notifier) *Dispatcher {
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
var monitorDispatchLocks sync.Map // map[int64]*sync.Mutex

// lockMonitorDispatch locks the side effects of one monitor and returns the release function.
func lockMonitorDispatch(monitorID int64) func() {
	value, _ := monitorDispatchLocks.LoadOrStore(monitorID, &sync.Mutex{})
	mu := value.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// LockMonitorDispatch exposes the per-monitor dispatch lock for callers outside this
// package that persist results and state directly (manual "check now"). Acquire it
// before saving and hold it until every state write is done.
func LockMonitorDispatch(monitorID int64) func() { return lockMonitorDispatch(monitorID) }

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

func (d *Dispatcher) processResult(ctx context.Context, snapshot Snapshot, result Result, handling resultHandling) bool {
	now := d.now()
	inMaintenance := d.inMaintenance(ctx, snapshot.Monitor, now)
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
				return false
			}
			if !saved {
				d.logger.Info("heartbeat result generation changed: state and notifications skipped",
					"monitor_id", snapshot.Monitor.ID,
					"checked_at", result.CheckedAt.UTC().Format(time.RFC3339Nano),
				)
				return true
			}
		} else if err := d.store.SaveMonitorResult(ctx, result); err != nil {
			d.logger.Error("save monitor result failed", "monitor_id", snapshot.Monitor.ID, "error", err)
			return false
		}
	}

	// The lock is taken after the save so the history stays monotonic, and it is held from the
	// freshness re-read below through the last state, incident and notification side effect: a
	// result that saves while this one holds the lock waits here, and a result that saved before
	// this one was dispatched has already advanced the latest columns.
	unlock := lockMonitorDispatch(snapshot.Monitor.ID)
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

	// Downtime inside a maintenance window must not open incidents or state events; a recovery
	// still closes an incident that was already open.
	if !inMaintenance || result.Status == StatusUp {
		if err := d.store.RecordMonitorState(ctx, snapshot.Monitor.ID, result.Status, result.Message, result.CheckedAt); err != nil {
			d.logger.Error("record monitor state failed", "monitor_id", snapshot.Monitor.ID, "error", err)
		}
	}

	// The outage ended (or changed character): the next down alert starts a new reminder series.
	if result.Status != StatusDown && snapshot.Monitor.LastAlertAt != nil {
		if err := d.store.SetMonitorLastAlert(ctx, snapshot.Monitor.ID, nil); err != nil {
			d.logger.Error("clear last alert failed", "monitor_id", snapshot.Monitor.ID, "error", err)
		}
	}

	transition, hasTransition, settled := d.evaluateTransition(ctx, snapshot, result)

	// Inside a maintenance window nothing is announced. The status from before the window is
	// kept as the catch-up marker (shared with mute), so one summary follows afterwards if the
	// status differs.
	if inMaintenance {
		if hasTransition {
			d.recordSuppressed(ctx, transition, "maintenance")
		}
		if snapshot.Monitor.MuteStartStatus == "" && snapshot.LastResult != nil {
			if err := d.store.SetMonitorMuteStartStatus(ctx, snapshot.Monitor.ID, snapshot.LastResult.Status); err != nil {
				d.logger.Error("set maintenance catch-up marker failed", "monitor_id", snapshot.Monitor.ID, "error", err)
			}
		}
		return true
	}

	// Muted monitors still record results and state changes; only notifications are skipped,
	// but the suppressed transition is logged and a catch-up is sent once the mute is over.
	if snapshot.Monitor.IsMuted(now) {
		if hasTransition {
			d.recordSuppressed(ctx, transition, "muted")
		}
		return true
	}

	if start := snapshot.Monitor.MuteStartStatus; start != "" {
		if !settled {
			// An unconfirmed failure: decide on the catch-up with a later result.
			return true
		}
		if err := d.store.ClearMonitorMuteStartStatus(ctx, snapshot.Monitor.ID); err != nil {
			d.logger.Error("clear mute catch-up marker failed", "monitor_id", snapshot.Monitor.ID, "error", err)
		}
		// The catch-up replaces any regular transition of this very check.
		hasTransition = false
		if result.Status != start && !(result.Status == StatusUp && !snapshot.Monitor.NotifyOnRecovery) {
			transition = Transition{
				Monitor:      snapshot.Monitor,
				Previous:     start,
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
		if transition.Current == StatusDown {
			d.markAlerted(ctx, transition.Monitor.ID, now)
		}
		return true
	}

	if settled {
		d.maybeRemind(ctx, snapshot, result, now)
	}
	return true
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

func (d *Dispatcher) markAlerted(ctx context.Context, monitorID int64, at time.Time) {
	at = at.UTC()
	if err := d.store.SetMonitorLastAlert(ctx, monitorID, &at); err != nil {
		d.logger.Error("record last alert failed", "monitor_id", monitorID, "error", err)
	}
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
	if snapshot.LastResult == nil || snapshot.LastResult.Status != StatusDown {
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

	d.markAlerted(ctx, snapshot.Monitor.ID, now)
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
	for _, notifier := range d.notifiers {
		if notifier == nil || !notifier.Enabled() {
			continue
		}

		if fanout, ok := notifier.(FanoutNotifier); ok {
			d.dispatchFanoutTransition(ctx, monitorID, fanout, transition)
			continue
		}

		if !d.systemRouteMatches(ctx, notifier.EventType(), transition) {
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
			d.enqueueRetry(ctx, monitorID, notifier.EndpointID(), notifier.EventType(), transition)
		}
	}
}

func (d *Dispatcher) systemRouteMatches(ctx context.Context, eventType string, transition Transition) bool {
	kind := systemNotificationKind(eventType)
	if kind == "" {
		return true
	}
	src, ok := d.store.(notificationRouteSource)
	if !ok || src == nil {
		return true
	}
	configJSON, err := src.GetNotificationEndpointConfigJSON(ctx, kind)
	if err != nil {
		d.logger.Warn("load notification route config failed", "kind", kind, "error", err)
		return true
	}
	rt, err := route.Parse([]byte(configJSON))
	if err != nil {
		d.logger.Warn("parse notification route config failed", "kind", kind, "error", err)
		return true
	}
	severity := route.SeverityOf(string(transition.Previous), string(transition.Current), transition.Reminder)
	return rt.Matches(transition.Monitor.Group, transition.Monitor.ID, severity, d.now())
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
