package monitor

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// retryAfterError is implemented by notifiers that can say when their channel accepts deliveries
// again (HTTP 429 with Retry-After or retry_after_ms).
type retryAfterError interface {
	RetryAfter() time.Duration
}

const maxNotificationRetryDelay = time.Hour

const retryDroppedPaused = "superseded: monitor is paused"

// retryDelay returns the delay a failed delivery asked for, or the default retry interval.
func retryDelay(err error, fallback time.Duration) time.Duration {
	var rateLimited retryAfterError
	if errors.As(err, &rateLimited) {
		if wait := rateLimited.RetryAfter(); wait > 0 {
			return min(wait, maxNotificationRetryDelay)
		}
	}
	return fallback
}

func (d *Dispatcher) enqueueRetry(ctx context.Context, monitorID, endpointID int64, eventType string, transition Transition, delay time.Duration) {
	d.enqueueRetryAt(ctx, monitorID, endpointID, eventType, transition, d.now().UTC().Add(delay))
}

func (d *Dispatcher) enqueueRetryAt(ctx context.Context, monitorID, endpointID int64, eventType string, transition Transition, nextAttemptAt time.Time) {
	if d.notifyMaxRetries <= 0 {
		return
	}
	retryParams := NotificationRetryParams{
		MonitorID:     monitorID,
		EndpointID:    endpointID,
		EventType:     eventType,
		Transition:    transition,
		MaxAttempts:   d.notifyMaxRetries,
		NextAttemptAt: nextAttemptAt.UTC(),
	}
	if enqErr := d.store.EnqueueNotificationRetry(ctx, retryParams); enqErr != nil {
		d.logger.Error("enqueue notification retry failed", "monitor_id", monitorID, "endpoint_id", endpointID, "error", enqErr)
	}
}

func (d *Dispatcher) dispatchFanoutTransition(ctx context.Context, monitorID int64, notifier FanoutNotifier, transition Transition) {
	notifyCtx, notifyCancel := context.WithTimeout(ctx, FanoutDeliveryTimeout)
	results, err := notifier.NotifyAll(notifyCtx, transition)
	notifyCancel()
	if errors.Is(err, ErrNoRecipients) {
		return
	}
	if err != nil {
		d.logger.Error("send fanout notification failed", "monitor_id", monitorID, "event_type", notifier.EventType(), "error", err)
		return
	}
	for _, result := range results {
		if result.EndpointID <= 0 {
			continue
		}
		var deliveredAt *time.Time
		errorMessage := ""
		if result.Error == nil {
			now := time.Now().UTC()
			deliveredAt = &now
		} else {
			errorMessage = result.Error.Error()
		}

		if recordErr := d.store.RecordNotificationEvent(ctx, monitorID, result.EndpointID, notifier.EventType(), deliveredAt, errorMessage); recordErr != nil {
			d.logger.Error("record notification event failed", "monitor_id", monitorID, "endpoint_id", result.EndpointID, "error", recordErr)
		}
		if result.Error != nil {
			d.enqueueRetry(ctx, monitorID, result.EndpointID, notifier.EventType(), transition, retryDelay(result.Error, d.notifyRetryInterval))
		}
	}
}

// RunRetries periodically resends queued notifications until ctx ends.
func (d *Dispatcher) RunRetries(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	d.dispatchDueRetries(ctx) // alerts that became due while GoUp was not running
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.dispatchDueRetries(ctx)
		}
	}
}

func (d *Dispatcher) dispatchDueRetries(ctx context.Context) {
	due, err := d.store.ListDueNotificationRetries(ctx, time.Now().UTC(), 50)
	if err != nil {
		d.logger.Error("list due notification retries failed", "error", err)
		return
	}
	for _, retry := range due {
		d.dispatchRetry(ctx, retry)
	}
}

// retrySuperseded reports whether the monitor's current status no longer matches the status the
// queued notification announces, so resending it would be misleading.
func (d *Dispatcher) retrySuperseded(ctx context.Context, retry NotificationRetry) (bool, string, Snapshot) {
	snapshot, err := d.store.GetMonitorSnapshot(ctx, retry.Transition.Monitor.ID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return true, "monitor no longer exists", Snapshot{}
		}
		d.logger.Warn("load monitor for notification retry failed", "retry_id", retry.ID, "error", err)
		return false, "", Snapshot{}
	}
	snapshot = d.flushMemoryDispatchState(ctx, snapshot)
	if announced := snapshot.announcedStatus(); announced != retry.Transition.Current {
		return true, "superseded: monitor announced status is " + string(announced), snapshot
	}
	if checker, ok := d.store.(DeliveredNotificationChecker); ok {
		newer, err := checker.HasDeliveredNotificationSince(ctx, retry.Transition.Monitor.ID, retry.EndpointID, retry.EventType, retry.QueuedAt)
		if err != nil {
			d.logger.Warn("check delivered notifications for retry failed", "retry_id", retry.ID, "error", err)
		} else if newer {
			return true, "superseded: a newer notification was already delivered", snapshot
		}
	}
	// A queued alert must not reach the user after they muted the monitor or the outage moved
	// into a maintenance window; a queued reminder additionally dies with the reminders.
	now := d.now()
	if snapshot.Monitor.IsMuted(now) {
		return true, "superseded: monitor is muted", snapshot
	}
	if d.inMaintenance(ctx, snapshot.Monitor, now) {
		return true, "superseded: monitor is in maintenance", snapshot
	}
	if !snapshot.Monitor.Enabled {
		return true, retryDroppedPaused, snapshot
	}
	if retry.Transition.Reminder && snapshot.Monitor.RemindEveryMinutes <= 0 {
		return true, "superseded: reminders are off", snapshot
	}
	return false, "", snapshot
}

func (d *Dispatcher) shouldRestoreAnnouncedStatus(ctx context.Context, retry NotificationRetry) bool {
	checker, ok := d.store.(DeliveredNotificationChecker)
	if !ok {
		return true
	}
	since := retry.QueuedAt.Add(-dispatchTailTimeout)
	if retry.Transition.CheckedAt.After(since) {
		since = retry.Transition.CheckedAt
	}
	delivered, err := checker.HasDeliveredNotificationSince(ctx, retry.Transition.Monitor.ID, 0, "", since)
	if err != nil {
		d.logger.Warn("check delivered notifications before restoring announced status failed", "retry_id", retry.ID, "error", err)
		return false
	}
	return !delivered
}

func (d *Dispatcher) dispatchRetry(ctx context.Context, retry NotificationRetry) {
	// Keep the currency check, delivery and retry state writes in the same
	// per-monitor critical section as result processing.
	unlock := lockMonitorDispatch(d.lockNamespace, retry.Transition.Monitor.ID)
	defer unlock()

	var notifier Notifier
	var fanout FanoutNotifier
	for _, n := range d.notifiers {
		if n == nil || !n.Enabled() || n.EventType() != retry.EventType {
			continue
		}
		if candidate, ok := n.(FanoutNotifier); ok {
			fanout = candidate
			break
		}
		if n.EndpointID() == retry.EndpointID {
			notifier = n
			break
		}
	}
	if notifier == nil && fanout == nil {
		if err := d.store.UpdateNotificationRetry(ctx, retry.ID, false, "notifier not found", time.Time{}, true); err != nil {
			d.logger.Error("abandon notification retry failed", "retry_id", retry.ID, "error", err)
		}
		d.logger.Warn("notification retry abandoned: notifier not found", "retry_id", retry.ID, "endpoint_id", retry.EndpointID)
		return
	}

	if stale, reason, snapshot := d.retrySuperseded(ctx, retry); stale {
		// A queued alert dropped by a mute or a window was never delivered: keep a marker so the
		// summary after the mute or window still describes the change.
		if snapshot.Monitor.ID > 0 {
			now := d.now()
			if snapshot.Monitor.IsMuted(now) || d.inMaintenance(ctx, snapshot.Monitor, now) {
				droppedForSuppression := reason == "superseded: monitor is muted" || reason == "superseded: monitor is in maintenance"
				restorePrevious := true
				if droppedForSuppression && !retry.Transition.Reminder {
					restorePrevious = d.shouldRestoreAnnouncedStatus(ctx, retry)
					if restorePrevious {
						snapshot.Monitor.AnnouncedStatus = retry.Transition.Previous
						d.setAnnouncedStatus(ctx, snapshot, retry.Transition.Previous)
					}
				}
				marker := retry.Transition.Previous
				if droppedForSuppression && !retry.Transition.Reminder && !restorePrevious {
					marker = snapshot.announcedStatus()
				}
				d.markSuppressed(ctx, snapshot, marker)
			} else if reason == retryDroppedPaused && !retry.Transition.Reminder {
				if d.shouldRestoreAnnouncedStatus(ctx, retry) {
					d.setAnnouncedStatus(ctx, snapshot, retry.Transition.Previous)
				}
			}
		}
		if err := d.store.SupersedeNotificationRetry(ctx, retry.ID, reason); err != nil {
			d.logger.Error("supersede notification retry failed", "retry_id", retry.ID, "error", err)
		}
		d.logger.Info("notification retry dropped: "+reason, "retry_id", retry.ID, "monitor_id", retry.Transition.Monitor.ID)
		return
	}

	if fanout == nil {
		decision, quietEnd := d.systemRouteDecision(ctx, retry.EventType, retry.Transition, d.now())
		switch decision {
		case routeSkip:
			if err := d.store.SupersedeNotificationRetry(ctx, retry.ID, "superseded: the route no longer matches"); err != nil {
				d.logger.Error("supersede notification retry failed", "retry_id", retry.ID, "error", err)
			}
			return
		case routeQuiet:
			// Quiet hours: keep the alert queued for their end without using up an attempt.
			if err := d.store.RescheduleNotificationRetry(ctx, retry.ID, "quiet hours", quietEnd); err != nil {
				d.logger.Error("reschedule notification retry failed", "retry_id", retry.ID, "error", err)
			}
			return
		}
	}

	notifyTimeout := 5 * time.Second
	if fanout != nil {
		notifyTimeout = FanoutDeliveryTimeout
	}
	notifyCtx, cancel := context.WithTimeout(ctx, notifyTimeout)
	var err error
	if fanout != nil {
		err = fanout.NotifyEndpoint(notifyCtx, retry.EndpointID, retry.Transition)
	} else {
		err = notifier.Notify(notifyCtx, retry.Transition)
	}
	cancel()

	if errors.Is(err, ErrNoRecipients) {
		// No recipients configured — treat as success, no point retrying.
		if updateErr := d.store.UpdateNotificationRetry(ctx, retry.ID, true, "", time.Time{}, false); updateErr != nil {
			d.logger.Error("update notification retry failed", "retry_id", retry.ID, "error", updateErr)
		}
		return
	}

	now := d.now().UTC()
	var rateLimited retryAfterError
	if err != nil && errors.As(err, &rateLimited) && rateLimited.RetryAfter() > 0 {
		wait := min(rateLimited.RetryAfter(), maxNotificationRetryDelay)
		// The channel asked us to wait: postpone without using up an attempt, so a burst on a
		// rate-limited channel does not abandon the alerts of the last monitors in it.
		if reschedErr := d.store.RescheduleNotificationRetry(ctx, retry.ID, err.Error(), now.Add(wait)); reschedErr != nil {
			d.logger.Error("reschedule notification retry failed", "retry_id", retry.ID, "error", reschedErr)
		}
		d.logger.Warn("notification retry postponed by channel rate limit", "retry_id", retry.ID, "endpoint_id", retry.EndpointID, "wait_ms", wait.Milliseconds())
		return
	}

	succeeded := err == nil
	exhausted := !succeeded && (retry.AttemptCount+1) >= retry.MaxAttempts
	abandoned := exhausted && (retry.Transition.Reminder || (retry.Transition.Current == StatusUp && now.Sub(retry.QueuedAt) >= 24*time.Hour))
	nextAttemptAt := now.Add(d.notifyRetryInterval)
	if exhausted && !abandoned {
		nextAttemptAt = now.Add(time.Hour)
	}

	errMsg := ""
	if err != nil {
		errMsg = err.Error()
	}

	if updateErr := d.store.UpdateNotificationRetry(ctx, retry.ID, succeeded, errMsg, nextAttemptAt, abandoned); updateErr != nil {
		d.logger.Error("update notification retry failed", "retry_id", retry.ID, "error", updateErr)
	}

	if succeeded {
		if recErr := d.store.RecordNotificationEvent(ctx, retry.Transition.Monitor.ID, retry.EndpointID, retry.EventType, &now, ""); recErr != nil {
			d.logger.Error("record retry success event failed", "retry_id", retry.ID, "error", recErr)
		}
		d.logger.Info("notification retry succeeded", "retry_id", retry.ID, "endpoint_id", retry.EndpointID, "attempt", retry.AttemptCount+1)
	} else if abandoned {
		d.logger.Warn("notification retry abandoned after max attempts", "retry_id", retry.ID, "endpoint_id", retry.EndpointID, "attempts", retry.AttemptCount+1)
	} else {
		d.logger.Warn("notification retry failed, will retry", "retry_id", retry.ID, "endpoint_id", retry.EndpointID, "attempt", retry.AttemptCount+1, "error", err)
	}
}
