package monitor

import (
	"context"
)

// evaluateTransition decides whether the result changes the announced state. announced is the
// status the notification routes last learned about ("" when none was ever announced). settled is
// false while a failure is still waiting for its confirmation (confirm_after).
func (d *Dispatcher) evaluateTransition(ctx context.Context, snapshot Snapshot, result Result, announced Status, resultStored bool) (transition Transition, ok bool, settled bool) {
	if snapshot.Monitor.ConfirmAfter <= 1 {
		transition, ok = buildTransition(snapshot, announced, result)
		return transition, ok, true
	}
	statuses, err := d.store.RecentMonitorStatuses(ctx, snapshot.Monitor.ID, snapshot.Monitor.ConfirmAfter+1)
	if !resultStored {
		statuses = append([]Status{result.Status}, statuses...)
	}
	if err != nil {
		d.logger.Warn("load recent monitor statuses failed", "monitor_id", snapshot.Monitor.ID, "error", err)
		if !resultStored {
			return Transition{}, false, false
		}
		transition, ok = buildTransition(snapshot, announced, result)
		return transition, ok, true
	}
	if !resultStored {
		streak := 0
		if isFailureStatus(result.Status) {
			streak = consecutiveFailures(statuses)
			key := dispatchLockKey(d.lockNamespace, snapshot.Monitor.ID)
			if state, ok := loadMemoryDispatchState(key); ok && state.failureStreakValid {
				streak = state.failureStreak + 1
			}
			updateMemoryFailureStreak(key, snapshot, streak)
			statuses = make([]Status, streak)
			for i := range statuses {
				statuses[i] = result.Status
			}
		} else {
			// Only a streak needs a reset. A record for every healthy monitor would push the
			// announced states of real outages out of the bounded memory.
			key := dispatchLockKey(d.lockNamespace, snapshot.Monitor.ID)
			if _, ok := loadMemoryDispatchState(key); ok || consecutiveFailures(statuses[1:]) > 0 {
				updateMemoryFailureStreak(key, snapshot, 0)
			}
		}
	}
	if len(statuses) == 0 {
		transition, ok = buildTransition(snapshot, announced, result)
		return transition, ok, true
	}
	return buildConfirmedTransition(snapshot, announced, result, statuses, snapshot.Monitor.ConfirmAfter)
}

func isFailureStatus(status Status) bool {
	return status == StatusDown || status == StatusDegraded
}

func consecutiveFailures(statuses []Status) int {
	count := 0
	for _, status := range statuses {
		if !isFailureStatus(status) {
			break
		}
		count++
	}
	return count
}

func newStatusTransition(snapshot Snapshot, previous Status, result Result) Transition {
	return Transition{
		Monitor:      snapshot.Monitor,
		Previous:     previous,
		Current:      result.Status,
		CheckedAt:    result.CheckedAt,
		ResultDetail: result.Message,
	}
}

// buildConfirmedTransition implements flapping protection. statuses are the latest result
// statuses, newest first, with statuses[0] being the current result (already saved). A failure is
// announced once confirm consecutive failed results were seen. Recovery is immediate, but only
// from an announced state: a failure that never made it past the confirmation stays silent.
func buildConfirmedTransition(snapshot Snapshot, announced Status, result Result, statuses []Status, confirm int) (Transition, bool, bool) {
	switch {
	case result.Status == StatusUp:
		// The announced status is the truth: whatever the routes were told, leaving it is
		// news. A failure that never reached them keeps announced at "up", so its recovery
		// stays silent.
		if announced == "" || announced == StatusUp || !snapshot.Monitor.NotifyOnRecovery {
			return Transition{}, false, true
		}
		return newStatusTransition(snapshot, announced, result), true, true
	case !isFailureStatus(result.Status):
		transition, ok := buildTransition(snapshot, announced, result)
		return transition, ok, true
	}

	streak := consecutiveFailures(statuses)
	if announced == "" {
		// A new monitor: nothing to compare against until the failure is confirmed.
		if streak < confirm {
			return Transition{}, false, false
		}
		return newStatusTransition(snapshot, StatusUnknown, result), true, true
	}
	if isFailureStatus(announced) {
		// The outage is known; only a change between failure states is news.
		if announced == result.Status {
			return Transition{}, false, true
		}
		return newStatusTransition(snapshot, announced, result), true, true
	}
	// Up or unknown before the streak: measure the streak against the confirmation threshold.
	if streak < confirm {
		return Transition{}, false, false
	}
	return newStatusTransition(snapshot, announced, result), true, true
}

func buildTransition(snapshot Snapshot, announced Status, result Result) (Transition, bool) {
	if announced == "" {
		// Nothing was announced yet: a first failure is news, a first healthy result is only
		// the baseline.
		if !isFailureStatus(result.Status) {
			return Transition{}, false
		}
		return newStatusTransition(snapshot, StatusUnknown, result), true
	}
	if announced == result.Status {
		return Transition{}, false
	}
	if result.Status == StatusUp && !snapshot.Monitor.NotifyOnRecovery {
		return Transition{}, false
	}
	return newStatusTransition(snapshot, announced, result), true
}
