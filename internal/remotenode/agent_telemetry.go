package remotenode

import (
	"sync"
	"time"
)

// telemetryWindow is the rolling 60s window of check completion timestamps
// behind the poll_telemetry "checks_last_minute" value.
type telemetryWindow struct {
	mu    sync.Mutex
	times []time.Time
}

func (w *telemetryWindow) record(at time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.times = append(w.times, at)
	w.trimLocked(at.Add(-time.Minute))
}

func (w *telemetryWindow) countLastMinute(now time.Time) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.trimLocked(now.Add(-time.Minute))
	return len(w.times)
}

func (w *telemetryWindow) trimLocked(cutoff time.Time) {
	kept := w.times[:0]
	for _, at := range w.times {
		if !at.Before(cutoff) {
			kept = append(kept, at)
		}
	}
	w.times = kept
}

// schedulerLagMS reports how many milliseconds the oldest due-but-not-yet-
// dispatched check is overdue: the maximum of now-nextDue over all assignments
// that are due and not in flight, floored at 0. Returns 0 when nothing is due.
func (a *Agent) schedulerLagMS(now time.Time) int64 {
	a.scheduleMu.Lock()
	defer a.scheduleMu.Unlock()
	var maxLag time.Duration
	for monitorID := range a.assignments {
		state := a.schedule[monitorID]
		if state == nil || state.inFlight || state.nextDue.After(now) {
			continue
		}
		if lag := now.Sub(state.nextDue); lag > maxLag {
			maxLag = lag
		}
	}
	return maxLag.Milliseconds()
}
