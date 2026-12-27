package monitor

import (
	"context"
	"time"
)

// Messages of heartbeat results; the ping handler uses the same texts as the checker.
const (
	HeartbeatMessageReceived = "Heartbeat received"
	HeartbeatMessageNone     = "No heartbeat received yet"
	HeartbeatMessageInWindow = "Heartbeat within the expected window"
	HeartbeatMessageFailed   = "Job reported a failure"
	// HeartbeatMessageClockSkew is reported when the stored ping lies in the future, e.g. after a
	// backward clock step. Such a ping is never treated as fresh.
	HeartbeatMessageClockSkew = "Heartbeat timestamp is in the future (clock skew)"
)

// MaxHeartbeatWindow bounds the ping window (period plus grace). The store validation has no
// upper limit yet, so this defensive clamp keeps deadline arithmetic from overflowing.
const MaxHeartbeatWindow = 10 * 365 * 24 * time.Hour

// HeartbeatChecker evaluates push monitors: instead of probing a target it checks whether the
// monitor's last ping (Monitor.LastHeartbeatAt, loaded with the snapshot) is recent enough.
// Interval is the expected ping period and Timeout the grace period on top of it.
type HeartbeatChecker struct {
	now func() time.Time
}

// HeartbeatDeadline is how long after the last ping (or after creation) a monitor may stay
// silent before it counts as down. Negative inputs are treated as zero and the sum is clamped to
// MaxHeartbeatWindow, so it can never overflow into a negative deadline.
func HeartbeatDeadline(item Monitor) time.Duration {
	interval, grace := item.Interval, item.Timeout
	if interval < 0 {
		interval = 0
	}
	if grace < 0 {
		grace = 0
	}
	switch {
	case interval >= MaxHeartbeatWindow:
		return MaxHeartbeatWindow
	case grace >= MaxHeartbeatWindow-interval:
		return MaxHeartbeatWindow
	}
	return interval + grace
}

func (c HeartbeatChecker) Check(_ context.Context, item Monitor) (result Result) {
	startedAt := time.Now()
	defer func() {
		result.Latency = time.Since(startedAt)
	}()

	now := time.Now()
	if c.now != nil {
		now = c.now()
	}
	now = now.UTC()
	result = Result{MonitorID: item.ID, CheckedAt: now}
	deadline := HeartbeatDeadline(item)

	if item.LastHeartbeatAt == nil {
		// Never pinged: the job gets one full period plus grace after the last edit (a monitor
		// switched to this kind or resumed from a pause starts a fresh window).
		since := item.UpdatedAt
		if since.Before(item.CreatedAt) {
			since = item.CreatedAt
		}
		silence := now.Sub(since)
		if silence < 0 {
			// The monitor's own timestamps lie in the future: report the clock problem instead
			// of inventing a fresh window.
			result.Status = StatusUnknown
			result.Message = HeartbeatMessageClockSkew
			return result
		}
		result.Message = HeartbeatMessageNone
		result.Status = StatusDown
		if silence <= deadline {
			result.Status = StatusUnknown
		}
		return result
	}

	silence := now.Sub(*item.LastHeartbeatAt)
	if silence < 0 {
		// A ping in the future can only be a clock problem (backward clock step). Clamping it to
		// "fresh" would hide the monitor for the length of the skew.
		result.Status = StatusUnknown
		result.Message = HeartbeatMessageClockSkew
		return result
	}
	switch {
	case silence > deadline:
		result.Status = StatusDown
		result.Message = "No heartbeat for " + FormatOutageDuration(silence)
	case item.LastHeartbeatFailed:
		result.Status = StatusDown
		result.Message = HeartbeatMessageFailed
	default:
		result.Status = StatusUp
		result.Message = HeartbeatMessageInWindow
	}
	return result
}
