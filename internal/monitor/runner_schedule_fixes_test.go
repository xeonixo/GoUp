package monitor

import (
	"io"
	"log/slog"
	"testing"
	"time"
)

// TestRunnerResumesAfterClockStepBack covers a host that boots with a wrong clock and is corrected
// backwards: the wall-clock next due time lies hours ahead and must not stop the monitor.
func TestRunnerResumesAfterClockStepBack(t *testing.T) {
	r := NewRunner(slog.New(slog.NewTextHandler(io.Discard, nil)), &runnerTestStore{})
	now := time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)
	r.schedule[1] = &monitorScheduleState{interval: time.Minute, nextDue: now.Add(2 * time.Hour)}

	r.dueSnapshots([]Snapshot{{
		Monitor:    Monitor{ID: 1, Kind: KindHTTPS, Interval: time.Minute, Enabled: true},
		LastResult: &Result{Status: StatusUp, CheckedAt: now.Add(-time.Minute)},
	}}, now)
	nextDue := r.schedule[1].nextDue
	if nextDue.After(now.Add(time.Minute)) {
		t.Fatalf("next due = %s, want the monitor resumed within one interval after the clock step", nextDue)
	}
}

// TestRunnerChecksNeverCheckedMonitorImmediately covers a newly created monitor with a daily
// interval: it is checked right away instead of showing "unknown" until its hashed slot.
func TestRunnerChecksNeverCheckedMonitorImmediately(t *testing.T) {
	r := NewRunner(slog.New(slog.NewTextHandler(io.Discard, nil)), &runnerTestStore{})
	now := time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC)

	due := r.dueSnapshots([]Snapshot{{
		Monitor: Monitor{ID: 1, Kind: KindHTTPS, Interval: 24 * time.Hour, Enabled: true},
	}}, now)
	if len(due) != 1 {
		t.Fatalf("due checks = %d, want the never-checked monitor checked now", len(due))
	}
	if !due[0].dueAt.Equal(now) {
		t.Fatalf("due at = %s, want %s", due[0].dueAt, now)
	}
}
