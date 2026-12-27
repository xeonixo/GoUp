package remotenode

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"goup/internal/monitor"
)

// A backward clock step leaves every nextDue in the future of the new time: without
// re-deriving, the checks silently stop until the wall clock catches up again.
func TestBackwardClockStepReDerivesSchedule(t *testing.T) {
	before := time.Date(2026, 5, 11, 12, 0, 0, 0, time.UTC)
	agent, err := New(Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	agent.assignments[1] = assignedMonitorSpec{ID: 1, IntervalSeconds: 60}
	agent.schedule[1] = &remoteScheduleState{nextDue: before.Add(time.Minute)}

	// First sweep records the wall clock.
	if due := agent.dueAssignments(before); len(due) != 0 {
		t.Fatalf("nothing may be due yet, got %d", len(due))
	}

	// The clock jumps back by an hour: the schedule must be re-derived around the
	// new time (due again within one interval), not stay frozen an hour in the future.
	back := before.Add(-time.Hour)
	if due := agent.dueAssignments(back); len(due) != 0 {
		t.Fatalf("nothing is due in the same instant after re-derivation, got %d", len(due))
	}
	want := monitor.CascadedDueAtOrAfter(1, time.Minute, back)
	if got := agent.schedule[1].nextDue; !got.Equal(want) {
		t.Fatalf("nextDue = %s, want %s", got, want)
	}
	if agent.schedule[1].nextDue.Sub(back) > time.Minute {
		t.Fatalf("monitor stays frozen behind the stale schedule: nextDue %s at %s", agent.schedule[1].nextDue, back)
	}
	// It must actually run when the re-derived slot arrives.
	if due := agent.dueAssignments(agent.schedule[1].nextDue); len(due) != 1 {
		t.Fatalf("monitor must be due at its re-derived slot, got %d", len(due))
	}
}

// Steps within the tolerance (NTP slewing) must not re-derive anything.
func TestSmallBackwardStepKeepsSchedule(t *testing.T) {
	before := time.Date(2026, 5, 11, 12, 0, 0, 0, time.UTC)
	agent, err := New(Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	agent.assignments[1] = assignedMonitorSpec{ID: 1, IntervalSeconds: 60}
	farFuture := before.Add(10 * time.Minute)
	agent.schedule[1] = &remoteScheduleState{nextDue: farFuture}

	if due := agent.dueAssignments(before); len(due) != 0 {
		t.Fatalf("nothing may be due, got %d", len(due))
	}
	// Half a second backwards: within the tolerance, schedule untouched.
	if due := agent.dueAssignments(before.Add(-500 * time.Millisecond)); len(due) != 0 {
		t.Fatalf("small step must not make anything due, got %d", len(due))
	}
	if got := agent.schedule[1].nextDue; !got.Equal(farFuture) {
		t.Fatalf("small step re-derived the schedule: nextDue = %s, want %s", got, farFuture)
	}
}
