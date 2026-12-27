package app

import (
	"context"
	"testing"
	"time"

	"goup/internal/monitor"
)

// TestUnknownMarkerBeatsFutureResultOfForwardClock covers a node whose clock runs ahead: its last
// result is stamped in the future, and the unknown marking must still count as the newer result.
func TestUnknownMarkerBeatsFutureResultOfForwardClock(t *testing.T) {
	env := newHeartbeatTestEnv(t)
	ctx := context.Background()
	now := time.Now().UTC()
	monitorID := env.createAssignedMonitor(t, "web", time.Minute)
	// Accepted future skew of the report path.
	if err := env.appStore.SaveMonitorResult(ctx, monitor.Result{
		MonitorID: monitorID, CheckedAt: now.Add(5 * time.Minute), Status: monitor.StatusUp, Message: "ok",
	}); err != nil {
		t.Fatalf("save result: %v", err)
	}

	if err := env.cp.TouchRemoteNodeLastSeen(ctx, env.node.ID, now); err != nil {
		t.Fatalf("touch last seen: %v", err)
	}
	env.app.checkRemoteNodesHeartbeat(ctx) // seed the node as online
	if err := env.cp.TouchRemoteNodeLastSeen(ctx, env.node.ID, now.Add(-time.Hour)); err != nil {
		t.Fatalf("touch last seen: %v", err)
	}
	env.app.checkRemoteNodesHeartbeat(ctx) // node went offline: mark its monitors unknown

	if got := env.lastResultStatus(t, monitorID); got != monitor.StatusUnknown {
		t.Fatalf("monitor status = %q, want unknown after the node died", got)
	}
}
