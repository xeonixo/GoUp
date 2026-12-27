package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestRemoteNodeTelemetryPersists(t *testing.T) {
	ctx := context.Background()
	cp, dir := openTestControlPlane(t)
	tenant, err := cp.CreateTenant(ctx, "acme", "Acme", filepath.Join(dir, "acme.db"))
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	node, _, err := cp.CreateRemoteNode(ctx, tenant.ID, "edge", 120)
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	if node.TelemetryPendingResults != nil || node.TelemetrySchedulerLagMS != nil || node.TelemetryChecksLastMinute != nil || node.TelemetryObservedAt != nil {
		t.Fatalf("new node must not carry telemetry: %+v", node)
	}

	observed := time.Now().UTC().Truncate(time.Second)
	if err := cp.UpdateRemoteNodeTelemetry(ctx, node.ID, 3, 250, 42, observed); err != nil {
		t.Fatalf("update telemetry: %v", err)
	}

	nodes, err := cp.ListRemoteNodesByTenant(ctx, tenant.ID)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("list: %v %d", err, len(nodes))
	}
	got := nodes[0]
	if got.TelemetryPendingResults == nil || *got.TelemetryPendingResults != 3 ||
		got.TelemetrySchedulerLagMS == nil || *got.TelemetrySchedulerLagMS != 250 ||
		got.TelemetryChecksLastMinute == nil || *got.TelemetryChecksLastMinute != 42 {
		t.Fatalf("unexpected telemetry values: %+v", got)
	}
	if got.TelemetryObservedAt == nil || !got.TelemetryObservedAt.Equal(observed) {
		t.Fatalf("observed at = %v, want %v", got.TelemetryObservedAt, observed)
	}

	// Zero values must survive (they are valid telemetry, not "absent").
	if err := cp.UpdateRemoteNodeTelemetry(ctx, node.ID, 0, 0, 0, observed); err != nil {
		t.Fatalf("update telemetry with zeros: %v", err)
	}
	byID, err := cp.GetRemoteNodeByTenantAndNodeID(ctx, tenant.ID, node.NodeID)
	if err != nil {
		t.Fatalf("get by node id: %v", err)
	}
	if byID.TelemetryPendingResults == nil || *byID.TelemetryPendingResults != 0 {
		t.Fatalf("zero pending must persist as reported: %+v", byID)
	}

	// Re-running the schema setup (migration path) must be idempotent and keep
	// the stored values.
	if err := cp.ensureRemoteNodesTable(ctx); err != nil {
		t.Fatalf("re-ensure table: %v", err)
	}
	nodes, err = cp.ListRemoteNodesByTenant(ctx, tenant.ID)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("list after re-ensure: %v %d", err, len(nodes))
	}
	if nodes[0].TelemetryPendingResults == nil || nodes[0].TelemetryObservedAt == nil {
		t.Fatalf("telemetry lost after re-ensure: %+v", nodes[0])
	}
}

func TestRemoteNodeTelemetryRejectsInvalidNodeID(t *testing.T) {
	ctx := context.Background()
	cp, _ := openTestControlPlane(t)
	if err := cp.UpdateRemoteNodeTelemetry(ctx, 0, 1, 1, 1, time.Now().UTC()); err == nil {
		t.Fatal("update with node id 0 must fail")
	}
	if err := cp.UpdateRemoteNodeTelemetry(ctx, -1, 1, 1, 1, time.Now().UTC()); err == nil {
		t.Fatal("update with negative node id must fail")
	}
}
