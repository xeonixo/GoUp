package sqlite

import (
	"context"
	"errors"
	"fmt"
	"time"
)

func (s *ControlPlaneStore) ensureRemoteNodeTelemetryColumns(ctx context.Context) error {
	columns := []struct{ name, ddl string }{
		{"telemetry_pending_results", `ALTER TABLE remote_nodes ADD COLUMN telemetry_pending_results INTEGER`},
		{"telemetry_scheduler_lag_ms", `ALTER TABLE remote_nodes ADD COLUMN telemetry_scheduler_lag_ms INTEGER`},
		{"telemetry_checks_last_minute", `ALTER TABLE remote_nodes ADD COLUMN telemetry_checks_last_minute INTEGER`},
		{"telemetry_observed_at", `ALTER TABLE remote_nodes ADD COLUMN telemetry_observed_at DATETIME`},
	}
	for _, column := range columns {
		hasColumn, err := s.tableHasColumn(ctx, "remote_nodes", column.name)
		if err != nil {
			return fmt.Errorf("inspect remote_nodes %s column: %w", column.name, err)
		}
		if hasColumn {
			continue
		}
		if _, err := s.db.ExecContext(ctx, column.ddl); err != nil {
			return fmt.Errorf("add remote_nodes %s column: %w", column.name, err)
		}
	}
	return nil
}

// UpdateRemoteNodeTelemetry stores the latest poll telemetry a node reported
// (pending report buffer size, scheduler lag and completed checks per minute).
// Absent values are passed as zero; a zero observation time defaults to now.
// Agents that never advertise poll telemetry simply never call this.
func (s *ControlPlaneStore) UpdateRemoteNodeTelemetry(ctx context.Context, nodeInternalID int64, pendingResults, schedulerLagMS, checksLastMinute int64, observedAt time.Time) error {
	if nodeInternalID <= 0 {
		return errors.New("node id is required")
	}
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}
	if _, err := s.db.ExecContext(ctx, `
UPDATE remote_nodes
SET telemetry_pending_results = ?,
	telemetry_scheduler_lag_ms = ?,
	telemetry_checks_last_minute = ?,
	telemetry_observed_at = ?
WHERE id = ?
`, pendingResults, schedulerLagMS, checksLastMinute, observedAt.UTC(), nodeInternalID); err != nil {
		return fmt.Errorf("update remote node telemetry: %w", err)
	}
	return nil
}
