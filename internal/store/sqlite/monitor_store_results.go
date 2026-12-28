package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"goup/internal/monitor"
	"strings"
	"time"
)

const (
	listMonitorResultsDefaultLimit = 50
	listMonitorResultsMaxLimit     = 500
)

// ListMonitorResults returns a monitor's most recent raw results, newest first.
func (s *Store) ListMonitorResults(ctx context.Context, monitorID int64, limit int) ([]monitor.Result, error) {
	safeLimit := listMonitorResultsDefaultLimit
	if limit > 0 {
		safeLimit = limit
	}
	if safeLimit > listMonitorResultsMaxLimit {
		safeLimit = listMonitorResultsMaxLimit
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, monitor_id, checked_at, status, latency_ms, message,
	http_status_code, tls_valid, tls_not_after, tls_days_remaining, in_maintenance
FROM monitor_results
WHERE monitor_id = ?
ORDER BY checked_at DESC, id DESC
LIMIT ?
`, monitorID, safeLimit)
	if err != nil {
		if isMalformedSQLiteError(err) {
			return []monitor.Result{}, nil
		}
		return nil, fmt.Errorf("list monitor results: %w", err)
	}
	defer rows.Close()
	// Cap capacity with a constant so allocation size is not derived from request input.
	items := make([]monitor.Result, 0, listMonitorResultsMaxLimit)
	for rows.Next() {
		var (
			item             monitor.Result
			latencyMs        int
			httpStatus       sql.NullInt64
			tlsValid         sql.NullInt64
			tlsNotAfter      sql.NullTime
			tlsDaysRemaining sql.NullInt64
			inMaintenance    int
		)
		if err := rows.Scan(
			&item.ID, &item.MonitorID, &item.CheckedAt, &item.Status, &latencyMs, &item.Message,
			&httpStatus, &tlsValid, &tlsNotAfter, &tlsDaysRemaining, &inMaintenance,
		); err != nil {
			return nil, fmt.Errorf("scan monitor result: %w", err)
		}
		item.Latency = time.Duration(latencyMs) * time.Millisecond
		if httpStatus.Valid {
			v := int(httpStatus.Int64)
			item.HTTPStatusCode = &v
		}
		if tlsValid.Valid {
			v := tlsValid.Int64 == 1
			item.TLSValid = &v
		}
		if tlsNotAfter.Valid {
			t := tlsNotAfter.Time
			item.TLSNotAfter = &t
		}
		if tlsDaysRemaining.Valid {
			v := int(tlsDaysRemaining.Int64)
			item.TLSDaysRemaining = &v
		}
		item.InMaintenance = inMaintenance == 1
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate monitor results: %w", err)
	}
	return items, nil
}

// RecentMonitorStatuses returns the latest result statuses of a monitor, newest first.
func (s *Store) RecentMonitorStatuses(ctx context.Context, monitorID int64, limit int) ([]monitor.Status, error) {
	if limit <= 0 {
		limit = 1
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT status
FROM monitor_results
WHERE monitor_id = ?
  AND (checked_at <= ? OR id = (SELECT last_result_id FROM monitors WHERE id = ?))
ORDER BY checked_at DESC, id DESC
LIMIT ?
`, monitorID, time.Now().Add(latestResultFutureTolerance).UTC(), monitorID, limit)
	if err != nil {
		if isMalformedSQLiteError(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("list recent monitor statuses: %w", err)
	}
	defer rows.Close()
	statuses := make([]monitor.Status, 0, limit)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("scan recent monitor status: %w", err)
		}
		statuses = append(statuses, monitor.Status(strings.ToLower(strings.TrimSpace(raw))))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate recent monitor statuses: %w", err)
	}
	return statuses, nil
}

const listLatenciesQuery = `
SELECT latency_ms
FROM monitor_results
WHERE monitor_id = ? AND checked_at >= ? AND checked_at <= ? AND status IN ('up', 'degraded')
  AND in_maintenance = 0
`

// ListLatenciesSince returns non-maintenance up/degraded latencies (ms) since the given time.
func (s *Store) ListLatenciesSince(ctx context.Context, monitorID int64, since time.Time) ([]int, error) {
	rows, err := s.db.QueryContext(ctx, listLatenciesQuery, monitorID, since.UTC(), time.Now().Add(latestResultFutureTolerance).UTC())
	if err != nil {
		if isMalformedSQLiteError(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("list latencies: %w", err)
	}
	defer rows.Close()
	values := make([]int, 0, 256)
	for rows.Next() {
		var value int
		if err := rows.Scan(&value); err != nil {
			return nil, fmt.Errorf("scan latency: %w", err)
		}
		values = append(values, value)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate latencies: %w", err)
	}
	return values, nil
}

func isMalformedSQLiteError(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "database disk image is malformed")
}

func (s *Store) SaveMonitorResult(ctx context.Context, result monitor.Result) error {
	_, err := s.saveMonitorResult(ctx, result, false, "")
	s.noteResultSave(err)
	return err
}

func (s *Store) SaveMonitorResultIfCurrent(ctx context.Context, result monitor.Result, checkHash string) (bool, error) {
	saved, err := s.saveMonitorResult(ctx, result, true, checkHash)
	s.noteResultSave(err)
	return saved, err
}

func (s *Store) saveMonitorResult(ctx context.Context, result monitor.Result, currentOnly bool, checkHash string) (bool, error) {
	checkedAt := result.CheckedAt.UTC()
	if checkedAt.IsZero() {
		checkedAt = time.Now().UTC()
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin result transaction: %w", err)
	}
	defer tx.Rollback()

	if currentOnly {
		current, err := tx.ExecContext(ctx, `
UPDATE monitors SET last_result_id = last_result_id
WHERE id = ? AND enabled = 1`, result.MonitorID)
		if err != nil {
			return false, fmt.Errorf("check monitor result generation: %w", err)
		}
		affected, err := current.RowsAffected()
		if err != nil {
			return false, fmt.Errorf("check monitor result generation rows affected: %w", err)
		}
		if affected == 0 {
			return false, nil
		}
		row := tx.QueryRowContext(ctx, monitorSnapshotSelect+"WHERE m.id = ?", result.MonitorID)
		currentSnapshot, err := scanMonitorSnapshot(row)
		if err != nil {
			return false, fmt.Errorf("load current monitor result generation: %w", err)
		}
		if currentSnapshot.Monitor.CheckSettingsHash() != checkHash {
			return false, nil
		}
	}

	insertResult, err := tx.ExecContext(ctx, `
INSERT INTO monitor_results (
    monitor_id, checked_at, status, latency_ms, message,
    http_status_code, tls_valid, tls_not_after, tls_days_remaining, in_maintenance
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`, result.MonitorID, checkedAt, string(result.Status), int(result.Latency.Milliseconds()), strings.TrimSpace(result.Message), result.HTTPStatusCode, nullableBoolInt(result.TLSValid), result.TLSNotAfter, result.TLSDaysRemaining, boolToInt(result.InMaintenance))
	if err != nil {
		return false, fmt.Errorf("save monitor result: %w", err)
	}
	resultID, err := insertResult.LastInsertId()
	if err != nil {
		return false, fmt.Errorf("read monitor result id: %w", err)
	}

	if err := updateMonitorLatestResult(ctx, tx, resultID, result, checkedAt); err != nil {
		return false, err
	}
	if err := upsertHourlyRollup(ctx, tx, result.MonitorID, checkedAt, result.Status, int(result.Latency.Milliseconds()), result.InMaintenance); err != nil {
		return false, err
	}
	if err := upsertDailyRollup(ctx, tx, result.MonitorID, checkedAt, result.Status, int(result.Latency.Milliseconds()), result.InMaintenance); err != nil {
		return false, err
	}

	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit monitor result transaction: %w", err)
	}

	s.bumpDashboardRevision()
	return true, nil
}
