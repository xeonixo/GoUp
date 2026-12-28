package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"goup/internal/monitor"
	"strings"
	"time"
)

func (s *Store) ListMonitorSnapshots(ctx context.Context) ([]monitor.Snapshot, error) {
	snapshots, err := s.listMonitorSnapshotsWithResults(ctx)
	if err == nil {
		return snapshots, nil
	}
	if !isMalformedSQLiteError(err) {
		return nil, err
	}

	return s.listMonitorSnapshotsWithoutResults(ctx)
}

// ListMonitorSnapshotsByIDs loads snapshots for the given monitor IDs only.
// The remote node report path needs the previous results of a handful of
// monitors; loading the whole tenant there wastes memory and locks.
func (s *Store) ListMonitorSnapshotsByIDs(ctx context.Context, ids []int64) ([]monitor.Snapshot, error) {
	uniqueIDs := dedupeMonitorIDs(ids)
	if len(uniqueIDs) == 0 {
		return []monitor.Snapshot{}, nil
	}
	snapshots, err := s.listMonitorSnapshotsByIDsWithResults(ctx, uniqueIDs)
	if err == nil {
		return snapshots, nil
	}
	if !isMalformedSQLiteError(err) {
		return nil, err
	}
	return s.listMonitorSnapshotsByIDsWithoutResults(ctx, uniqueIDs)
}

// monitorSnapshotByIDsChunk keeps one IN (...) query below SQLite's variable
// limit, independent of the driver build settings.
const monitorSnapshotByIDsChunk = 500

func dedupeMonitorIDs(ids []int64) []int64 {
	seen := make(map[int64]struct{}, len(ids))
	unique := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	return unique
}

func monitorIDFilterClause(ids []int64) (string, []any) {
	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = "?"
		args[i] = id
	}
	return "WHERE m.id IN (" + strings.Join(placeholders, ",") + ") ", args
}

func (s *Store) listMonitorSnapshotsByIDsWithResults(ctx context.Context, ids []int64) ([]monitor.Snapshot, error) {
	snapshots := make([]monitor.Snapshot, 0, len(ids))
	for start := 0; start < len(ids); start += monitorSnapshotByIDsChunk {
		end := min(start+monitorSnapshotByIDsChunk, len(ids))
		where, args := monitorIDFilterClause(ids[start:end])
		rows, err := s.db.QueryContext(ctx, monitorSnapshotSelect+where+"ORDER BY m.sort_order ASC, m.id ASC", args...)
		if err != nil {
			return nil, fmt.Errorf("list monitors by ids: %w", err)
		}
		for rows.Next() {
			snapshot, err := scanMonitorSnapshot(rows)
			if err != nil {
				rows.Close()
				return nil, err
			}
			snapshots = append(snapshots, snapshot)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, fmt.Errorf("iterate monitors by ids: %w", err)
		}
		rows.Close()
	}
	return snapshots, nil
}

const monitorSnapshotFallbackSelect = `
SELECT
	id,
	name,
	group_name,
	sort_order,
	executor_kind,
	executor_ref,
	kind,
	target,
	interval_seconds,
	timeout_seconds,
	enabled,
	tls_mode,
	expected_status_code,
	expected_text,
	notify_on_recovery,
	retry_count,
	retry_interval_seconds,
	muted_until,
	cert_warning_days,
	confirm_after,
	mute_start_status,
	announced_status,
	remind_every_minutes,
	last_alert_at,
	created_at,
	updated_at,
	heartbeat_token,
	last_heartbeat_at,
	last_heartbeat_ok,
	COALESCE(config_json, '{}')
FROM monitors
`

func (s *Store) listMonitorSnapshotsByIDsWithoutResults(ctx context.Context, ids []int64) ([]monitor.Snapshot, error) {
	snapshots := make([]monitor.Snapshot, 0, len(ids))
	for start := 0; start < len(ids); start += monitorSnapshotByIDsChunk {
		end := min(start+monitorSnapshotByIDsChunk, len(ids))
		where, args := monitorIDFilterClause(ids[start:end])
		rows, err := s.db.QueryContext(ctx, monitorSnapshotFallbackSelect+where+"ORDER BY sort_order ASC, id ASC", args...)
		if err != nil {
			return nil, fmt.Errorf("list monitors by ids fallback: %w", err)
		}
		chunk, err := scanMonitorSnapshotFallbackRows(rows)
		if err != nil {
			return nil, err
		}
		snapshots = append(snapshots, chunk...)
	}
	return snapshots, nil
}

const monitorSnapshotSelect = `
SELECT
    m.id,
    m.name,
	m.group_name,
	m.sort_order,
	m.executor_kind,
	m.executor_ref,
    m.kind,
    m.target,
    m.interval_seconds,
    m.timeout_seconds,
    m.enabled,
    m.tls_mode,
    m.expected_status_code,
    m.expected_text,
    m.notify_on_recovery,
    m.retry_count,
    m.retry_interval_seconds,
    m.muted_until,
    m.cert_warning_days,
    m.confirm_after,
    m.mute_start_status,
    m.announced_status,
    m.remind_every_minutes,
    m.last_alert_at,
    m.created_at,
    m.updated_at,
    COALESCE(m.config_json, '{}'),
    m.last_result_id,
    m.last_checked_at,
    CASE WHEN m.last_result_id IS NULL THEN NULL ELSE m.last_status END,
    CASE WHEN m.last_result_id IS NULL THEN NULL ELSE m.last_latency_ms END,
    CASE WHEN m.last_result_id IS NULL THEN NULL ELSE m.last_message END,
    m.last_http_status_code,
    m.last_tls_valid,
    m.last_tls_not_after,
    m.last_tls_days_remaining,
    m.heartbeat_token,
    m.last_heartbeat_at,
    m.last_heartbeat_ok
FROM monitors m
`

func (s *Store) listMonitorSnapshotsWithResults(ctx context.Context) ([]monitor.Snapshot, error) {
	rows, err := s.db.QueryContext(ctx, monitorSnapshotSelect+"ORDER BY m.sort_order ASC, m.id ASC")
	if err != nil {
		return nil, fmt.Errorf("list monitors: %w", err)
	}
	defer rows.Close()

	var snapshots []monitor.Snapshot
	for rows.Next() {
		snapshot, err := scanMonitorSnapshot(rows)
		if err != nil {
			return nil, err
		}
		snapshots = append(snapshots, snapshot)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate monitors: %w", err)
	}

	return snapshots, nil
}

func (s *Store) listMonitorSnapshotsWithoutResults(ctx context.Context) ([]monitor.Snapshot, error) {
	rows, err := s.db.QueryContext(ctx, monitorSnapshotFallbackSelect+"ORDER BY sort_order ASC, id ASC")
	if err != nil {
		return nil, fmt.Errorf("list monitors fallback: %w", err)
	}
	return scanMonitorSnapshotFallbackRows(rows)
}

func scanMonitorSnapshotFallbackRows(rows *sql.Rows) ([]monitor.Snapshot, error) {
	defer rows.Close()
	snapshots := make([]monitor.Snapshot, 0)
	for rows.Next() {
		var (
			item                 monitor.Snapshot
			kindRaw              string
			tlsModeRaw           string
			intervalSeconds      int
			timeoutSeconds       int
			enabledRaw           int
			notifyOnRecovery     int
			retryCount           int
			retryIntervalSeconds int
			expectedStatusCode   sql.NullInt64
			mutedUntil           sql.NullTime
			muteStartStatus      string
			announcedStatus      string
			lastAlertAt          sql.NullTime
			heartbeatAt          sql.NullTime
			heartbeatOK          int
			configJSON           string
		)

		if err := rows.Scan(
			&item.Monitor.ID,
			&item.Monitor.Name,
			&item.Monitor.Group,
			&item.Monitor.SortOrder,
			&item.Monitor.ExecutorKind,
			&item.Monitor.ExecutorRef,
			&kindRaw,
			&item.Monitor.Target,
			&intervalSeconds,
			&timeoutSeconds,
			&enabledRaw,
			&tlsModeRaw,
			&expectedStatusCode,
			&item.Monitor.ExpectedText,
			&notifyOnRecovery,
			&retryCount,
			&retryIntervalSeconds,
			&mutedUntil,
			&item.Monitor.CertWarningDays,
			&item.Monitor.ConfirmAfter,
			&muteStartStatus,
			&announcedStatus,
			&item.Monitor.RemindEveryMinutes,
			&lastAlertAt,
			&item.Monitor.CreatedAt,
			&item.Monitor.UpdatedAt,
			&item.Monitor.HeartbeatToken,
			&heartbeatAt,
			&heartbeatOK,
			&configJSON,
		); err != nil {
			return nil, fmt.Errorf("scan monitor fallback: %w", err)
		}
		item.Monitor.MutedUntil = nullableTime(mutedUntil)
		item.Monitor.MuteStartStatus = monitor.Status(strings.TrimSpace(muteStartStatus))
		item.Monitor.AnnouncedStatus = monitor.Status(strings.TrimSpace(announcedStatus))
		item.Monitor.ConfirmAfter = normalizeConfirmAfter(item.Monitor.ConfirmAfter)
		item.Monitor.LastAlertAt = nullableTime(lastAlertAt)
		item.Monitor.LastHeartbeatAt = nullableTime(heartbeatAt)
		item.Monitor.LastHeartbeatFailed = heartbeatOK == 0

		item.Monitor.Kind = monitor.Kind(kindRaw)
		if strings.TrimSpace(item.Monitor.ExecutorKind) == "" {
			item.Monitor.ExecutorKind = "local"
		}
		item.Monitor.TLSMode = monitor.TLSMode(strings.TrimSpace(tlsModeRaw))
		item.Monitor.Interval = time.Duration(intervalSeconds) * time.Second
		item.Monitor.Timeout = time.Duration(timeoutSeconds) * time.Second
		item.Monitor.Enabled = enabledRaw == 1
		item.Monitor.NotifyOnRecovery = notifyOnRecovery == 1
		item.Monitor.RetryCount = retryCount
		item.Monitor.RetryInterval = time.Duration(retryIntervalSeconds) * time.Second
		if expectedStatusCode.Valid {
			value := int(expectedStatusCode.Int64)
			item.Monitor.ExpectedStatusCode = &value
		}
		applyMonitorConfigJSON(&item.Monitor, configJSON)

		snapshots = append(snapshots, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate monitors fallback: %w", err)
	}

	return snapshots, nil
}

// GetMonitorSnapshot loads one monitor with its latest result; it returns sql.ErrNoRows when
// the monitor no longer exists.
func (s *Store) GetMonitorSnapshot(ctx context.Context, monitorID int64) (monitor.Snapshot, error) {
	row := s.db.QueryRowContext(ctx, monitorSnapshotSelect+"WHERE m.id = ?", monitorID)
	snapshot, err := scanMonitorSnapshot(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return monitor.Snapshot{}, sql.ErrNoRows
		}
		return monitor.Snapshot{}, err
	}
	return snapshot, nil
}
