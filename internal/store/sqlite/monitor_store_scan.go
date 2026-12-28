package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"goup/internal/monitor"
	"strings"
	"time"
)

// MonitorIDsExist reports which of the given monitor IDs exist in this tenant
// store, regardless of executor or enabled state. The remote node report path
// uses it to distinguish reports for unknown monitors from reports for
// monitors that are simply not assigned to the reporting node.
func (s *Store) MonitorIDsExist(ctx context.Context, ids []int64) (map[int64]bool, error) {
	existing := make(map[int64]bool)
	uniqueIDs := dedupeMonitorIDs(ids)
	for start := 0; start < len(uniqueIDs); start += monitorSnapshotByIDsChunk {
		end := min(start+monitorSnapshotByIDsChunk, len(uniqueIDs))
		placeholders := make([]string, 0, end-start)
		args := make([]any, 0, end-start)
		for _, id := range uniqueIDs[start:end] {
			placeholders = append(placeholders, "?")
			args = append(args, id)
		}
		rows, err := s.db.QueryContext(ctx, "SELECT id FROM monitors WHERE id IN ("+strings.Join(placeholders, ",")+")", args...)
		if err != nil {
			return nil, fmt.Errorf("check monitor ids: %w", err)
		}
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return nil, fmt.Errorf("scan monitor id: %w", err)
			}
			existing[id] = true
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, fmt.Errorf("iterate monitor ids: %w", err)
		}
		rows.Close()
	}
	return existing, nil
}

func (s *Store) ListMonitorsByExecutor(ctx context.Context, executorKind, executorRef string) ([]monitor.Monitor, error) {
	executorKind = strings.ToLower(strings.TrimSpace(executorKind))
	if executorKind == "" {
		executorKind = "local"
	}
	executorRef = strings.TrimSpace(executorRef)

	rows, err := s.db.QueryContext(ctx, `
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
	COALESCE(config_json, '{}')
FROM monitors
WHERE executor_kind = ?
	AND executor_ref = ?
	AND enabled = 1
ORDER BY sort_order ASC, id ASC
`, executorKind, executorRef)
	if err != nil {
		return nil, fmt.Errorf("list monitors by executor: %w", err)
	}
	defer rows.Close()

	items := make([]monitor.Monitor, 0)
	for rows.Next() {
		var item monitor.Monitor
		var intervalSeconds int
		var timeoutSeconds int
		var enabledRaw int
		var notifyOnRecovery int
		var retryCount int
		var retryIntervalSeconds int
		var kindRaw string
		var tlsModeRaw string
		var expectedStatusCode sql.NullInt64
		var mutedUntil sql.NullTime
		var muteStartStatus string
		var announcedStatus string
		var lastAlertAt sql.NullTime
		var configJSON string
		if err := rows.Scan(
			&item.ID,
			&item.Name,
			&item.Group,
			&item.SortOrder,
			&item.ExecutorKind,
			&item.ExecutorRef,
			&kindRaw,
			&item.Target,
			&intervalSeconds,
			&timeoutSeconds,
			&enabledRaw,
			&tlsModeRaw,
			&expectedStatusCode,
			&item.ExpectedText,
			&notifyOnRecovery,
			&retryCount,
			&retryIntervalSeconds,
			&mutedUntil,
			&item.CertWarningDays,
			&item.ConfirmAfter,
			&muteStartStatus,
			&announcedStatus,
			&item.RemindEveryMinutes,
			&lastAlertAt,
			&item.CreatedAt,
			&item.UpdatedAt,
			&configJSON,
		); err != nil {
			return nil, fmt.Errorf("scan monitor by executor: %w", err)
		}
		item.MutedUntil = nullableTime(mutedUntil)
		item.MuteStartStatus = monitor.Status(strings.TrimSpace(muteStartStatus))
		item.AnnouncedStatus = monitor.Status(strings.TrimSpace(announcedStatus))
		item.LastAlertAt = nullableTime(lastAlertAt)
		item.ConfirmAfter = normalizeConfirmAfter(item.ConfirmAfter)
		item.Kind = monitor.Kind(strings.TrimSpace(kindRaw))
		item.TLSMode = monitor.TLSMode(strings.TrimSpace(tlsModeRaw))
		item.Interval = time.Duration(intervalSeconds) * time.Second
		item.Timeout = time.Duration(timeoutSeconds) * time.Second
		item.Enabled = enabledRaw == 1
		item.NotifyOnRecovery = notifyOnRecovery == 1
		item.RetryCount = retryCount
		item.RetryInterval = time.Duration(retryIntervalSeconds) * time.Second
		if item.ExecutorKind == "" {
			item.ExecutorKind = "local"
		}
		if expectedStatusCode.Valid {
			value := int(expectedStatusCode.Int64)
			item.ExpectedStatusCode = &value
		}
		applyMonitorConfigJSON(&item, configJSON)
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate monitors by executor: %w", err)
	}

	return items, nil
}

func scanMonitorSnapshot(scanner interface{ Scan(dest ...any) error }) (monitor.Snapshot, error) {
	var item monitor.Snapshot
	var intervalSeconds int
	var timeoutSeconds int
	var enabled int
	var notifyOnRecovery int
	var retryCount int
	var retryIntervalSeconds int
	var sortOrder int
	var executorKind string
	var executorRef string
	var kind string
	var tlsMode string
	var expectedStatusCode sql.NullInt64
	var expectedText string
	var mutedUntil sql.NullTime
	var muteStartStatus string
	var announcedStatus string
	var lastAlertAt sql.NullTime
	var configJSON string
	var resultID sql.NullInt64
	var checkedAt sql.NullTime
	var status sql.NullString
	var latencyMS sql.NullInt64
	var message sql.NullString
	var httpStatusCode sql.NullInt64
	var tlsValid sql.NullInt64
	var tlsNotAfter sql.NullTime
	var tlsDaysRemaining sql.NullInt64
	var heartbeatAt sql.NullTime
	var heartbeatOK int

	if err := scanner.Scan(
		&item.Monitor.ID,
		&item.Monitor.Name,
		&item.Monitor.Group,
		&sortOrder,
		&executorKind,
		&executorRef,
		&kind,
		&item.Monitor.Target,
		&intervalSeconds,
		&timeoutSeconds,
		&enabled,
		&tlsMode,
		&expectedStatusCode,
		&expectedText,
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
		&configJSON,
		&resultID,
		&checkedAt,
		&status,
		&latencyMS,
		&message,
		&httpStatusCode,
		&tlsValid,
		&tlsNotAfter,
		&tlsDaysRemaining,
		&item.Monitor.HeartbeatToken,
		&heartbeatAt,
		&heartbeatOK,
	); err != nil {
		return monitor.Snapshot{}, fmt.Errorf("scan monitor snapshot: %w", err)
	}

	item.Monitor.Kind = monitor.Kind(kind)
	item.Monitor.SortOrder = sortOrder
	item.Monitor.ExecutorKind = strings.TrimSpace(executorKind)
	if item.Monitor.ExecutorKind == "" {
		item.Monitor.ExecutorKind = "local"
	}
	item.Monitor.ExecutorRef = strings.TrimSpace(executorRef)
	item.Monitor.Interval = time.Duration(intervalSeconds) * time.Second
	item.Monitor.Timeout = time.Duration(timeoutSeconds) * time.Second
	item.Monitor.Enabled = enabled == 1
	item.Monitor.TLSMode = monitor.TLSMode(strings.TrimSpace(tlsMode))
	item.Monitor.ExpectedText = expectedText
	item.Monitor.NotifyOnRecovery = notifyOnRecovery == 1
	item.Monitor.RetryCount = retryCount
	item.Monitor.RetryInterval = time.Duration(retryIntervalSeconds) * time.Second
	item.Monitor.MutedUntil = nullableTime(mutedUntil)
	item.Monitor.MuteStartStatus = monitor.Status(strings.TrimSpace(muteStartStatus))
	item.Monitor.AnnouncedStatus = monitor.Status(strings.TrimSpace(announcedStatus))
	item.Monitor.ConfirmAfter = normalizeConfirmAfter(item.Monitor.ConfirmAfter)
	item.Monitor.LastAlertAt = nullableTime(lastAlertAt)
	item.Monitor.LastHeartbeatAt = nullableTime(heartbeatAt)
	item.Monitor.LastHeartbeatFailed = heartbeatOK == 0
	if expectedStatusCode.Valid {
		value := int(expectedStatusCode.Int64)
		item.Monitor.ExpectedStatusCode = &value
	}
	applyMonitorConfigJSON(&item.Monitor, configJSON)

	if resultID.Valid {
		result := &monitor.Result{
			ID:        resultID.Int64,
			MonitorID: item.Monitor.ID,
			CheckedAt: checkedAt.Time,
			Status:    monitor.Status(status.String),
			Latency:   time.Duration(latencyMS.Int64) * time.Millisecond,
			Message:   message.String,
		}
		if httpStatusCode.Valid {
			value := int(httpStatusCode.Int64)
			result.HTTPStatusCode = &value
		}
		if tlsValid.Valid {
			value := tlsValid.Int64 == 1
			result.TLSValid = &value
		}
		if tlsNotAfter.Valid {
			value := tlsNotAfter.Time
			result.TLSNotAfter = &value
		}
		if tlsDaysRemaining.Valid {
			value := int(tlsDaysRemaining.Int64)
			result.TLSDaysRemaining = &value
		}
		item.LastResult = result
	}

	return item, nil
}
