package sqlite

import (
	"context"
	"fmt"
	"goup/internal/monitor"
	"strings"
	"time"
)

func rollupStatusCounters(status monitor.Status, latencyMS int, inMaintenance bool) (upChecks, downChecks, degradedChecks, unknownChecks, maintenanceChecks, latencySumMS, latencyMinMS, latencyMaxMS int) {
	// Checks inside a maintenance window only count in total_checks and maintenance_checks.
	switch {
	case inMaintenance:
		maintenanceChecks = 1
	default:
		switch status {
		case monitor.StatusUp:
			upChecks = 1
			latencySumMS, latencyMinMS, latencyMaxMS = latencyMS, latencyMS, latencyMS
		case monitor.StatusDegraded:
			degradedChecks = 1
			latencySumMS, latencyMinMS, latencyMaxMS = latencyMS, latencyMS, latencyMS
		case monitor.StatusDown:
			downChecks = 1
		default:
			unknownChecks = 1
		}
	}
	return
}

// upsertHourlyRollup adds one check to its hourly bucket. Latency sum/min/max only
// cover up and degraded checks (matching the backfill); down and unknown checks carry no
// meaningful latency and must not pull the minimum down to 0.
func upsertHourlyRollup(ctx context.Context, execer sqlExecutor, monitorID int64, checkedAt time.Time, status monitor.Status, latencyMS int, inMaintenance bool) error {
	hourBucket := checkedAt.UTC().Truncate(time.Hour)
	upChecks, downChecks, degradedChecks, unknownChecks, maintenanceChecks, latencySumMS, latencyMinMS, latencyMaxMS := rollupStatusCounters(status, latencyMS, inMaintenance)

	_, err := execer.ExecContext(ctx, `
INSERT INTO monitor_hourly_rollups (
    monitor_id,
    hour_bucket,
    total_checks,
    up_checks,
    down_checks,
    degraded_checks,
    unknown_checks,
    maintenance_checks,
    latency_sum_ms,
    latency_min_ms,
    latency_max_ms,
    first_checked_at,
    last_checked_at
) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(monitor_id, hour_bucket) DO UPDATE SET
    total_checks = monitor_hourly_rollups.total_checks + 1,
    up_checks = monitor_hourly_rollups.up_checks + excluded.up_checks,
    down_checks = monitor_hourly_rollups.down_checks + excluded.down_checks,
    degraded_checks = monitor_hourly_rollups.degraded_checks + excluded.degraded_checks,
    unknown_checks = monitor_hourly_rollups.unknown_checks + excluded.unknown_checks,
    maintenance_checks = monitor_hourly_rollups.maintenance_checks + excluded.maintenance_checks,
    latency_sum_ms = monitor_hourly_rollups.latency_sum_ms + excluded.latency_sum_ms,
    latency_min_ms = CASE
        WHEN excluded.up_checks + excluded.degraded_checks = 0 THEN monitor_hourly_rollups.latency_min_ms
        WHEN monitor_hourly_rollups.up_checks + monitor_hourly_rollups.degraded_checks = 0 THEN excluded.latency_min_ms
        ELSE MIN(monitor_hourly_rollups.latency_min_ms, excluded.latency_min_ms)
    END,
    latency_max_ms = MAX(monitor_hourly_rollups.latency_max_ms, excluded.latency_max_ms),
    first_checked_at = MIN(monitor_hourly_rollups.first_checked_at, excluded.first_checked_at),
    last_checked_at = MAX(monitor_hourly_rollups.last_checked_at, excluded.last_checked_at)
`, monitorID, hourBucket, upChecks, downChecks, degradedChecks, unknownChecks, maintenanceChecks, latencySumMS, latencyMinMS, latencyMaxMS, checkedAt.UTC(), checkedAt.UTC())
	if err != nil {
		return fmt.Errorf("upsert hourly rollup: %w", err)
	}

	return nil
}

// upsertDailyRollup adds one check to its UTC day bucket.
func upsertDailyRollup(ctx context.Context, execer sqlExecutor, monitorID int64, checkedAt time.Time, status monitor.Status, latencyMS int, inMaintenance bool) error {
	checked := checkedAt.UTC()
	dayBucket := time.Date(checked.Year(), checked.Month(), checked.Day(), 0, 0, 0, 0, time.UTC)
	upChecks, downChecks, degradedChecks, unknownChecks, maintenanceChecks, latencySumMS, latencyMinMS, latencyMaxMS := rollupStatusCounters(status, latencyMS, inMaintenance)

	_, err := execer.ExecContext(ctx, `
INSERT INTO monitor_daily_rollups (
    monitor_id,
    day_bucket,
    total_checks,
    up_checks,
    down_checks,
    degraded_checks,
    unknown_checks,
    maintenance_checks,
    latency_sum_ms,
    latency_min_ms,
    latency_max_ms,
    first_checked_at,
    last_checked_at
) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(monitor_id, day_bucket) DO UPDATE SET
    total_checks = monitor_daily_rollups.total_checks + 1,
    up_checks = monitor_daily_rollups.up_checks + excluded.up_checks,
    down_checks = monitor_daily_rollups.down_checks + excluded.down_checks,
    degraded_checks = monitor_daily_rollups.degraded_checks + excluded.degraded_checks,
    unknown_checks = monitor_daily_rollups.unknown_checks + excluded.unknown_checks,
    maintenance_checks = monitor_daily_rollups.maintenance_checks + excluded.maintenance_checks,
    latency_sum_ms = monitor_daily_rollups.latency_sum_ms + excluded.latency_sum_ms,
    latency_min_ms = CASE
        WHEN excluded.up_checks + excluded.degraded_checks = 0 THEN monitor_daily_rollups.latency_min_ms
        WHEN monitor_daily_rollups.up_checks + monitor_daily_rollups.degraded_checks = 0 THEN excluded.latency_min_ms
        ELSE MIN(monitor_daily_rollups.latency_min_ms, excluded.latency_min_ms)
    END,
    latency_max_ms = MAX(monitor_daily_rollups.latency_max_ms, excluded.latency_max_ms),
    first_checked_at = MIN(monitor_daily_rollups.first_checked_at, excluded.first_checked_at),
    last_checked_at = MAX(monitor_daily_rollups.last_checked_at, excluded.last_checked_at)
`, monitorID, dayBucket, upChecks, downChecks, degradedChecks, unknownChecks, maintenanceChecks, latencySumMS, latencyMinMS, latencyMaxMS, checked, checked)
	if err != nil {
		return fmt.Errorf("upsert daily rollup: %w", err)
	}

	return nil
}

// ensureHourlyRollupMinRepair recomputes latency_min_ms for rollups that an older bug left at 0
// because a down check landed in the bucket. Only buckets whose raw results are still fully
// present are repaired; older ones keep their value. Runs once per database. The time range lets
// SQLite seek in the index instead of reading all results of the monitor for each hour.
func (s *Store) ensureHourlyRollupMinRepair(ctx context.Context, now time.Time) error {
	done, err := s.hasSetting(ctx, hourlyRollupMinRepairSettingKey)
	if err != nil {
		return fmt.Errorf("check rollup min repair setting: %w", err)
	}
	if done {
		return nil
	}
	_, err = s.db.ExecContext(ctx, `
UPDATE monitor_hourly_rollups
SET latency_min_ms = COALESCE((
    SELECT MIN(r.latency_ms)
    FROM monitor_results r
    WHERE r.monitor_id = monitor_hourly_rollups.monitor_id
      AND r.checked_at >= substr(monitor_hourly_rollups.hour_bucket, 1, 13)
      AND r.checked_at < substr(monitor_hourly_rollups.hour_bucket, 1, 13) || '~'
      AND r.status IN ('up', 'degraded')
), latency_min_ms)
WHERE latency_min_ms = 0
  AND up_checks + degraded_checks > 0
  AND total_checks = (
    SELECT COUNT(*)
    FROM monitor_results r
    WHERE r.monitor_id = monitor_hourly_rollups.monitor_id
      AND r.checked_at >= substr(monitor_hourly_rollups.hour_bucket, 1, 13)
      AND r.checked_at < substr(monitor_hourly_rollups.hour_bucket, 1, 13) || '~'
  )
`)
	if err != nil {
		if isMalformedSQLiteError(err) {
			return nil
		}
		return fmt.Errorf("repair hourly rollup latency minimum: %w", err)
	}
	if err := s.setSetting(ctx, hourlyRollupMinRepairSettingKey, now.Format(time.RFC3339Nano)); err != nil {
		return fmt.Errorf("mark rollup min repair complete: %w", err)
	}
	return nil
}

const rollupBucketFormatSettingKey = "rollup_bucket_format_v1_completed_at"

// ensureRollupBucketFormat gives all buckets the text format of the live path. The backfills used to
// write "2026-12-27 08:00:00" next to its "2026-12-27 08:00:00 +0000 UTC", so one hour or day could
// have two rows, and readers add them up. Runs once per database, before the backfills.
func (s *Store) ensureRollupBucketFormat(ctx context.Context, now time.Time) error {
	done, err := s.hasSetting(ctx, rollupBucketFormatSettingKey)
	if err != nil {
		return fmt.Errorf("check rollup bucket format setting: %w", err)
	}
	if done {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin rollup bucket repair: %w", err)
	}
	defer tx.Rollback()
	for _, rollups := range []struct{ table, bucket string }{
		{"monitor_hourly_rollups", "hour_bucket"},
		{"monitor_daily_rollups", "day_bucket"},
	} {
		names := strings.NewReplacer("{table}", rollups.table, "{bucket}", rollups.bucket)
		for _, query := range []string{
			// Backfilled from checks that the live row has counted too: the same first check.
			`DELETE FROM {table} WHERE length({bucket}) = 19 AND EXISTS (
    SELECT 1 FROM {table} l
    WHERE l.monitor_id = {table}.monitor_id AND l.{bucket} = {table}.{bucket} || ' +0000 UTC'
      AND l.first_checked_at = {table}.first_checked_at
      AND l.last_checked_at >= {table}.last_checked_at
      AND l.total_checks >= {table}.total_checks
)`,
			// The two rows cover different parts of the hour or day: mark the short one, add it to
			// the live one and remove it. Rows that overlap in any other way stay as they are,
			// because it cannot be told which checks they share.
			`UPDATE {table} SET {bucket} = {bucket} || ' merge' WHERE length({bucket}) = 19 AND EXISTS (
    SELECT 1 FROM {table} l
    WHERE l.monitor_id = {table}.monitor_id AND l.{bucket} = {table}.{bucket} || ' +0000 UTC'
      AND ({table}.last_checked_at < l.first_checked_at OR {table}.first_checked_at > l.last_checked_at)
)`,
			`UPDATE {table} SET
    total_checks = {table}.total_checks + s.total_checks,
    up_checks = {table}.up_checks + s.up_checks,
    down_checks = {table}.down_checks + s.down_checks,
    degraded_checks = {table}.degraded_checks + s.degraded_checks,
    unknown_checks = {table}.unknown_checks + s.unknown_checks,
    maintenance_checks = {table}.maintenance_checks + s.maintenance_checks,
    latency_sum_ms = {table}.latency_sum_ms + s.latency_sum_ms,
    latency_min_ms = CASE
        WHEN s.up_checks + s.degraded_checks = 0 THEN {table}.latency_min_ms
        WHEN {table}.up_checks + {table}.degraded_checks = 0 THEN s.latency_min_ms
        ELSE MIN({table}.latency_min_ms, s.latency_min_ms)
    END,
    latency_max_ms = MAX({table}.latency_max_ms, s.latency_max_ms),
    first_checked_at = MIN({table}.first_checked_at, s.first_checked_at),
    last_checked_at = MAX({table}.last_checked_at, s.last_checked_at)
FROM {table} s
WHERE s.{bucket} LIKE '% merge' AND s.monitor_id = {table}.monitor_id
  AND {table}.{bucket} = substr(s.{bucket}, 1, 19) || ' +0000 UTC'`,
			`DELETE FROM {table} WHERE {bucket} LIKE '% merge'`,
			`UPDATE {table} SET {bucket} = {bucket} || ' +0000 UTC'
WHERE length({bucket}) = 19 AND NOT EXISTS (
    SELECT 1 FROM {table} l
    WHERE l.monitor_id = {table}.monitor_id AND l.{bucket} = {table}.{bucket} || ' +0000 UTC'
)`,
		} {
			if _, err := tx.ExecContext(ctx, names.Replace(query)); err != nil {
				return fmt.Errorf("unify bucket format of %s: %w", rollups.table, err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit rollup bucket repair: %w", err)
	}
	if err := s.setSetting(ctx, rollupBucketFormatSettingKey, now.Format(time.RFC3339Nano)); err != nil {
		return fmt.Errorf("mark rollup bucket repair complete: %w", err)
	}
	return nil
}

func (s *Store) ensureHourlyRollupBackfill(ctx context.Context, now time.Time) (bool, error) {
	alreadyDone, err := s.hasSetting(ctx, hourlyRollupBackfillSettingKey)
	if err != nil {
		return false, fmt.Errorf("check hourly rollup backfill setting: %w", err)
	}
	if alreadyDone {
		return false, nil
	}
	if err := s.ensureRollupBucketFormat(ctx, now); err != nil {
		return false, err // the rows written below would not replace old ones
	}

	_, err = s.db.ExecContext(ctx, `
INSERT INTO monitor_hourly_rollups (
    monitor_id,
    hour_bucket,
    total_checks,
    up_checks,
    down_checks,
    degraded_checks,
    unknown_checks,
    maintenance_checks,
    latency_sum_ms,
    latency_min_ms,
    latency_max_ms,
    first_checked_at,
    last_checked_at
)
SELECT
    monitor_id,
    substr(checked_at, 1, 13) || ':00:00 +0000 UTC',
    COUNT(*),
    SUM(CASE WHEN in_maintenance = 0 AND status = 'up' THEN 1 ELSE 0 END),
    SUM(CASE WHEN in_maintenance = 0 AND status = 'down' THEN 1 ELSE 0 END),
    SUM(CASE WHEN in_maintenance = 0 AND status = 'degraded' THEN 1 ELSE 0 END),
    SUM(CASE WHEN in_maintenance = 0 AND status NOT IN ('up', 'down', 'degraded') THEN 1 ELSE 0 END),
    SUM(CASE WHEN in_maintenance = 1 THEN 1 ELSE 0 END),
	SUM(CASE WHEN in_maintenance = 0 AND status IN ('up', 'degraded') THEN latency_ms ELSE 0 END),
	COALESCE(MIN(CASE WHEN in_maintenance = 0 AND status IN ('up', 'degraded') THEN latency_ms END), 0),
	COALESCE(MAX(CASE WHEN in_maintenance = 0 AND status IN ('up', 'degraded') THEN latency_ms END), 0),
    MIN(checked_at),
    MAX(checked_at)
FROM monitor_results
GROUP BY monitor_id, substr(checked_at, 1, 13)
ON CONFLICT(monitor_id, hour_bucket) DO UPDATE SET
    total_checks = excluded.total_checks,
    up_checks = excluded.up_checks,
    down_checks = excluded.down_checks,
    degraded_checks = excluded.degraded_checks,
    unknown_checks = excluded.unknown_checks,
    maintenance_checks = excluded.maintenance_checks,
    latency_sum_ms = excluded.latency_sum_ms,
    latency_min_ms = excluded.latency_min_ms,
    latency_max_ms = excluded.latency_max_ms,
    first_checked_at = excluded.first_checked_at,
    last_checked_at = excluded.last_checked_at
WHERE excluded.total_checks >= monitor_hourly_rollups.total_checks -- raw results may already be pruned
`)
	if err != nil {
		return false, fmt.Errorf("backfill hourly rollups: %w", err)
	}

	if err := s.setSetting(ctx, hourlyRollupBackfillSettingKey, now.Format(time.RFC3339Nano)); err != nil {
		return false, fmt.Errorf("mark hourly rollup backfill complete: %w", err)
	}

	return true, nil
}

func (s *Store) ensureDailyRollupBackfill(ctx context.Context, now time.Time) (bool, error) {
	alreadyDone, err := s.hasSetting(ctx, dailyRollupBackfillSettingKey)
	if err != nil {
		return false, fmt.Errorf("check daily rollup backfill setting: %w", err)
	}
	if alreadyDone {
		return false, nil
	}
	if err := s.ensureRollupBucketFormat(ctx, now); err != nil {
		return false, err // the rows written below would not replace old ones
	}

	hasLatency, err := s.tableHasColumn(ctx, "monitor_results", "latency_ms")
	if err != nil {
		return false, err
	}
	hasMaintenance, err := s.tableHasColumn(ctx, "monitor_results", "in_maintenance")
	if err != nil {
		return false, err
	}
	if !hasLatency || !hasMaintenance {
		return false, nil
	}

	_, err = s.db.ExecContext(ctx, `
INSERT INTO monitor_daily_rollups (
    monitor_id,
    day_bucket,
    total_checks,
    up_checks,
    down_checks,
    degraded_checks,
    unknown_checks,
    maintenance_checks,
    latency_sum_ms,
    latency_min_ms,
    latency_max_ms,
    first_checked_at,
    last_checked_at
)
SELECT
    monitor_id,
    substr(checked_at, 1, 10) || ' 00:00:00 +0000 UTC',
    COUNT(*),
    SUM(CASE WHEN in_maintenance = 0 AND status = 'up' THEN 1 ELSE 0 END),
    SUM(CASE WHEN in_maintenance = 0 AND status = 'down' THEN 1 ELSE 0 END),
    SUM(CASE WHEN in_maintenance = 0 AND status = 'degraded' THEN 1 ELSE 0 END),
    SUM(CASE WHEN in_maintenance = 0 AND status NOT IN ('up', 'down', 'degraded') THEN 1 ELSE 0 END),
    SUM(CASE WHEN in_maintenance = 1 THEN 1 ELSE 0 END),
	SUM(CASE WHEN in_maintenance = 0 AND status IN ('up', 'degraded') THEN latency_ms ELSE 0 END),
	COALESCE(MIN(CASE WHEN in_maintenance = 0 AND status IN ('up', 'degraded') THEN latency_ms END), 0),
	COALESCE(MAX(CASE WHEN in_maintenance = 0 AND status IN ('up', 'degraded') THEN latency_ms END), 0),
    MIN(checked_at),
    MAX(checked_at)
FROM monitor_results
GROUP BY monitor_id, substr(checked_at, 1, 10)
ON CONFLICT(monitor_id, day_bucket) DO UPDATE SET
    total_checks = excluded.total_checks,
    up_checks = excluded.up_checks,
    down_checks = excluded.down_checks,
    degraded_checks = excluded.degraded_checks,
    unknown_checks = excluded.unknown_checks,
    maintenance_checks = excluded.maintenance_checks,
    latency_sum_ms = excluded.latency_sum_ms,
    latency_min_ms = excluded.latency_min_ms,
    latency_max_ms = excluded.latency_max_ms,
    first_checked_at = excluded.first_checked_at,
    last_checked_at = excluded.last_checked_at
WHERE excluded.total_checks >= monitor_daily_rollups.total_checks -- raw results may already be pruned
`)
	if err != nil {
		return false, fmt.Errorf("backfill daily rollups: %w", err)
	}

	if err := s.setSetting(ctx, dailyRollupBackfillSettingKey, now.Format(time.RFC3339Nano)); err != nil {
		return false, fmt.Errorf("mark daily rollup backfill complete: %w", err)
	}

	return true, nil
}

// ensureDailyRollupsFromHourly fills the daily rollups of days that are older than the raw results,
// from which ensureDailyRollupBackfill built them. Before v0.8.0 the hourly rollups were kept for
// 400 days, now for 90. Runs once per database.
func (s *Store) ensureDailyRollupsFromHourly(ctx context.Context, now time.Time) error {
	done, err := s.hasSetting(ctx, dailyFromHourlySettingKey)
	if err != nil {
		return fmt.Errorf("check daily rollups from hourly setting: %w", err)
	}
	if done {
		return nil
	}
	// Only days without any row: day_bucket exists with and without the suffix " +0000 UTC", so the
	// primary key does not catch a second row for the same day.
	if _, err := s.db.ExecContext(ctx, `
INSERT INTO monitor_daily_rollups (
    monitor_id, day_bucket, total_checks, up_checks, down_checks, degraded_checks, unknown_checks,
    maintenance_checks, latency_sum_ms, latency_min_ms, latency_max_ms, first_checked_at, last_checked_at
)
SELECT
    monitor_id, substr(hour_bucket, 1, 10) || ' 00:00:00 +0000 UTC', SUM(total_checks), SUM(up_checks),
    SUM(down_checks), SUM(degraded_checks), SUM(unknown_checks), SUM(maintenance_checks),
    SUM(latency_sum_ms),
    COALESCE(MIN(CASE WHEN up_checks + degraded_checks > 0 THEN latency_min_ms END), 0),
    MAX(latency_max_ms), MIN(first_checked_at), MAX(last_checked_at)
FROM monitor_hourly_rollups h
WHERE NOT EXISTS (
    SELECT 1 FROM monitor_daily_rollups d
    WHERE d.monitor_id = h.monitor_id
      AND d.day_bucket >= substr(h.hour_bucket, 1, 10)
      AND d.day_bucket < substr(h.hour_bucket, 1, 10) || '~'
)
GROUP BY monitor_id, substr(hour_bucket, 1, 10)
`); err != nil {
		return fmt.Errorf("fill daily rollups from hourly rollups: %w", err)
	}
	if err := s.setSetting(ctx, dailyFromHourlySettingKey, now.Format(time.RFC3339Nano)); err != nil {
		return fmt.Errorf("mark daily rollups from hourly complete: %w", err)
	}
	return nil
}
