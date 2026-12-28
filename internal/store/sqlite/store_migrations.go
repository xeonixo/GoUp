package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// ensureMonitorConfigJSONColumn adds the optional HTTPS assertion JSON blob for older databases.
func (s *Store) ensureMonitorConfigJSONColumn(ctx context.Context) error {
	if _, err := s.ensureColumn(ctx, "monitors", "config_json", "TEXT NOT NULL DEFAULT '{}'"); err != nil {
		return err
	}
	return nil
}

// ensurePhase2Columns adds the data-quality columns: rollup unknown/maintenance counters,
// per-monitor flapping protection and mute catch-up state, and the suppressed notification flag.
func (s *Store) ensurePhase2Columns(ctx context.Context) error {
	if _, err := s.ensureColumn(ctx, "monitors", "confirm_after", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return err
	}
	if _, err := s.ensureColumn(ctx, "monitors", "mute_start_status", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if _, err := s.ensureColumn(ctx, "notification_events", "suppressed", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	addedUnknown, err := s.ensureColumn(ctx, "monitor_hourly_rollups", "unknown_checks", "INTEGER NOT NULL DEFAULT 0")
	if err != nil {
		return err
	}
	// maintenance_checks is filled by maintenance windows (Phase 6); checks inside a window
	// count towards total_checks and this column only, never towards up/down/degraded.
	if _, err := s.ensureColumn(ctx, "monitor_hourly_rollups", "maintenance_checks", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if addedUnknown {
		// Before this column existed unknown checks were counted in total_checks only.
		if _, err := s.db.ExecContext(ctx, `
UPDATE monitor_hourly_rollups
SET unknown_checks = total_checks - up_checks - down_checks - degraded_checks
WHERE total_checks > up_checks + down_checks + degraded_checks
`); err != nil {
			return fmt.Errorf("backfill rollup unknown_checks: %w", err)
		}
	}
	return nil
}

// ensureAnnouncedStatusColumn records the status the notification routes last learned about. A
// database upgraded from an older version is seeded with the current status, so the first result
// after the upgrade does not re-announce every ongoing outage.
func (s *Store) ensureAnnouncedStatusColumn(ctx context.Context) error {
	added, err := s.ensureColumn(ctx, "monitors", "announced_status", "TEXT NOT NULL DEFAULT ''")
	if err != nil {
		return err
	}
	if !added {
		return nil
	}
	if _, err := s.db.ExecContext(ctx, `
UPDATE monitors
SET announced_status = last_status
WHERE announced_status = '' AND COALESCE(last_status, '') != ''
`); err != nil {
		return fmt.Errorf("seed monitor announced_status: %w", err)
	}
	return nil
}

const legacyOpenIncidentCleanupSettingKey = "legacy_open_incident_cleanup_v1_completed_at"

// ensureLegacyOpenIncidentCleanup resolves incidents that older versions opened
// for an initial unknown state or left open when their monitor was paused. The
// marker prevents later retention from making a legitimate unknown incident
// look like it never had a known state. Only open incidents drive the cleanup.
func (s *Store) ensureLegacyOpenIncidentCleanup(ctx context.Context) error {
	done, err := s.hasSetting(ctx, legacyOpenIncidentCleanupSettingKey)
	if err != nil {
		return fmt.Errorf("check legacy incident cleanup setting: %w", err)
	}
	if done {
		return nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin legacy incident cleanup: %w", err)
	}
	defer tx.Rollback()

	// Resolve paused incidents first so the pause timestamp wins if both rules match.
	if _, err := tx.ExecContext(ctx, `
UPDATE incidents AS i
SET resolved_at = CASE
    WHEN m.updated_at > i.started_at THEN m.updated_at
    ELSE i.started_at
END
FROM monitors AS m
WHERE m.id = i.monitor_id
  AND m.enabled = 0
  AND i.resolved_at IS NULL
`); err != nil {
		return fmt.Errorf("close legacy incidents of paused monitors: %w", err)
	}

	var hasOpenUnknown bool
	if err := tx.QueryRowContext(ctx, `
SELECT EXISTS (
    SELECT 1 FROM incidents WHERE resolved_at IS NULL AND last_state = 'unknown'
)
`).Scan(&hasOpenUnknown); err != nil {
		return fmt.Errorf("check open unknown incidents: %w", err)
	}
	if hasOpenUnknown {
		// State events previously had only a checked_at index. Build the monitor
		// index only when an upgrade actually has open unknown incidents to check.
		if _, err := tx.ExecContext(ctx, `
CREATE INDEX IF NOT EXISTS idx_monitor_state_events_monitor_checked
ON monitor_state_events(monitor_id, checked_at DESC, id DESC)
`); err != nil {
			return fmt.Errorf("index state events for legacy incident cleanup: %w", err)
		}
	}

	if _, err := tx.ExecContext(ctx, `
UPDATE incidents AS i
SET resolved_at = i.started_at
WHERE i.resolved_at IS NULL
  AND i.last_state = 'unknown'
  AND EXISTS (
      SELECT 1
      FROM monitors AS m
      WHERE m.id = i.monitor_id
        AND COALESCE(m.last_status, '') NOT IN ('up', 'degraded', 'down')
        AND COALESCE(m.announced_status, '') NOT IN ('up', 'degraded', 'down')
        AND NOT EXISTS (
            SELECT 1 FROM monitor_results AS r
            WHERE r.monitor_id = m.id AND r.status IN ('up', 'degraded', 'down')
        )
        AND NOT EXISTS (
            SELECT 1 FROM monitor_hourly_rollups AS h
            WHERE h.monitor_id = m.id
              AND h.up_checks + h.down_checks + h.degraded_checks > 0
        )
        AND NOT EXISTS (
            SELECT 1 FROM monitor_daily_rollups AS d
            WHERE d.monitor_id = m.id
              AND d.up_checks + d.down_checks + d.degraded_checks > 0
        )
        AND NOT EXISTS (
            SELECT 1 FROM monitor_state_events AS e
            WHERE e.monitor_id = m.id
              AND (e.from_status IN ('up', 'degraded', 'down')
                   OR e.to_status IN ('up', 'degraded', 'down'))
        )
        AND NOT EXISTS (
            SELECT 1 FROM incidents AS other
            WHERE other.monitor_id = m.id
              AND other.id <> i.id
              AND other.last_state IN ('up', 'degraded', 'down')
        )
  )
`); err != nil {
		return fmt.Errorf("close legacy initial unknown incidents: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit legacy incident cleanup: %w", err)
	}
	if err := s.setSetting(ctx, legacyOpenIncidentCleanupSettingKey, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		return fmt.Errorf("mark legacy incident cleanup complete: %w", err)
	}
	return nil
}

// ensureMonitorResultHistoryIndex keeps latest-result lookups on a single index
// seek. The hot queries are `WHERE monitor_id = ? ORDER BY checked_at DESC, id DESC LIMIT n`
// (every check, and every monitor on each scheduler pass and dashboard refresh).
// The previous index stopped at checked_at, so SQLite sorted every historical
// row of that monitor into a temporary btree — a full read of the history,
// spilled to disk, several times a second.
//
// status, latency_ms and in_maintenance make it cover the P95 and latency chart queries. Without
// them SQLite fetched each of the 10,000 results of a week from its own place in the file.
//
// Rebuild an outdated covering index, then drop older redundant indexes so inserts do not maintain them.
func (s *Store) ensureMonitorResultHistoryIndex(ctx context.Context) error {
	var definition string
	indexErr := s.db.QueryRowContext(ctx, `
SELECT COALESCE(sql, '') FROM sqlite_master WHERE type = 'index' AND name = 'idx_monitor_results_history'
`).Scan(&definition)
	if indexErr != nil && indexErr != sql.ErrNoRows {
		return fmt.Errorf("check monitor result history index: %w", indexErr)
	}
	hasLatency, err := s.tableHasColumn(ctx, "monitor_results", "latency_ms")
	if err != nil {
		return err
	}
	hasMaintenance, err := s.tableHasColumn(ctx, "monitor_results", "in_maintenance")
	if err != nil {
		return err
	}
	columns := "monitor_id, checked_at DESC, id DESC, status"
	if hasLatency {
		columns += ", latency_ms"
	}
	if hasMaintenance {
		columns += ", in_maintenance"
	}
	if indexErr == sql.ErrNoRows || (hasMaintenance && !strings.Contains(definition, "in_maintenance")) {
		if indexErr == nil {
			if _, err := s.db.ExecContext(ctx, `DROP INDEX idx_monitor_results_history`); err != nil {
				return fmt.Errorf("drop outdated monitor result history index: %w", err)
			}
		}
		// The one-time build sorts the whole history. The default container
		// mounts /tmp as a 64MB tmpfs, which cannot hold that spill, so put
		// the temporary files next to the database.
		s.useDatabaseDirForTempFiles(ctx)
		if _, err := s.db.ExecContext(ctx, `CREATE INDEX idx_monitor_results_history ON monitor_results(`+columns+`)`); err != nil {
			return fmt.Errorf("create monitor result history index: %w", err)
		}
	}
	for _, old := range []string{"idx_monitor_results_latest", "idx_monitor_results_monitor_checked_at"} {
		if _, err := s.db.ExecContext(ctx, `DROP INDEX IF EXISTS `+old); err != nil {
			return fmt.Errorf("drop redundant monitor result index: %w", err)
		}
	}
	return nil
}

// useDatabaseDirForTempFiles points SQLite's temporary files at the database
// directory. Failures are ignored: the pragma is deprecated, and a small
// database can still be indexed in the default temporary directory.
func (s *Store) useDatabaseDirForTempFiles(ctx context.Context) {
	path, err := mainDatabaseFile(ctx, s.db)
	if err != nil || strings.TrimSpace(path) == "" {
		return
	}
	dir := filepath.Dir(path)
	quoted := "'" + strings.ReplaceAll(dir, "'", "''") + "'"
	_, _ = s.db.ExecContext(ctx, `PRAGMA temp_store_directory = `+quoted)
}

// ensureIncidentIndexes keeps incident reads on index seeks. Incidents are the
// one per-tenant table that is never pruned, so any full scan or sort grows
// over the lifetime of the installation. The SLA report filters and orders by
// (started_at, id); the monitor history keyset query and the public status
// page filter by monitor_id and order by (started_at DESC, id DESC). The old
// idx_incidents_monitor becomes a plain prefix of the composite index and is
// dropped, so inserts do not maintain both.
func (s *Store) ensureIncidentIndexes(ctx context.Context) error {
	for _, stmt := range []string{
		`CREATE INDEX IF NOT EXISTS idx_incidents_started_at ON incidents(started_at, id)`,
		`CREATE INDEX IF NOT EXISTS idx_incidents_monitor_started ON incidents(monitor_id, started_at DESC, id DESC)`,
		`DROP INDEX IF EXISTS idx_incidents_monitor`,
	} {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("migrate incident indexes: %w", err)
		}
	}
	return nil
}

// ensurePhase2Indexes adds the indexes of the data-quality phase.
func (s *Store) ensurePhase2Indexes(ctx context.Context) error {
	for _, stmt := range []string{
		`CREATE INDEX IF NOT EXISTS idx_notification_events_monitor_created ON notification_events(monitor_id, created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_notification_events_created ON notification_events(created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_incidents_open ON incidents(monitor_id) WHERE resolved_at IS NULL`,
	} {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("create index: %w", err)
		}
	}
	return nil
}

func (s *Store) ensureNotificationRetriesTable(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS notification_retries (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    monitor_id       INTEGER NOT NULL,
    endpoint_id      INTEGER NOT NULL,
    event_type       TEXT NOT NULL,
    monitor_name     TEXT NOT NULL DEFAULT '',
    monitor_kind     TEXT NOT NULL DEFAULT '',
    monitor_target   TEXT NOT NULL DEFAULT '',
    monitor_group    TEXT NOT NULL DEFAULT '',
    previous_status  TEXT NOT NULL DEFAULT '',
    current_status   TEXT NOT NULL DEFAULT '',
    checked_at       DATETIME NOT NULL,
    result_detail    TEXT NOT NULL DEFAULT '',
    attempt_count    INTEGER NOT NULL DEFAULT 0,
    max_attempts     INTEGER NOT NULL DEFAULT 3,
    next_attempt_at  DATETIME NOT NULL,
    status           TEXT NOT NULL DEFAULT 'pending',
    error_message    TEXT NOT NULL DEFAULT '',
    created_at       DATETIME NOT NULL,
    updated_at       DATETIME NOT NULL,
    FOREIGN KEY(monitor_id)  REFERENCES monitors(id) ON DELETE CASCADE,
    FOREIGN KEY(endpoint_id) REFERENCES notification_endpoints(id) ON DELETE CASCADE
)`)
	if err != nil {
		return fmt.Errorf("create notification_retries table: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `
CREATE INDEX IF NOT EXISTS idx_notification_retries_due
ON notification_retries(status, next_attempt_at)
WHERE status = 'pending'`)
	if err != nil {
		return fmt.Errorf("create notification_retries index: %w", err)
	}
	// Superseding an older reminder filters by (monitor_id, endpoint_id) while
	// the due index leads with the constant status column, so that update would
	// walk every pending retry. This partial index keeps it to one monitor's
	// rows; it is created here (not in a separate migration) because table
	// repair recreates the table and both indexes with it.
	_, err = s.db.ExecContext(ctx, `
CREATE INDEX IF NOT EXISTS idx_notification_retries_pending_target
ON notification_retries(monitor_id, endpoint_id)
WHERE status = 'pending'`)
	if err != nil {
		return fmt.Errorf("create notification_retries target index: %w", err)
	}
	return nil
}

func (s *Store) ensureMatrixMessageRefsTable(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS matrix_message_refs (
    monitor_id INTEGER NOT NULL,
    target_id  INTEGER NOT NULL,
    event_id   TEXT NOT NULL,
    updated_at DATETIME NOT NULL,
    PRIMARY KEY (monitor_id, target_id),
    FOREIGN KEY(monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
)`)
	if err != nil {
		return fmt.Errorf("create matrix_message_refs table: %w", err)
	}
	return nil
}

func (s *Store) ensureMonitorGroupsTable(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS monitor_groups (
	name TEXT PRIMARY KEY,
	icon_slug TEXT NOT NULL DEFAULT '',
	sort_order INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL
)
`); err != nil {
		return fmt.Errorf("create monitor groups table: %w", err)
	}

	return nil
}

func (s *Store) ensureMonitorGroupIconColumn(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `PRAGMA table_info(monitor_groups)`)
	if err != nil {
		return fmt.Errorf("inspect monitor_groups columns: %w", err)
	}

	hasIconSlug := false
	for rows.Next() {
		var cid int
		var name string
		var columnType string
		var notNull int
		var defaultValue sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &pk); err != nil {
			return fmt.Errorf("scan monitor_groups column: %w", err)
		}
		if name == "icon_slug" {
			hasIconSlug = true
			break
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate monitor_groups columns: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close monitor_groups inspection: %w", err)
	}

	if !hasIconSlug {
		if _, err := s.db.ExecContext(ctx, `ALTER TABLE monitor_groups ADD COLUMN icon_slug TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("add monitor_groups icon_slug column: %w", err)
		}
	}

	return nil
}
