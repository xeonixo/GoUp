package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

type MonitorStateEvent struct {
	ID          int64
	MonitorID   int64
	MonitorName string
	GroupName   string
	CheckedAt   time.Time
	FromStatus  string
	ToStatus    string
	Message     string
}

type LatencyPoint struct {
	CheckedAt time.Time
	LatencyMS int
	Status    string
}

func (s *Store) ListMonitorLatencyHistory(ctx context.Context, monitorID int64, since time.Time, limit int) ([]LatencyPoint, error) {
	if limit <= 0 {
		limit = 240
	}

	rows, err := s.db.QueryContext(ctx, `
SELECT checked_at, latency_ms, status
FROM monitor_results
WHERE monitor_id = ? AND checked_at >= ? AND checked_at <= ?
ORDER BY checked_at DESC
LIMIT ?
`, monitorID, since, time.Now().Add(latestResultFutureTolerance).UTC(), limit)
	if err != nil {
		if isMalformedSQLiteError(err) {
			return []LatencyPoint{}, nil
		}
		return nil, fmt.Errorf("list monitor latency history: %w", err)
	}
	defer rows.Close()

	items := make([]LatencyPoint, 0, 60)
	for rows.Next() {
		var item LatencyPoint
		var statusRaw string
		if err := rows.Scan(&item.CheckedAt, &item.LatencyMS, &statusRaw); err != nil {
			if isMalformedSQLiteError(err) {
				return []LatencyPoint{}, nil
			}
			return nil, fmt.Errorf("scan latency point: %w", err)
		}
		item.Status = strings.ToLower(strings.TrimSpace(statusRaw))
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		if isMalformedSQLiteError(err) {
			return []LatencyPoint{}, nil
		}
		return nil, fmt.Errorf("iterate latency points: %w", err)
	}

	for left, right := 0, len(items)-1; left < right; left, right = left+1, right-1 {
		items[left], items[right] = items[right], items[left]
	}

	return items, nil
}

func (s *Store) CountMonitorStateEvents(ctx context.Context) (int64, error) {
	var count int64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM monitor_state_events`).Scan(&count)
	if err != nil {
		if isMalformedSQLiteError(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("count monitor state events: %w", err)
	}
	return count, nil
}

func (s *Store) ListMonitorStateEventsPaginated(ctx context.Context, limit, offset int) ([]MonitorStateEvent, error) {
	if limit <= 0 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}

	rows, err := s.db.QueryContext(ctx, `
SELECT
	e.id,
	e.monitor_id,
	COALESCE(m.name, ''),
	COALESCE(m.group_name, ''),
	e.checked_at,
	e.from_status,
	e.to_status,
	e.message
FROM monitor_state_events e
LEFT JOIN monitors m ON m.id = e.monitor_id
ORDER BY e.checked_at DESC, e.id DESC
LIMIT ? OFFSET ?
`, limit, offset)
	if err != nil {
		if isMalformedSQLiteError(err) {
			return []MonitorStateEvent{}, nil
		}
		return nil, fmt.Errorf("list monitor state events paginated: %w", err)
	}
	defer rows.Close()

	items := make([]MonitorStateEvent, 0, limit)
	for rows.Next() {
		var item MonitorStateEvent
		if err := rows.Scan(
			&item.ID,
			&item.MonitorID,
			&item.MonitorName,
			&item.GroupName,
			&item.CheckedAt,
			&item.FromStatus,
			&item.ToStatus,
			&item.Message,
		); err != nil {
			if isMalformedSQLiteError(err) {
				return []MonitorStateEvent{}, nil
			}
			return nil, fmt.Errorf("scan monitor state event: %w", err)
		}
		item.FromStatus = strings.ToLower(strings.TrimSpace(item.FromStatus))
		item.ToStatus = strings.ToLower(strings.TrimSpace(item.ToStatus))
		item.Message = strings.TrimSpace(item.Message)
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		if isMalformedSQLiteError(err) {
			return []MonitorStateEvent{}, nil
		}
		return nil, fmt.Errorf("iterate monitor state events: %w", err)
	}

	return items, nil
}

func (s *Store) ListRecentMonitorStateEvents(ctx context.Context, limit int) ([]MonitorStateEvent, error) {
	if limit <= 0 {
		limit = 30
	}

	rows, err := s.db.QueryContext(ctx, `
SELECT
	e.id,
	e.monitor_id,
	COALESCE(m.name, ''),
	COALESCE(m.group_name, ''),
	e.checked_at,
	e.from_status,
	e.to_status,
	e.message
FROM monitor_state_events e
LEFT JOIN monitors m ON m.id = e.monitor_id
ORDER BY e.checked_at DESC, e.id DESC
LIMIT ?
`, limit)
	if err != nil {
		if isMalformedSQLiteError(err) {
			return []MonitorStateEvent{}, nil
		}
		return nil, fmt.Errorf("list monitor state events: %w", err)
	}
	defer rows.Close()

	items := make([]MonitorStateEvent, 0, limit)
	for rows.Next() {
		var item MonitorStateEvent
		if err := rows.Scan(
			&item.ID,
			&item.MonitorID,
			&item.MonitorName,
			&item.GroupName,
			&item.CheckedAt,
			&item.FromStatus,
			&item.ToStatus,
			&item.Message,
		); err != nil {
			if isMalformedSQLiteError(err) {
				return []MonitorStateEvent{}, nil
			}
			return nil, fmt.Errorf("scan monitor state event: %w", err)
		}
		item.FromStatus = strings.ToLower(strings.TrimSpace(item.FromStatus))
		item.ToStatus = strings.ToLower(strings.TrimSpace(item.ToStatus))
		item.Message = strings.TrimSpace(item.Message)
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		if isMalformedSQLiteError(err) {
			return []MonitorStateEvent{}, nil
		}
		return nil, fmt.Errorf("iterate monitor state events: %w", err)
	}

	return items, nil
}

type MonitorIncident struct {
	ID         int64
	StartedAt  time.Time
	ResolvedAt *time.Time
	Cause      string
}

// ListMonitorIncidents returns a monitor's most recent incidents, newest first.
func (s *Store) ListMonitorIncidents(ctx context.Context, monitorID int64, limit int) ([]MonitorIncident, error) {
	return s.ListMonitorIncidentsBefore(ctx, monitorID, 0, limit)
}

// ListMonitorIncidentsBefore is ListMonitorIncidents starting after the incident beforeID,
// the last one of the previous page; 0 starts with the newest.
func (s *Store) ListMonitorIncidentsBefore(ctx context.Context, monitorID, beforeID int64, limit int) ([]MonitorIncident, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, started_at, resolved_at, cause
FROM incidents
WHERE monitor_id = ?1
  AND (?2 = 0 OR (started_at, id) < (SELECT started_at, id FROM incidents WHERE id = ?2 AND monitor_id = ?1))
ORDER BY started_at DESC, id DESC
LIMIT ?3
`, monitorID, beforeID, limit)
	if err != nil {
		return nil, fmt.Errorf("list monitor incidents: %w", err)
	}
	defer rows.Close()

	items := make([]MonitorIncident, 0)
	for rows.Next() {
		var item MonitorIncident
		var resolvedAt sql.NullTime
		if err := rows.Scan(&item.ID, &item.StartedAt, &resolvedAt, &item.Cause); err != nil {
			return nil, fmt.Errorf("scan monitor incident: %w", err)
		}
		item.ResolvedAt = nullableTime(resolvedAt)
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate monitor incidents: %w", err)
	}
	return items, nil
}

// ListOpenIncidentStarts returns when each monitor's open incident began, keyed by monitor id.
func (s *Store) ListOpenIncidentStarts(ctx context.Context) (map[int64]time.Time, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT monitor_id, started_at FROM incidents WHERE resolved_at IS NULL ORDER BY started_at`)
	if err != nil {
		return nil, fmt.Errorf("list open incidents: %w", err)
	}
	defer rows.Close()

	starts := make(map[int64]time.Time)
	for rows.Next() {
		var id int64
		var startedAt time.Time
		if err := rows.Scan(&id, &startedAt); err != nil {
			return nil, fmt.Errorf("scan open incident: %w", err)
		}
		starts[id] = startedAt
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate open incidents: %w", err)
	}
	return starts, nil
}
