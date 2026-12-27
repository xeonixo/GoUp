package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// MatrixMessageRef returns the Matrix event ID of the message that announced the
// monitor's current outage for the given notification target, or "" when there
// is none (no alert sent yet, or it was already recovered).
func (s *Store) MatrixMessageRef(ctx context.Context, monitorID, targetID int64) (string, error) {
	if monitorID <= 0 || targetID <= 0 {
		return "", fmt.Errorf("invalid matrix message ref key")
	}
	var eventID string
	err := s.db.QueryRowContext(ctx, `
SELECT event_id FROM matrix_message_refs WHERE monitor_id = ? AND target_id = ?
`, monitorID, targetID).Scan(&eventID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		if isMalformedSQLiteError(err) {
			return "", nil
		}
		return "", fmt.Errorf("load matrix message ref: %w", err)
	}
	return strings.TrimSpace(eventID), nil
}

// SetMatrixMessageRef remembers (or replaces) the Matrix event that carries the
// monitor's outage for the target. A new DOWN alert overwrites a stale ref.
func (s *Store) SetMatrixMessageRef(ctx context.Context, monitorID, targetID int64, eventID string) error {
	eventID = strings.TrimSpace(eventID)
	if monitorID <= 0 || targetID <= 0 || eventID == "" {
		return fmt.Errorf("invalid matrix message ref")
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO matrix_message_refs (monitor_id, target_id, event_id, updated_at)
VALUES (?, ?, ?, ?)
ON CONFLICT(monitor_id, target_id) DO UPDATE SET
    event_id = excluded.event_id,
    updated_at = excluded.updated_at
`, monitorID, targetID, eventID, time.Now().UTC())
	if err != nil {
		if isMalformedSQLiteError(err) {
			return nil
		}
		return fmt.Errorf("save matrix message ref: %w", err)
	}
	return nil
}

// DeleteMatrixMessageRef clears the ref once the outage message was recovered.
func (s *Store) DeleteMatrixMessageRef(ctx context.Context, monitorID, targetID int64) error {
	if monitorID <= 0 || targetID <= 0 {
		return fmt.Errorf("invalid matrix message ref key")
	}
	_, err := s.db.ExecContext(ctx, `
DELETE FROM matrix_message_refs WHERE monitor_id = ? AND target_id = ?
`, monitorID, targetID)
	if err != nil {
		if isMalformedSQLiteError(err) {
			return nil
		}
		return fmt.Errorf("delete matrix message ref: %w", err)
	}
	return nil
}
