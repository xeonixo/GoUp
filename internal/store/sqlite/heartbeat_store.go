package sqlite

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"goup/internal/monitor"
	"strings"
	"time"
)

// HeartbeatTarget is the display value stored as target of heartbeat monitors.
const HeartbeatTarget = "heartbeat"

// MinHeartbeatPeriod is the shortest expected ping period.
const MinHeartbeatPeriod = 60 * time.Second

// ensureHeartbeatColumns adds the push-monitor columns: the secret ping token (unique when set),
// the time of the latest ping and whether that ping reported success.
func (s *Store) ensureHeartbeatColumns(ctx context.Context) error {
	if _, err := s.ensureColumn(ctx, "monitors", "heartbeat_token", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if _, err := s.ensureColumn(ctx, "monitors", "last_heartbeat_at", "DATETIME"); err != nil {
		return err
	}
	if _, err := s.ensureColumn(ctx, "monitors", "last_heartbeat_ok", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `
CREATE UNIQUE INDEX IF NOT EXISTS idx_monitors_heartbeat_token
ON monitors(heartbeat_token) WHERE heartbeat_token <> ''`); err != nil {
		return fmt.Errorf("create heartbeat token index: %w", err)
	}
	return nil
}

// newHeartbeatToken returns 32 random bytes, base64url encoded (43 characters).
func newHeartbeatToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate heartbeat token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// normalizeHeartbeatParams forces the fixed fields of a heartbeat monitor: it has no target,
// no TLS/expectation settings and always runs locally.
func normalizeHeartbeatParams(params CreateMonitorParams) CreateMonitorParams {
	if params.Kind != monitor.KindHeartbeat {
		return params
	}
	params.Target = HeartbeatTarget
	params.TLSMode = monitor.TLSModeNone
	params.ExpectedStatusCode = nil
	params.ExpectedText = ""
	params.PromQuery = ""
	params.PromExpectedValue = ""
	params.PromComparison = ""
	params.GRPCService = ""
	params.ExecutorKind, params.ExecutorRef = "local", ""
	return params
}

// GetMonitorSnapshotByHeartbeatToken resolves a ping token to its monitor (sql.ErrNoRows when
// the token is unknown or empty).
func (s *Store) GetMonitorSnapshotByHeartbeatToken(ctx context.Context, token string) (monitor.Snapshot, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return monitor.Snapshot{}, sql.ErrNoRows
	}
	row := s.db.QueryRowContext(ctx, monitorSnapshotSelect+"WHERE m.heartbeat_token = ? AND m.kind = 'heartbeat'", token)
	snapshot, err := scanMonitorSnapshot(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return monitor.Snapshot{}, sql.ErrNoRows
		}
		return monitor.Snapshot{}, err
	}
	return snapshot, nil
}

// HeartbeatPingParams is one push ping. The monitor ID identifies the target; Token is the
// credential the request presented and must still be the monitor's current token.
type HeartbeatPingParams struct {
	MonitorID int64
	Token     string
	At        time.Time
	OK        bool
	// MinSpacing suppresses storing a result for a ping with the same outcome that follows the
	// previous one closer than this. Zero disables the suppression.
	MinSpacing time.Duration
}

// HeartbeatPingOutcome reports what the atomic ping write did.
type HeartbeatPingOutcome struct {
	// Recorded is false when the conditional update lost: a newer ping won, the monitor was
	// deleted, its kind changed or the token was rotated while the request was in flight.
	Recorded bool
	// Enabled is the monitor's enabled flag as read inside the ping transaction.
	Enabled bool
	// Repeat is true for a ping with the same outcome inside MinSpacing whose previous ping also
	// has a matching persisted result. It is acknowledged without storing another result.
	Repeat bool
	// MissedWindow is the Down result stored for the window the monitor was already overdue in
	// before this ping. It is already persisted, so it can be dispatched without saving it again.
	MissedWindow *monitor.Result
}

// RecordHeartbeatPing stores a ping atomically. Inside one transaction it evaluates the previous
// state, stores an overdue Down result for the window that was missed (unless the latest result is
// already down), and then applies the ping with a monotonic, token- and kind-bound update. A ping
// that loses against a newer one aborts without touching anything.
func (s *Store) RecordHeartbeatPing(ctx context.Context, params HeartbeatPingParams) (HeartbeatPingOutcome, error) {
	var outcome HeartbeatPingOutcome
	at := params.At.UTC()
	if at.IsZero() {
		at = time.Now().UTC()
	}
	token := strings.TrimSpace(params.Token)
	if params.MonitorID <= 0 || token == "" {
		return outcome, nil
	}

	maintenance := s.MaintenanceSet(ctx)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return outcome, fmt.Errorf("begin heartbeat transaction: %w", err)
	}
	defer tx.Rollback()

	var (
		kindRaw         string
		groupName       string
		currentToken    string
		intervalSeconds int
		timeoutSeconds  int
		enabledRaw      int
		lastAt          sql.NullTime
		lastOK          int
		lastStatus      sql.NullString
		createdAt       time.Time
		updatedAt       time.Time
	)
	err = tx.QueryRowContext(ctx, `
SELECT kind, group_name, heartbeat_token, interval_seconds, timeout_seconds, enabled,
       last_heartbeat_at, last_heartbeat_ok, last_status, created_at, updated_at
FROM monitors WHERE id = ?`, params.MonitorID).Scan(
		&kindRaw, &groupName, &currentToken, &intervalSeconds, &timeoutSeconds, &enabledRaw,
		&lastAt, &lastOK, &lastStatus, &createdAt, &updatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return outcome, nil
	}
	if err != nil {
		return outcome, fmt.Errorf("load heartbeat monitor: %w", err)
	}
	// The presented credential must still be valid: a rotated token or a kind switch that
	// happened after the lookup must not mutate heartbeat state.
	if kindRaw != string(monitor.KindHeartbeat) || currentToken != token {
		return outcome, nil
	}
	outcome.Enabled = enabledRaw == 1

	deadline := monitor.HeartbeatDeadline(monitor.Monitor{
		Interval: time.Duration(intervalSeconds) * time.Second,
		Timeout:  time.Duration(timeoutSeconds) * time.Second,
	})
	since := updatedAt.UTC()
	if createdAt.UTC().After(since) {
		since = createdAt.UTC()
	}
	if lastAt.Valid {
		since = lastAt.Time.UTC()
	}
	silence := at.Sub(since)
	overdue := silence > deadline
	latestDown := lastStatus.Valid && monitor.Status(strings.TrimSpace(lastStatus.String)) == monitor.StatusDown

	// A late ping must not erase the outage it missed: store the Down result for the overdue
	// window first, then the ping itself. Pings of paused monitors change nothing but their time.
	if outcome.Enabled && overdue && !latestDown {
		missedAt := since.Add(deadline)
		_, inMaintenance := maintenance.Active(params.MonitorID, groupName, missedAt)
		missed := monitor.Result{
			MonitorID:     params.MonitorID,
			CheckedAt:     missedAt,
			Status:        monitor.StatusDown,
			Message:       "No heartbeat for " + monitor.FormatOutageDuration(silence),
			InMaintenance: inMaintenance,
		}
		advanced, err := heartbeatResultAdvances(ctx, tx, missed.MonitorID, missed.CheckedAt)
		if err != nil {
			return outcome, err
		}
		if advanced {
			if err := insertHeartbeatResult(ctx, tx, missed); err != nil {
				return outcome, err
			}
			stored := missed
			outcome.MissedWindow = &stored
		}
	}

	updated, err := tx.ExecContext(ctx, `
UPDATE monitors SET last_heartbeat_at = ?, last_heartbeat_ok = ?
WHERE id = ? AND kind = 'heartbeat' AND heartbeat_token = ?
  AND (last_heartbeat_at IS NULL OR last_heartbeat_at <= ?)`,
		at, boolToInt(params.OK), params.MonitorID, token, at)
	if err != nil {
		return HeartbeatPingOutcome{Enabled: outcome.Enabled}, fmt.Errorf("record heartbeat: %w", err)
	}
	affected, err := updated.RowsAffected()
	if err != nil {
		return HeartbeatPingOutcome{Enabled: outcome.Enabled}, fmt.Errorf("record heartbeat rows affected: %w", err)
	}
	if affected == 0 {
		// A newer ping won the race (or the monitor changed mid-flight). Nothing to process;
		// the deferred rollback also discards a missed-window result.
		return HeartbeatPingOutcome{Enabled: outcome.Enabled}, nil
	}

	// Repeat suppression is decided from the values read inside this transaction, so it cannot
	// interleave with a concurrent ping. A negative age (future timestamp) is never a repeat.
	// Most importantly, a previous ping that failed before its result was saved must be retried,
	// not acknowledged forever as a repeat.
	if lastAt.Valid {
		age := at.Sub(lastAt.Time.UTC())
		if age >= 0 && age < params.MinSpacing && (lastOK == 1) == params.OK {
			previousStatus := monitor.StatusUp
			if lastOK != 1 {
				previousStatus = monitor.StatusDown
			}
			var resultPersisted int
			err := tx.QueryRowContext(ctx, `
SELECT EXISTS (
    SELECT 1 FROM monitor_results
    WHERE monitor_id = ? AND checked_at = ? AND status = ?
)`, params.MonitorID, lastAt.Time.UTC(), string(previousStatus)).Scan(&resultPersisted)
			if err != nil {
				return HeartbeatPingOutcome{Enabled: outcome.Enabled}, fmt.Errorf("check previous heartbeat result: %w", err)
			}
			outcome.Repeat = resultPersisted == 1
		}
	}

	if err := tx.Commit(); err != nil {
		return HeartbeatPingOutcome{}, fmt.Errorf("commit heartbeat transaction: %w", err)
	}
	outcome.Recorded = true
	s.bumpDashboardRevision()
	if outcome.Repeat {
		// The result of a suppressed repeat is not stored; drop the (never applicable) window.
		outcome.MissedWindow = nil
	}
	return outcome, nil
}

// heartbeatResultAdvances applies the same timestamp guard as the denormalized latest columns.
func heartbeatResultAdvances(ctx context.Context, tx *sql.Tx, monitorID int64, checkedAt time.Time) (bool, error) {
	var last sql.NullTime
	err := tx.QueryRowContext(ctx, `SELECT last_checked_at FROM monitors WHERE id = ?`, monitorID).Scan(&last)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("read monitor latest result time: %w", err)
	}
	if !last.Valid {
		return true, nil
	}
	return !last.Time.After(checkedAt.UTC()), nil
}

// insertHeartbeatResult stores one result row and its rollups inside an existing transaction and
// advances the denormalized latest columns, mirroring SaveMonitorResult.
func insertHeartbeatResult(ctx context.Context, tx *sql.Tx, result monitor.Result) error {
	checkedAt := result.CheckedAt.UTC()
	inserted, err := tx.ExecContext(ctx, `
INSERT INTO monitor_results (
    monitor_id, checked_at, status, latency_ms, message,
    http_status_code, tls_valid, tls_not_after, tls_days_remaining, in_maintenance
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`, result.MonitorID, checkedAt, string(result.Status), int(result.Latency.Milliseconds()), strings.TrimSpace(result.Message), result.HTTPStatusCode, nullableBoolInt(result.TLSValid), result.TLSNotAfter, result.TLSDaysRemaining, boolToInt(result.InMaintenance))
	if err != nil {
		return fmt.Errorf("save heartbeat result: %w", err)
	}
	resultID, err := inserted.LastInsertId()
	if err != nil {
		return fmt.Errorf("read heartbeat result id: %w", err)
	}
	if err := updateMonitorLatestResult(ctx, tx, resultID, result, checkedAt); err != nil {
		return err
	}
	if err := upsertHourlyRollup(ctx, tx, result.MonitorID, checkedAt, result.Status, int(result.Latency.Milliseconds()), result.InMaintenance); err != nil {
		return err
	}
	if err := upsertDailyRollup(ctx, tx, result.MonitorID, checkedAt, result.Status, int(result.Latency.Milliseconds()), result.InMaintenance); err != nil {
		return err
	}
	return nil
}

// SaveHeartbeatResult persists a push result only while its monitor generation is unchanged.
// The conditional write is the dispatch linearization point: rotation, pause, a kind switch or
// a newer/different ping before this transaction suppresses the result; a later configuration
// change cannot retract an already committed result.
func (s *Store) SaveHeartbeatResult(ctx context.Context, result monitor.Result, token string) (bool, error) {
	checkedAt := result.CheckedAt.UTC()
	token = strings.TrimSpace(token)
	if result.MonitorID <= 0 || token == "" || checkedAt.IsZero() {
		return false, nil
	}
	expectedOK := 1
	if result.Status == monitor.StatusDown {
		expectedOK = 0
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin heartbeat result transaction: %w", err)
	}
	defer tx.Rollback()

	// Besides checking the generation, this write acquires SQLite's write lock before the result
	// insert, so the generation cannot change between the check and the commit.
	current, err := tx.ExecContext(ctx, `
UPDATE monitors SET last_heartbeat_at = last_heartbeat_at
WHERE id = ? AND kind = 'heartbeat' AND heartbeat_token = ? AND enabled = 1
  AND last_heartbeat_at = ? AND last_heartbeat_ok = ?`,
		result.MonitorID, token, checkedAt, expectedOK)
	if err != nil {
		return false, fmt.Errorf("check heartbeat result generation: %w", err)
	}
	affected, err := current.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("check heartbeat result generation rows affected: %w", err)
	}
	if affected == 0 {
		return false, nil
	}
	if err := insertHeartbeatResult(ctx, tx, result); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit heartbeat result transaction: %w", err)
	}
	s.bumpDashboardRevision()
	return true, nil
}

// rebaseStaleHeartbeat clears the heartbeat state of a freshly resumed monitor whose stored ping
// lies before its own deadline: resuming starts a fresh window, while a ping that arrived during
// the pause (and is still recent) is kept. The caller owns the transaction and its commit.
func rebaseStaleHeartbeat(ctx context.Context, tx *sql.Tx, monitorID int64, now time.Time) error {
	var (
		kindRaw         string
		intervalSeconds int
		timeoutSeconds  int
		lastAt          sql.NullTime
	)
	err := tx.QueryRowContext(ctx, `
SELECT kind, interval_seconds, timeout_seconds, last_heartbeat_at FROM monitors WHERE id = ?`,
		monitorID).Scan(&kindRaw, &intervalSeconds, &timeoutSeconds, &lastAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("load heartbeat state: %w", err)
	}
	if kindRaw != string(monitor.KindHeartbeat) || !lastAt.Valid {
		return nil
	}
	deadline := monitor.HeartbeatDeadline(monitor.Monitor{
		Interval: time.Duration(intervalSeconds) * time.Second,
		Timeout:  time.Duration(timeoutSeconds) * time.Second,
	})
	if now.Sub(lastAt.Time.UTC()) <= deadline {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE monitors SET last_heartbeat_at = NULL, last_heartbeat_ok = 1
WHERE id = ? AND kind = 'heartbeat'`, monitorID); err != nil {
		return fmt.Errorf("rebase heartbeat state: %w", err)
	}
	return nil
}

// RegenerateHeartbeatToken replaces the ping token of a heartbeat monitor and returns the new
// one; the old URL stops working immediately. sql.ErrNoRows when no heartbeat monitor matches.
func (s *Store) RegenerateHeartbeatToken(ctx context.Context, monitorID int64) (string, error) {
	token, err := newHeartbeatToken()
	if err != nil {
		return "", err
	}
	result, err := s.db.ExecContext(ctx, `
UPDATE monitors SET heartbeat_token = ?, updated_at = ?
WHERE id = ? AND kind = 'heartbeat'`, token, time.Now().UTC(), monitorID)
	if err != nil {
		return "", fmt.Errorf("regenerate heartbeat token: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return "", fmt.Errorf("regenerate heartbeat token rows affected: %w", err)
	}
	if affected == 0 {
		return "", sql.ErrNoRows
	}
	return token, nil
}

// RebaseStaleHeartbeats clears the ping state of heartbeat monitors whose stored ping
// lies before their own deadline (same rule as rebaseStaleHeartbeat, but for every
// heartbeat monitor). A freshly reactivated tenant starts with clean windows instead of
// a flood of "no heartbeat" alerts for the time it was deactivated.
func (s *Store) RebaseStaleHeartbeats(ctx context.Context) error {
	now := time.Now().UTC()
	rows, err := s.db.QueryContext(ctx, `
SELECT id, interval_seconds, timeout_seconds, last_heartbeat_at FROM monitors
WHERE kind = 'heartbeat' AND last_heartbeat_at IS NOT NULL`)
	if err != nil {
		return fmt.Errorf("load heartbeat monitors for rebase: %w", err)
	}
	var staleIDs []int64
	for rows.Next() {
		var (
			id              int64
			intervalSeconds int
			timeoutSeconds  int
			lastAt          time.Time
		)
		if err := rows.Scan(&id, &intervalSeconds, &timeoutSeconds, &lastAt); err != nil {
			rows.Close()
			return fmt.Errorf("scan heartbeat monitor for rebase: %w", err)
		}
		deadline := monitor.HeartbeatDeadline(monitor.Monitor{
			Interval: time.Duration(intervalSeconds) * time.Second,
			Timeout:  time.Duration(timeoutSeconds) * time.Second,
		})
		if now.Sub(lastAt.UTC()) > deadline {
			staleIDs = append(staleIDs, id)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate heartbeat monitors for rebase: %w", err)
	}
	rows.Close()
	for _, id := range staleIDs {
		if _, err := s.db.ExecContext(ctx, `
UPDATE monitors SET last_heartbeat_at = NULL, last_heartbeat_ok = 1
WHERE id = ? AND kind = 'heartbeat'`, id); err != nil {
			return fmt.Errorf("rebase heartbeat state: %w", err)
		}
	}
	return nil
}
