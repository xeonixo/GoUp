package sqlite

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"goup/internal/monitor"
)

func TestListIncidentsOverlapping(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	monID, err := st.CreateMonitor(ctx, CreateMonitorParams{
		Name: "api", Kind: monitor.KindHTTPS, Target: "https://example.com/health",
		Interval: time.Minute, Timeout: 5 * time.Second, Enabled: true, TLSMode: monitor.TLSModeTLS,
	})
	if err != nil {
		t.Fatalf("create monitor: %v", err)
	}

	start := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	resolved := start.Add(15 * time.Minute)
	crossingEnd := start.Add(5 * time.Minute)
	settled := start.Add(-47 * time.Hour)
	if _, err := st.db.ExecContext(ctx, `
INSERT INTO incidents (monitor_id, started_at, resolved_at, cause, last_state)
VALUES (?, ?, ?, 'x', 'down'),
       (?, ?, NULL, 'y', 'down'),
       (?, ?, NULL, 'old open', 'down'),
       (?, ?, ?, 'crossing the period start', 'down'),
       (?, ?, ?, 'settled before the period', 'down')
`, monID, start, resolved, monID, start.Add(time.Hour), monID, start.Add(-48*time.Hour),
		monID, start.Add(-2*time.Hour), crossingEnd, monID, start.Add(-48*time.Hour), settled); err != nil {
		t.Fatalf("insert: %v", err)
	}

	// An incident that began before the period still counts while it lasts into it: open at the
	// period start, or resolved inside it. One that ended before the start does not.
	items, err := st.ListIncidentsOverlapping(ctx, start.Add(-time.Minute))
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(items) != 4 {
		t.Fatalf("got %d incidents, want 4: %+v", len(items), items)
	}
	wantStarts := []time.Time{start.Add(-48 * time.Hour), start.Add(-2 * time.Hour), start, start.Add(time.Hour)}
	for i, want := range wantStarts {
		if !items[i].StartedAt.Equal(want) {
			t.Fatalf("incident %d starts at %v, want %v", i, items[i].StartedAt, want)
		}
	}
	if items[0].ResolvedAt != nil || items[3].ResolvedAt != nil {
		t.Fatalf("unexpected resolve state: %+v %+v", items[0], items[3])
	}
	if items[1].ResolvedAt == nil || items[2].ResolvedAt == nil {
		t.Fatalf("unexpected resolve state: %+v %+v", items[1], items[2])
	}
}

func TestUnknownIncidentRequiresKnownStatus(t *testing.T) {
	for _, tc := range []struct {
		name     string
		previous monitor.Status
		wantOpen int
	}{
		{name: "first unknown", wantOpen: 0},
		{name: "after up", previous: monitor.StatusUp, wantOpen: 1},
		{name: "after degraded", previous: monitor.StatusDegraded, wantOpen: 1},
		{name: "after down", previous: monitor.StatusDown, wantOpen: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			st := openHeartbeatTestStore(t)
			id, err := st.CreateMonitor(ctx, heartbeatParams("unknown"))
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			if tc.previous != "" {
				if err := st.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, CheckedAt: now.Add(-time.Minute), Status: tc.previous}); err != nil {
					t.Fatal(err)
				}
			}
			if err := st.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, CheckedAt: now, Status: monitor.StatusUnknown}); err != nil {
				t.Fatal(err)
			}
			if err := st.RecordMonitorState(ctx, id, monitor.StatusUnknown, "no verdict", now); err != nil {
				t.Fatal(err)
			}
			open, err := st.CountOpenIncidents(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if open != tc.wantOpen {
				t.Fatalf("open incidents = %d, want %d", open, tc.wantOpen)
			}
		})
	}
}

func TestListOpenIncidentStarts(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	monID, err := st.CreateMonitor(ctx, CreateMonitorParams{Name: "api", Kind: monitor.KindHTTPS, Target: "https://example.com", Interval: time.Minute, Timeout: time.Second, Enabled: true, TLSMode: monitor.TLSModeTLS})
	if err != nil {
		t.Fatalf("create monitor: %v", err)
	}
	start := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	if _, err := st.db.ExecContext(ctx, `
INSERT INTO incidents (monitor_id, started_at, resolved_at, cause, last_state)
VALUES (?, ?, ?, 'old', 'down'), (?, ?, NULL, 'now', 'down')
`, monID, start.Add(-time.Hour), start.Add(-30*time.Minute), monID, start); err != nil {
		t.Fatalf("insert: %v", err)
	}
	got, err := st.ListOpenIncidentStarts(ctx)
	if err != nil || len(got) != 1 || !got[monID].Equal(start) {
		t.Fatalf("got %v, %v", got, err)
	}
}

const legacyIncidentCleanupMarkerForTest = "legacy_open_incident_cleanup_v1_completed_at"

func newIncidentMigrationStore(t *testing.T, enabled bool) (*Store, int64) {
	t.Helper()
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	id, err := st.CreateMonitor(ctx, CreateMonitorParams{
		Name: "legacy", Kind: monitor.KindHeartbeat, Interval: time.Minute, Enabled: enabled,
	})
	if err != nil {
		t.Fatalf("create monitor: %v", err)
	}
	return st, id
}

func seedOpenIncident(t *testing.T, st *Store, monitorID int64, startedAt, lastState string) int64 {
	t.Helper()
	result, err := st.db.ExecContext(context.Background(), `
INSERT INTO incidents (monitor_id, started_at, resolved_at, cause, last_state)
VALUES (?, ?, NULL, 'legacy', ?)
`, monitorID, startedAt, lastState)
	if err != nil {
		t.Fatalf("seed incident: %v", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		t.Fatalf("incident id: %v", err)
	}
	return id
}

func rerunLegacyIncidentCleanup(t *testing.T, st *Store) {
	t.Helper()
	ctx := context.Background()
	if _, err := st.db.ExecContext(ctx, `DELETE FROM app_settings WHERE key = ?`, legacyIncidentCleanupMarkerForTest); err != nil {
		t.Fatalf("clear migration marker: %v", err)
	}
	if err := st.initSchema(ctx); err != nil {
		t.Fatalf("rerun schema migration: %v", err)
	}
}

func incidentResolution(t *testing.T, st *Store, incidentID int64) (sql.NullString, string) {
	t.Helper()
	var resolved sql.NullString
	var lastState string
	if err := st.db.QueryRowContext(context.Background(), `
SELECT CAST(resolved_at AS TEXT), last_state FROM incidents WHERE id = ?
`, incidentID).Scan(&resolved, &lastState); err != nil {
		t.Fatalf("load incident: %v", err)
	}
	return resolved, lastState
}

func TestLegacyIncidentMigrationClosesOnlyWronglyOpenUnknown(t *testing.T) {
	const startedAt = "2026-03-01 12:00:00"
	for _, tc := range []struct {
		name         string
		lastState    string
		evidence     string
		wantResolved bool
	}{
		{name: "never known", lastState: "unknown", wantResolved: true},
		{name: "unknown history only", lastState: "unknown", evidence: "unknown", wantResolved: true},
		{name: "known raw result", lastState: "unknown", evidence: "raw"},
		{name: "known hourly rollup", lastState: "unknown", evidence: "hourly"},
		{name: "known daily rollup", lastState: "unknown", evidence: "daily"},
		{name: "known state event origin", lastState: "unknown", evidence: "event-from"},
		{name: "known state event destination", lastState: "unknown", evidence: "event-to"},
		{name: "known latest status", lastState: "unknown", evidence: "latest"},
		{name: "known announced status", lastState: "unknown", evidence: "announced"},
		{name: "known earlier incident", lastState: "unknown", evidence: "incident"},
		{name: "open down without retained history", lastState: "down"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, monitorID := newIncidentMigrationStore(t, true)
			incidentID := seedOpenIncident(t, st, monitorID, startedAt, tc.lastState)
			ctx := context.Background()
			switch tc.evidence {
			case "unknown":
				_, err := st.db.ExecContext(ctx, `
INSERT INTO monitor_results (monitor_id, checked_at, status) VALUES (?, ?, 'unknown');
INSERT INTO monitor_hourly_rollups (monitor_id, hour_bucket, total_checks, unknown_checks, first_checked_at, last_checked_at)
VALUES (?, ?, 1, 1, ?, ?);
INSERT INTO monitor_daily_rollups (monitor_id, day_bucket, total_checks, maintenance_checks, first_checked_at, last_checked_at)
VALUES (?, ?, 1, 1, ?, ?);
INSERT INTO monitor_state_events (monitor_id, checked_at, from_status, to_status) VALUES (?, ?, 'unknown', 'unknown');
`, monitorID, startedAt, monitorID, startedAt, startedAt, startedAt,
					monitorID, startedAt, startedAt, startedAt, monitorID, startedAt)
				if err != nil {
					t.Fatalf("seed unknown history: %v", err)
				}
			case "raw":
				_, err := st.db.ExecContext(ctx, `INSERT INTO monitor_results (monitor_id, checked_at, status) VALUES (?, ?, 'up')`, monitorID, startedAt)
				if err != nil {
					t.Fatal(err)
				}
			case "hourly":
				_, err := st.db.ExecContext(ctx, `
INSERT INTO monitor_hourly_rollups (monitor_id, hour_bucket, total_checks, up_checks, first_checked_at, last_checked_at)
VALUES (?, ?, 1, 1, ?, ?)
`, monitorID, startedAt, startedAt, startedAt)
				if err != nil {
					t.Fatal(err)
				}
			case "daily":
				_, err := st.db.ExecContext(ctx, `
INSERT INTO monitor_daily_rollups (monitor_id, day_bucket, total_checks, degraded_checks, first_checked_at, last_checked_at)
VALUES (?, ?, 1, 1, ?, ?)
`, monitorID, startedAt, startedAt, startedAt)
				if err != nil {
					t.Fatal(err)
				}
			case "event-from":
				_, err := st.db.ExecContext(ctx, `
INSERT INTO monitor_state_events (monitor_id, checked_at, from_status, to_status) VALUES (?, ?, 'up', 'unknown')
`, monitorID, startedAt)
				if err != nil {
					t.Fatal(err)
				}
			case "event-to":
				_, err := st.db.ExecContext(ctx, `
INSERT INTO monitor_state_events (monitor_id, checked_at, from_status, to_status) VALUES (?, ?, 'unknown', 'degraded')
`, monitorID, startedAt)
				if err != nil {
					t.Fatal(err)
				}
			case "latest":
				_, err := st.db.ExecContext(ctx, `UPDATE monitors SET last_status = 'up' WHERE id = ?`, monitorID)
				if err != nil {
					t.Fatal(err)
				}
			case "announced":
				_, err := st.db.ExecContext(ctx, `UPDATE monitors SET announced_status = 'down' WHERE id = ?`, monitorID)
				if err != nil {
					t.Fatal(err)
				}
			case "incident":
				_, err := st.db.ExecContext(ctx, `
INSERT INTO incidents (monitor_id, started_at, resolved_at, last_state) VALUES (?, ?, ?, 'down')
`, monitorID, startedAt, startedAt)
				if err != nil {
					t.Fatal(err)
				}
			}

			rerunLegacyIncidentCleanup(t, st)
			resolved, lastState := incidentResolution(t, st, incidentID)
			if resolved.Valid != tc.wantResolved {
				t.Fatalf("resolved = %v, want resolved %v", resolved, tc.wantResolved)
			}
			if tc.wantResolved && resolved.String != startedAt {
				t.Fatalf("resolved_at = %q, want exact started_at %q", resolved.String, startedAt)
			}
			if lastState != tc.lastState {
				t.Fatalf("last_state = %q, want unchanged %q", lastState, tc.lastState)
			}
			var incidents, notifications int
			if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM incidents WHERE monitor_id = ?`, monitorID).Scan(&incidents); err != nil {
				t.Fatal(err)
			}
			if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM notification_events`).Scan(&notifications); err != nil {
				t.Fatal(err)
			}
			if notifications != 0 {
				t.Fatalf("migration sent %d notifications", notifications)
			}
			wantIncidents := 1
			if tc.evidence == "incident" {
				wantIncidents = 2
			}
			if incidents != wantIncidents {
				t.Fatalf("incidents = %d, want %d; migration must not delete rows", incidents, wantIncidents)
			}
		})
	}
}

func TestLegacyIncidentMigrationClosesPausedIncidentsAtLaterTimestamp(t *testing.T) {
	for _, tc := range []struct {
		name      string
		startedAt string
		updatedAt string
		want      string
	}{
		{name: "pause after start", startedAt: "2026-03-01 12:00:00", updatedAt: "2026-03-01 13:00:00", want: "2026-03-01 13:00:00"},
		{name: "start after pause", startedAt: "2026-03-01 14:00:00", updatedAt: "2026-03-01 13:00:00", want: "2026-03-01 14:00:00"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, monitorID := newIncidentMigrationStore(t, false)
			ctx := context.Background()
			if _, err := st.db.ExecContext(ctx, `UPDATE monitors SET updated_at = ?, last_status = 'unknown' WHERE id = ?`, tc.updatedAt, monitorID); err != nil {
				t.Fatal(err)
			}
			incidentID := seedOpenIncident(t, st, monitorID, tc.startedAt, "down")
			rerunLegacyIncidentCleanup(t, st)
			resolved, lastState := incidentResolution(t, st, incidentID)
			if !resolved.Valid || resolved.String != tc.want {
				t.Fatalf("resolved_at = %v, want exact later timestamp %q", resolved, tc.want)
			}
			if lastState != "down" {
				t.Fatalf("last_state = %q, want down", lastState)
			}
			var lastStatus string
			if err := st.db.QueryRowContext(ctx, `SELECT last_status FROM monitors WHERE id = ?`, monitorID).Scan(&lastStatus); err != nil {
				t.Fatal(err)
			}
			if lastStatus != "unknown" {
				t.Fatalf("monitor last_status = %q, want unknown", lastStatus)
			}

			if _, err := st.db.ExecContext(ctx, `UPDATE monitors SET updated_at = '2026-04-01 00:00:00' WHERE id = ?`, monitorID); err != nil {
				t.Fatal(err)
			}
			rerunLegacyIncidentCleanup(t, st)
			resolved, _ = incidentResolution(t, st, incidentID)
			if !resolved.Valid || resolved.String != tc.want {
				t.Fatalf("repeat migration changed resolved_at to %v, want %q", resolved, tc.want)
			}
		})
	}
}

func TestLegacyIncidentCleanupMarkerSurvivesEvidenceRetention(t *testing.T) {
	st, monitorID := newIncidentMigrationStore(t, true)
	ctx := context.Background()
	const startedAt = "2026-03-01 12:00:00"
	incidentID := seedOpenIncident(t, st, monitorID, startedAt, "unknown")
	if _, err := st.db.ExecContext(ctx, `
INSERT INTO monitor_results (monitor_id, checked_at, status) VALUES (?, ?, 'up')
`, monitorID, startedAt); err != nil {
		t.Fatal(err)
	}
	rerunLegacyIncidentCleanup(t, st)
	if resolved, _ := incidentResolution(t, st, incidentID); resolved.Valid {
		t.Fatalf("unknown after a known result was resolved: %v", resolved)
	}

	if _, err := st.db.ExecContext(ctx, `DELETE FROM monitor_results WHERE monitor_id = ?`, monitorID); err != nil {
		t.Fatal(err)
	}
	if err := st.initSchema(ctx); err != nil {
		t.Fatalf("restart after retention: %v", err)
	}
	if resolved, _ := incidentResolution(t, st, incidentID); resolved.Valid {
		t.Fatalf("retention made a legitimate incident look initial-unknown: %v", resolved)
	}
}

func TestPauseClosureDoesNotPrecedeIncidentStart(t *testing.T) {
	st, monitorID := newIncidentMigrationStore(t, true)
	ctx := context.Background()
	startedAt := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	pausedAt := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	seedOpenIncident(t, st, monitorID, startedAt.Format("2006-01-02 15:04:05"), "down")
	if _, err := st.db.ExecContext(ctx, `UPDATE monitors SET enabled = 0, updated_at = ? WHERE id = ?`, pausedAt, monitorID); err != nil {
		t.Fatal(err)
	}
	incidents, err := st.ListMonitorIncidents(ctx, monitorID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(incidents) != 1 || incidents[0].ResolvedAt == nil || !incidents[0].ResolvedAt.Equal(startedAt) {
		t.Fatalf("incidents = %+v, want resolution at incident start %v", incidents, startedAt)
	}
}
