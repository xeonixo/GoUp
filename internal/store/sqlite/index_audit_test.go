package sqlite

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"goup/internal/monitor"
)

func explainDBQueryPlan(t *testing.T, db *sql.DB, query string, args ...any) []string {
	t.Helper()
	rows, err := db.Query("EXPLAIN QUERY PLAN "+query, args...)
	if err != nil {
		t.Fatalf("explain: %v\n%s", err, query)
	}
	defer rows.Close()
	var details []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan explain: %v", err)
		}
		details = append(details, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate explain: %v", err)
	}
	if len(details) == 0 {
		t.Fatalf("empty query plan for %s", query)
	}
	return details
}

func dbIndexNames(t *testing.T, db *sql.DB, table string) map[string]bool {
	t.Helper()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = ?`, table)
	if err != nil {
		t.Fatalf("list indexes of %s: %v", table, err)
	}
	defer rows.Close()
	names := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan index name: %v", err)
		}
		names[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate indexes: %v", err)
	}
	return names
}

func assertPlanUses(t *testing.T, plan []string, want, query string) {
	t.Helper()
	joined := strings.Join(plan, "\n")
	if !strings.Contains(joined, want) {
		t.Fatalf("plan does not use %s:\n%s\nquery: %s", want, joined, query)
	}
}

func assertPlanScansNothing(t *testing.T, plan []string, table, query string) {
	t.Helper()
	for _, detail := range plan {
		upper := strings.ToUpper(detail)
		if strings.Contains(upper, "SCAN "+strings.ToUpper(table)) || strings.Contains(upper, "TEMP B-TREE") {
			t.Fatalf("plan scans or sorts %s: %s\nquery: %s", table, detail, query)
		}
	}
}

func openAuditTenantStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(t.Context(), filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatalf("open tenant store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func openAuditControlPlane(t *testing.T) *ControlPlaneStore {
	t.Helper()
	cp, err := OpenControlPlane(t.Context(), filepath.Join(t.TempDir(), "controlplane.db"))
	if err != nil {
		t.Fatalf("open control-plane store: %v", err)
	}
	t.Cleanup(func() { cp.Close() })
	return cp
}

// Incidents are the one per-tenant table that is never pruned, so its reads
// must stay on index seeks for the lifetime of the installation.
func TestIncidentIndexesSeekInsteadOfScanning(t *testing.T) {
	ctx := t.Context()
	st := openAuditTenantStore(t)

	indexes := dbIndexNames(t, st.db, "incidents")
	for _, want := range []string{"idx_incidents_started_at", "idx_incidents_monitor_started", "idx_incidents_open"} {
		if !indexes[want] {
			t.Fatalf("missing incident index %s, got %v", want, indexes)
		}
	}
	if indexes["idx_incidents_monitor"] {
		t.Fatal("idx_incidents_monitor is a plain prefix of idx_incidents_monitor_started; keeping both doubles the insert cost")
	}

	// SLA report: ListIncidentsOverlapping (incident_report_store.go). It must also see incidents
	// that began before the period, so an open incident forces a walk of the start index; the order
	// comes from the index itself and no temporary sort is needed. Incidents stay rare next to
	// results (one per outage, flapping protection on), and the report runs on request.
	slaQuery := `SELECT id, monitor_id, started_at, resolved_at FROM incidents
WHERE started_at >= ?1 OR resolved_at IS NULL OR resolved_at >= ?1
ORDER BY started_at ASC, id ASC`
	plan := explainDBQueryPlan(t, st.db, slaQuery, time.Now().UTC())
	assertPlanUses(t, plan, "idx_incidents_started_at", slaQuery)
	for _, detail := range plan {
		if strings.Contains(strings.ToUpper(detail), "TEMP B-TREE") {
			t.Fatalf("SLA report sorts incidents: %s\nquery: %s", detail, slaQuery)
		}
	}

	// Monitor history keyset: ListMonitorIncidentsBefore (monitor_state_event_store.go).
	keysetQuery := `SELECT id, started_at, resolved_at, cause FROM incidents
WHERE monitor_id = ?1
  AND (?2 = 0 OR (started_at, id) < (SELECT started_at, id FROM incidents WHERE id = ?2 AND monitor_id = ?1))
ORDER BY started_at DESC, id DESC
LIMIT ?3`
	plan = explainDBQueryPlan(t, st.db, keysetQuery, int64(1), int64(0), 20)
	assertPlanUses(t, plan, "idx_incidents_monitor_started", keysetQuery)
	assertPlanScansNothing(t, plan, "incidents", keysetQuery)

	// Open-incident lookups keep their partial index.
	openQuery := `SELECT id, started_at FROM incidents WHERE monitor_id = ? AND resolved_at IS NULL`
	plan = explainDBQueryPlan(t, st.db, openQuery, int64(1))
	assertPlanUses(t, plan, "idx_incidents_open", openQuery)

	// The store methods still work with the new indexes in place.
	now := time.Now().UTC().Truncate(time.Second)
	monitorID, err := st.CreateMonitor(ctx, CreateMonitorParams{
		Name: "Web", Kind: monitor.KindHTTPS, Target: "https://example.com", Interval: time.Minute,
		Timeout: 10 * time.Second, Enabled: true, TLSMode: monitor.TLSModeTLS,
	})
	if err != nil {
		t.Fatalf("create monitor: %v", err)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO incidents (monitor_id, started_at, resolved_at, cause) VALUES (?, ?, NULL, 'down')`, monitorID, now); err != nil {
		t.Fatalf("seed incident: %v", err)
	}
	rows, err := st.ListIncidentsOverlapping(ctx, now.Add(-time.Minute))
	if err != nil || len(rows) != 1 || rows[0].StartedAt != now {
		t.Fatalf("ListIncidentsOverlapping = %+v err=%v", rows, err)
	}
	incidents, err := st.ListMonitorIncidents(ctx, monitorID, 10)
	if err != nil || len(incidents) != 1 || incidents[0].Cause != "down" {
		t.Fatalf("ListMonitorIncidents = %+v err=%v", incidents, err)
	}
}

func TestLegacyIncidentIndexIsDropped(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "legacy.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open legacy db: %v", err)
	}
	if _, err := raw.Exec(`CREATE TABLE incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    monitor_id INTEGER NOT NULL,
    started_at DATETIME NOT NULL,
    resolved_at DATETIME,
    cause TEXT NOT NULL DEFAULT '',
    last_state TEXT NOT NULL DEFAULT 'down'
);
CREATE INDEX idx_incidents_monitor ON incidents(monitor_id);
INSERT INTO incidents (monitor_id, started_at, cause) VALUES (1, '2026-01-01T00:00:00Z', 'down');
`); err != nil {
		t.Fatalf("seed legacy db: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close legacy db: %v", err)
	}

	st, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("migrate legacy db: %v", err)
	}
	defer st.Close()

	indexes := dbIndexNames(t, st.db, "incidents")
	if indexes["idx_incidents_monitor"] {
		t.Fatal("migration left the redundant incident index in place")
	}
	for _, want := range []string{"idx_incidents_started_at", "idx_incidents_monitor_started", "idx_incidents_open"} {
		if !indexes[want] {
			t.Fatalf("migration did not create %s, got %v", want, indexes)
		}
	}
	incidents, err := st.ListMonitorIncidents(ctx, 1, 10)
	if err != nil || len(incidents) != 1 {
		t.Fatalf("migrated incidents = %+v err=%v", incidents, err)
	}
}

// Superseding an older reminder must not walk every pending retry.
func TestNotificationRetrySupersedeUsesTargetIndex(t *testing.T) {
	st := openAuditTenantStore(t)
	query := `UPDATE notification_retries
SET status = 'superseded', error_message = 'superseded: newer reminder', updated_at = ?
WHERE monitor_id = ? AND endpoint_id = ? AND reminder = 1 AND status = 'pending'`
	plan := explainDBQueryPlan(t, st.db, query, time.Now().UTC(), int64(1), int64(2))
	assertPlanUses(t, plan, "idx_notification_retries_pending_target", query)
}

// The subscriber lookup runs once per incident notification per monitor, and
// the token lookups back the links of every confirmation email.
func TestStatusPageSubscriptionLookupsUseIndexes(t *testing.T) {
	st := openAuditTenantStore(t)

	subsQuery := `SELECT s.id FROM status_page_subscriptions s
JOIN status_page_subscription_monitors sm ON sm.subscription_id = s.id
JOIN status_page_monitors sp ON sp.monitor_id = sm.monitor_id
WHERE sm.monitor_id = ? AND s.confirmed_at IS NOT NULL
ORDER BY s.id ASC`
	plan := explainDBQueryPlan(t, st.db, subsQuery, int64(1))
	assertPlanUses(t, plan, "idx_status_page_sub_monitors", subsQuery)
	for _, detail := range plan {
		if strings.Contains(strings.ToUpper(detail), "SCAN SM") {
			t.Fatalf("subscriber lookup scans the join table: %s", detail)
		}
	}

	confirmQuery := `SELECT id, confirm_token_hash, confirm_sent_at, confirmed_at FROM status_page_subscriptions WHERE confirm_token_hash = ? AND confirm_token_hash <> ''`
	plan = explainDBQueryPlan(t, st.db, confirmQuery, "hash")
	assertPlanUses(t, plan, "idx_status_page_subs_confirm", confirmQuery)

	unsubQuery := `SELECT id, unsubscribe_token_hash FROM status_page_subscriptions WHERE unsubscribe_token_hash = ? AND unsubscribe_token_hash <> ''`
	plan = explainDBQueryPlan(t, st.db, unsubQuery, "token")
	assertPlanUses(t, plan, "idx_status_page_subs_unsub", unsubQuery)
}

// The control plane holds every tenant: the audit prune runs on the largest
// table, and user-centric lookups happen while listing or removing users.
func TestControlPlaneHotPathIndexesSeek(t *testing.T) {
	cp := openAuditControlPlane(t)

	pruneQuery := `DELETE FROM audit_events WHERE created_at < ?`
	plan := explainDBQueryPlan(t, cp.db, pruneQuery, time.Now().UTC())
	assertPlanUses(t, plan, "idx_audit_events_created_at", pruneQuery)
	assertPlanScansNothing(t, plan, "audit_events", pruneQuery)

	identitiesQuery := `SELECT COUNT(*) FROM user_identities WHERE user_id = ?`
	plan = explainDBQueryPlan(t, cp.db, identitiesQuery, int64(1))
	assertPlanUses(t, plan, "idx_user_identities_user", identitiesQuery)

	membershipsQuery := `SELECT COUNT(*) FROM tenant_memberships WHERE user_id = ?`
	plan = explainDBQueryPlan(t, cp.db, membershipsQuery, int64(1))
	assertPlanUses(t, plan, "idx_tenant_memberships_user", membershipsQuery)
}

// last_seen_at and (tenant_id, node_id, created_at) are only ever written to;
// the reads are served by other indexes. A database from an older GoUp drops
// both on open (the fixture below is a v0.8.0 control plane).
func TestUnusedRemoteNodeIndexesAreDropped(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "controlplane.db")
	loadFixture(t, path, "testdata/v0.8.0-controlplane.sql")

	cp, err := OpenControlPlane(ctx, path)
	if err != nil {
		t.Fatalf("migrate legacy control plane: %v", err)
	}
	defer cp.Close()

	nodes := dbIndexNames(t, cp.db, "remote_nodes")
	if nodes["idx_remote_nodes_last_seen"] {
		t.Fatal("unused remote_nodes last_seen index still present; every node poll maintains it")
	}
	for _, want := range []string{"idx_remote_nodes_tenant", "idx_remote_nodes_access_token_fingerprint"} {
		if !nodes[want] {
			t.Fatalf("missing used index %s, got %v", want, nodes)
		}
	}
	events := dbIndexNames(t, cp.db, "remote_node_events")
	if events["idx_remote_node_events_tenant_node_created"] {
		t.Fatal("unused remote_node_events tenant-node index still present")
	}
	if !events["idx_remote_node_events_tenant_created"] {
		t.Fatalf("missing idx_remote_node_events_tenant_created, got %v", events)
	}
}
