package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"goup/internal/monitor"
)

func TestRollupBackfillDoesNotDuplicateLiveRollups(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	monitorID := insertMaintenanceMonitor(t, ctx, st)
	now := time.Now().UTC()
	base := now.Add(-2 * time.Hour).Truncate(time.Hour)
	for i := 0; i < 60; i++ {
		status := monitor.StatusUp
		if i%2 == 1 {
			status = monitor.StatusDown
		}
		result := monitor.Result{MonitorID: monitorID, CheckedAt: base.Add(time.Duration(i) * 20 * time.Second), Status: status}
		if err := st.SaveMonitorResult(ctx, result); err != nil {
			t.Fatalf("save result %d: %v", i, err)
		}
	}

	if _, err := st.RunMaintenance(ctx, now); err != nil {
		t.Fatalf("run maintenance: %v", err)
	}

	for _, rollups := range []struct{ name, query string }{
		{"hourly", `SELECT COUNT(*), COALESCE(SUM(total_checks), 0), COALESCE(SUM(up_checks), 0) FROM monitor_hourly_rollups WHERE monitor_id = ?`},
		{"daily", `SELECT COUNT(*), COALESCE(SUM(total_checks), 0), COALESCE(SUM(up_checks), 0) FROM monitor_daily_rollups WHERE monitor_id = ?`},
	} {
		var rows, total, up int
		if err := st.db.QueryRow(rollups.query, monitorID).Scan(&rows, &total, &up); err != nil {
			t.Fatalf("%s rollups: %v", rollups.name, err)
		}
		if rows != 1 || total != 60 || up != 30 {
			t.Errorf("%s rollups = %d rows, %d checks, %d up; want 1, 60, 30", rollups.name, rows, total, up)
		}
	}
}

func TestRollupBucketFormatRepairKeepsComplementaryRows(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	monitorID := insertMaintenanceMonitor(t, ctx, st)

	insert := func(bucket string, total, up int, first, last string) {
		t.Helper()
		if _, err := st.db.ExecContext(ctx, `
INSERT INTO monitor_daily_rollups (monitor_id, day_bucket, total_checks, up_checks, first_checked_at, last_checked_at)
VALUES (?, ?, ?, ?, ?, ?)
`, monitorID, bucket, total, up, first, last); err != nil {
			t.Fatalf("insert %s %s: %v", bucket, first, err)
		}
	}
	// The backfill of an old version wrote the same checks a second time, without suffix.
	insert("2026-12-01 00:00:00 +0000 UTC", 10, 10, "2026-12-01 08:10:00 +0000 UTC", "2026-12-01 08:59:00 +0000 UTC")
	insert("2026-12-01 00:00:00", 10, 10, "2026-12-01 08:10:00 +0000 UTC", "2026-12-01 08:59:00 +0000 UTC")
	// Two rows that cover different parts of the day: both must be kept, only merged.
	insert("2026-12-02 00:00:00 +0000 UTC", 50, 50, "2026-12-02 10:00:00 +0000 UTC", "2026-12-02 23:59:00 +0000 UTC")
	insert("2026-12-02 00:00:00", 40, 40, "2026-12-02 00:00:00 +0000 UTC", "2026-12-02 09:59:00 +0000 UTC")
	// Rows that overlap in part: it cannot be told which checks they share, so nothing changes.
	insert("2026-12-03 00:00:00 +0000 UTC", 50, 50, "2026-12-03 06:00:00 +0000 UTC", "2026-12-03 23:59:00 +0000 UTC")
	insert("2026-12-03 00:00:00", 40, 40, "2026-12-03 00:00:00 +0000 UTC", "2026-12-03 12:00:00 +0000 UTC")

	if err := st.ensureRollupBucketFormat(ctx, time.Now().UTC()); err != nil {
		t.Fatalf("repair: %v", err)
	}

	rows, err := st.db.Query(`
SELECT substr(day_bucket, 1, 10), length(day_bucket), total_checks, up_checks, first_checked_at, last_checked_at
FROM monitor_daily_rollups ORDER BY day_bucket`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	type row struct {
		day         string
		length      int
		total, up   int
		first, last time.Time
	}
	var got []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.day, &r.length, &r.total, &r.up, &r.first, &r.last); err != nil {
			t.Fatal(err)
		}
		got = append(got, r)
	}
	if len(got) != 4 {
		t.Fatalf("rows = %+v, want 4 (one duplicate removed)", got)
	}
	if got[0].day != "2026-12-01" || got[0].length != len("2026-12-01 00:00:00 +0000 UTC") || got[0].total != 10 {
		t.Errorf("duplicate day = %+v", got[0])
	}
	if got[1].day != "2026-12-02" || got[1].length != len("2026-12-02 00:00:00 +0000 UTC") || got[1].total != 90 || got[1].up != 90 || !got[1].first.Equal(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("complementary day was not merged without loss: %+v", got[1])
	}
	if got[2].day != "2026-12-03" || got[2].length != 19 || got[3].day != "2026-12-03" || got[3].total != 50 {
		t.Errorf("partly overlapping rows must stay as they are: %+v", got[2:])
	}

	// One-time: a second run changes nothing.
	before := len(got)
	if err := st.ensureRollupBucketFormat(ctx, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	var after int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM monitor_daily_rollups`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("second run changed %d rows to %d", before, after)
	}
}

func TestRollupReadersIncludeBucketsWithoutSuffix(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	monitorID := insertMaintenanceMonitor(t, ctx, st)

	since := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if _, err := st.db.ExecContext(ctx, `
INSERT INTO monitor_hourly_rollups (monitor_id, hour_bucket, total_checks, up_checks, first_checked_at, last_checked_at)
VALUES (?, '2026-12-01 00:00:00', 5, 5, ?, ?), (?, '2026-12-01 01:00:00 +0000 UTC', 7, 7, ?, ?)
`, monitorID, since, since, monitorID, since.Add(time.Hour), since.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	hourly, err := st.ListMonitorHourlyRollupsSince(ctx, since)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, row := range hourly {
		total += row.TotalChecks
	}
	if len(hourly) != 2 || total != 12 {
		t.Fatalf("hourly rows at the boundary = %d with %d checks, want 2 with 12", len(hourly), total)
	}

	if _, err := st.db.ExecContext(ctx, `
INSERT INTO monitor_daily_rollups (monitor_id, day_bucket, total_checks, up_checks, first_checked_at, last_checked_at)
VALUES (?, '2026-12-01 00:00:00', 5, 5, ?, ?)
`, monitorID, since, since); err != nil {
		t.Fatal(err)
	}
	daily, err := st.ListMonitorDailyRollupsSince(ctx, since)
	if err != nil {
		t.Fatal(err)
	}
	if len(daily) != 1 || daily[0].TotalChecks != 5 {
		t.Fatalf("daily rows at the boundary = %+v, want the row without suffix", daily)
	}
}
