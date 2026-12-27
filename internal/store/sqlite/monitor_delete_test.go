package sqlite

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

func TestDeleteMonitorRemovesOnlyItsHistory(t *testing.T) {
	st, err := Open(t.Context(), filepath.Join(t.TempDir(), "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for id := 1; id <= 2; id++ {
		if _, err := st.db.Exec(`INSERT INTO monitors(id,name,kind,target,interval_seconds,timeout_seconds,enabled,created_at,updated_at)
VALUES(?,'m','https','https://example.com',60,5,1,'2026-01-01','2026-01-01')`, id); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?)
INSERT INTO monitor_results(monitor_id,checked_at,status) SELECT ?, '2026-01-01', 'up' FROM n`, 2*deleteResultsBatch+1, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.DeleteMonitor(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[int]int{1: 0, 2: 2*deleteResultsBatch + 1} {
		var got int
		if err := st.db.QueryRow(`SELECT count(*) FROM monitor_results WHERE monitor_id = ?`, id).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("monitor %d has %d results, want %d", id, got, want)
		}
	}
	if err := st.DeleteMonitor(t.Context(), 1); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("second delete: %v, want ErrNoRows", err)
	}
}
