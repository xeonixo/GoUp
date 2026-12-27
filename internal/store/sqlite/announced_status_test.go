package sqlite

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"goup/internal/monitor"
)

// TestAnnouncedStatusSeededOnUpgrade covers databases from before the announced-status column: the
// upgrade seeds it with the current status, so the first result after the upgrade does not
// re-announce an outage that was already known.
func TestAnnouncedStatusSeededOnUpgrade(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "tenant.db")
	st, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	id, err := st.CreateMonitor(ctx, CreateMonitorParams{
		Name: "db", Kind: monitor.KindTCP, Target: "127.0.0.1:1", Interval: time.Minute,
		Timeout: 5 * time.Second, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create monitor: %v", err)
	}
	if err := st.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, Status: monitor.StatusDown, CheckedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("save result: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Drop the column to model a database opened by the previous version, then reopen it.
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	if _, err := raw.ExecContext(ctx, `ALTER TABLE monitors DROP COLUMN announced_status`); err != nil {
		t.Fatalf("drop column: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw: %v", err)
	}

	st, err = Open(ctx, path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer st.Close()
	snapshot, err := st.GetMonitorSnapshot(ctx, id)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if got := snapshot.Monitor.AnnouncedStatus; got != monitor.StatusDown {
		t.Fatalf("announced status after upgrade = %q, want the current status down", got)
	}
}
