package sqlite

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"goup/internal/monitor"
)

// corruptSQLitePage overwrites the root page of a table or index with invalid
// data, as a bad sector or a truncated copy would.
func corruptSQLitePage(t *testing.T, path, object string) {
	t.Helper()
	db, err := openDB(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	var pageSize, root int
	if err := db.QueryRow(`PRAGMA page_size`).Scan(&pageSize); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT rootpage FROM sqlite_master WHERE name = ?`, object).Scan(&root); err != nil {
		t.Fatalf("root page of %s: %v", object, err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close before corrupting: %v", err)
	}
	file, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	junk := bytes.Repeat([]byte{0xff}, pageSize)
	if _, err := file.WriteAt(junk, int64(root-1)*int64(pageSize)); err != nil {
		t.Fatalf("write damaged page: %v", err)
	}
}

func captureUpgradeLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var log bytes.Buffer
	previous := upgradeLogger
	SetUpgradeLogger(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { SetUpgradeLogger(previous) })
	return &log
}

func TestDamagedHistoryTableIsRebuiltWithMonitorDataKept(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "acme.db")
	st, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	id, err := st.CreateMonitor(ctx, CreateMonitorParams{Name: "Shop", Kind: monitor.KindHTTPS, Target: "https://example.com", Interval: time.Minute, Timeout: 5 * time.Second, Enabled: true, TLSMode: monitor.TLSModeTLS})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, CheckedAt: time.Now().UTC(), Status: monitor.StatusUp}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	corruptSQLitePage(t, path, "notification_events")

	log := captureUpgradeLog(t)
	st, err = Open(ctx, path)
	if err != nil {
		t.Fatalf("a damaged history table must not stop the start: %v", err)
	}
	defer st.Close()

	stats, err := st.DashboardStats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stats.MonitorCount != 1 {
		t.Fatalf("monitors after the rebuild = %d, want 1", stats.MonitorCount)
	}
	var events int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM notification_events`).Scan(&events); err != nil {
		t.Fatalf("rebuilt notification_events: %v", err)
	}
	var integrity string
	if err := st.db.QueryRow(`PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("integrity after the rebuild = %q %v", integrity, err)
	}
	copies, err := filepath.Glob(path + ".corrupt-*")
	if err != nil || len(copies) != 1 {
		t.Fatalf("damaged copy = %v %v, want exactly one", copies, err)
	}
	if info, err := os.Stat(copies[0]); err != nil || info.Size() == 0 {
		t.Fatalf("damaged copy must be kept: %v %v", info, err)
	}
	if !strings.Contains(log.String(), "damaged_copy") || !strings.Contains(log.String(), "level=ERROR") {
		t.Fatalf("the rebuild must be logged as an error: %s", log.String())
	}
}

func TestDamagedMonitorTableIsReportedAndNotReplaced(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "acme.db")
	st, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateMonitor(ctx, CreateMonitorParams{Name: "Shop", Kind: monitor.KindHTTPS, Target: "https://example.com", Interval: time.Minute, Timeout: 5 * time.Second, Enabled: true, TLSMode: monitor.TLSModeTLS}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	corruptSQLitePage(t, path, "monitors")
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	st, err = Open(ctx, path)
	if err == nil {
		st.Close()
		t.Fatal("a damaged monitors table must not start as an empty database")
	}
	if !strings.Contains(err.Error(), "damaged") || !strings.Contains(err.Error(), "restore") {
		t.Fatalf("error does not say what to do: %v", err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatalf("the damaged file must stay in place: %v", err)
	}
	if after.Size() != before.Size() {
		t.Fatalf("the damaged file was changed: %d -> %d bytes", before.Size(), after.Size())
	}
	if copies, _ := filepath.Glob(path + ".corrupt-*"); len(copies) != 0 {
		t.Fatalf("the file must not be set aside without a repair: %v", copies)
	}
	if st, err := Open(ctx, path); err == nil {
		st.Close()
		t.Fatal("a second start must report the damage again")
	}
}
