package sqlite

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"goup/internal/monitor"
)

func TestHealthcheckReportsFailedResultSaves(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id, err := st.CreateMonitor(ctx, CreateMonitorParams{Name: "Shop", Kind: monitor.KindHTTPS, Target: "https://example.com", Interval: time.Minute, Timeout: 5 * time.Second, Enabled: true, TLSMode: monitor.TLSModeTLS})
	if err != nil {
		t.Fatal(err)
	}

	var pages int
	if err := st.db.QueryRow(`PRAGMA page_count`).Scan(&pages); err != nil {
		t.Fatal(err)
	}
	// No room for another page: writing results fails as on a full disk.
	if _, err := st.db.Exec(fmt.Sprintf(`PRAGMA max_page_count = %d`, pages)); err != nil {
		t.Fatal(err)
	}
	huge := strings.Repeat("x", 200<<10)
	now := time.Now().UTC()
	for i := 1; i <= maxConsecutiveSaveFailures; i++ {
		if err := st.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, CheckedAt: now, Status: monitor.StatusDown, Message: huge}); err == nil {
			t.Fatalf("save %d unexpectedly succeeded", i)
		}
		healthErr := st.Healthcheck(ctx)
		if i < maxConsecutiveSaveFailures && healthErr != nil {
			t.Fatalf("%d failed saves must not report the tenant as unhealthy: %v", i, healthErr)
		}
		if i == maxConsecutiveSaveFailures {
			if healthErr == nil || !strings.Contains(healthErr.Error(), "could not be saved") {
				t.Fatalf("failed saves are not reported by the health check: %v", healthErr)
			}
		}
	}

	if _, err := st.db.Exec(fmt.Sprintf(`PRAGMA max_page_count = %d`, pages+1000)); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, CheckedAt: now.Add(time.Minute), Status: monitor.StatusUp}); err != nil {
		t.Fatalf("save after freeing space: %v", err)
	}
	if err := st.Healthcheck(ctx); err != nil {
		t.Fatalf("a successful save must clear the report: %v", err)
	}
}
