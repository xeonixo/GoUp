package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"goup/internal/monitor"
)

// TestFutureLastResultDoesNotFreezeTheMonitor covers a host that stored a result from a wrong
// clock. The stored future timestamp must not mark every later result as stale: that froze the
// monitor (displayed status, incidents and alerts) until real time caught up.
func TestFutureLastResultDoesNotFreezeTheMonitor(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	id, err := st.CreateMonitor(ctx, CreateMonitorParams{
		Name: "api", Kind: monitor.KindHTTPS, Target: "https://example.com", Interval: time.Minute,
		Timeout: 10 * time.Second, Enabled: true, TLSMode: monitor.TLSModeTLS,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	now := time.Now().UTC()
	if err := st.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, Status: monitor.StatusUp, CheckedAt: now.Add(2 * time.Hour)}); err != nil {
		t.Fatalf("save future result: %v", err)
	}

	advances, err := st.MonitorResultAdvancesLatest(ctx, id, now)
	if err != nil {
		t.Fatalf("freshness: %v", err)
	}
	if !advances {
		t.Fatalf("a result from the corrected clock is marked stale")
	}
	if err := st.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, Status: monitor.StatusDown, CheckedAt: now}); err != nil {
		t.Fatalf("save result: %v", err)
	}
	snapshot, err := st.GetMonitorSnapshot(ctx, id)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if snapshot.LastResult == nil || snapshot.LastResult.Status != monitor.StatusDown {
		t.Fatalf("latest status = %+v, want the result from the corrected clock", snapshot.LastResult)
	}
}
