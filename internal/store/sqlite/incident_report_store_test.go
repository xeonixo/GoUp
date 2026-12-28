package sqlite

import (
	"context"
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
