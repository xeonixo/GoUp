package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"goup/internal/monitor"
)

func TestUpdateMonitorRejectsStaleUpdatedAt(t *testing.T) {
	st, err := Open(t.Context(), filepath.Join(t.TempDir(), "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	id, err := st.CreateMonitor(ctx, CreateMonitorParams{
		Name: "web", Kind: monitor.KindHTTPS, Target: "https://example.com",
		Interval: time.Minute, Timeout: 10 * time.Second, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	loadedSnapshot, err := st.GetMonitorSnapshot(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	loaded := loadedSnapshot.Monitor
	// Another admin pauses the monitor while the dialog is open.
	if err := st.SetMonitorEnabled(ctx, id, false); err != nil {
		t.Fatal(err)
	}

	stale := UpdateMonitorParams{ID: id, ExpectedUpdatedAt: loaded.UpdatedAt}
	stale.Name = "renamed"
	stale.Kind = monitor.KindHTTPS
	stale.Target = "https://example.com"
	stale.Interval = time.Minute
	stale.Timeout = 10 * time.Second
	stale.Enabled = true
	if err := st.UpdateMonitor(ctx, stale); !errors.Is(err, ErrMonitorChanged) {
		t.Fatalf("stale save: %v, want ErrMonitorChanged", err)
	}

	currentSnapshot, err := st.GetMonitorSnapshot(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	current := currentSnapshot.Monitor
	if current.Name != "web" || current.Enabled {
		t.Fatalf("stale save changed the monitor: name=%q enabled=%v", current.Name, current.Enabled)
	}

	stale.ExpectedUpdatedAt = current.UpdatedAt
	if err := st.UpdateMonitor(ctx, stale); err != nil {
		t.Fatalf("save with current version: %v", err)
	}
	updatedSnapshot, err := st.GetMonitorSnapshot(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	updated := updatedSnapshot.Monitor
	if updated.Name != "renamed" || !updated.Enabled {
		t.Fatalf("save with current version did not apply: name=%q enabled=%v", updated.Name, updated.Enabled)
	}
}
