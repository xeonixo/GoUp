package httpserver

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"goup/internal/monitor"
	"goup/internal/notify"
	store "goup/internal/store/sqlite"
)

type recordingTransitionNotifier struct {
	calls          int
	lastTransition monitor.Transition
}

func (n *recordingTransitionNotifier) Enabled() bool     { return true }
func (n *recordingTransitionNotifier) EndpointID() int64 { return 1 }
func (n *recordingTransitionNotifier) EventType() string { return "status_transition" }
func (n *recordingTransitionNotifier) Notify(_ context.Context, transition monitor.Transition) error {
	n.calls++
	n.lastTransition = transition
	return nil
}

// TestCheckNowAnnouncesTheOutage covers the "check now" button and API: a manual check that sees
// the monitor down must announce it instead of leaving the state change to the next scheduled
// check, which would only see down == down.
func TestCheckNowAnnouncesTheOutage(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cp, err := store.OpenControlPlane(ctx, filepath.Join(dir, "controlplane.db"))
	if err != nil {
		t.Fatalf("open control plane: %v", err)
	}
	t.Cleanup(func() { cp.Close() })
	tenant, err := cp.CreateTenant(ctx, "acme", "Acme", filepath.Join(dir, "acme.db"))
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	st, err := store.Open(ctx, filepath.Join(dir, "tenant.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	id, err := st.CreateMonitor(ctx, store.CreateMonitorParams{
		Name: "api", Kind: monitor.KindTCP, Target: "127.0.0.1:1", Interval: time.Hour,
		Timeout: 2 * time.Second, Enabled: true, NotifyOnRecovery: true,
	})
	if err != nil {
		t.Fatalf("create monitor: %v", err)
	}
	// The monitor was healthy until now, so nothing was announced yet.
	if err := st.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, Status: monitor.StatusUp, CheckedAt: time.Now().UTC().Add(-time.Hour)}); err != nil {
		t.Fatalf("save result: %v", err)
	}

	notifier := &recordingTransitionNotifier{}
	original := heartbeatNotifierBuilder
	heartbeatNotifierBuilder = func(context.Context, *store.ControlPlaneStore, *store.Store, notify.Options) ([]monitor.Notifier, error) {
		return []monitor.Notifier{notifier}, nil
	}
	t.Cleanup(func() { heartbeatNotifierBuilder = original })

	s := &Server{
		store:        st,
		controlStore: cp,
		logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	result, err := s.runMonitorCheckNow(ctx, st, tenant.ID, id)
	if err != nil {
		t.Fatalf("check now: %v", err)
	}
	if result.Status != monitor.StatusDown {
		t.Fatalf("check result = %s, want down", result.Status)
	}
	if notifier.calls != 1 {
		t.Fatalf("notifications = %d, want the down announced", notifier.calls)
	}
	if notifier.lastTransition.Current != monitor.StatusDown {
		t.Fatalf("announced %s -> %s, want the outage", notifier.lastTransition.Previous, notifier.lastTransition.Current)
	}
	snapshot, err := st.GetMonitorSnapshot(ctx, id)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if snapshot.Monitor.AnnouncedStatus != monitor.StatusDown {
		t.Fatalf("announced status = %q, want down", snapshot.Monitor.AnnouncedStatus)
	}

	// Results of a paused monitor are not stored, so the check must not claim success.
	if err := st.SetMonitorEnabled(ctx, id, false); err != nil {
		t.Fatalf("pause monitor: %v", err)
	}
	if _, err := s.runMonitorCheckNow(ctx, st, tenant.ID, id); !errors.Is(err, errMonitorPaused) {
		t.Fatalf("check now on a paused monitor: err = %v, want errMonitorPaused", err)
	}
}
