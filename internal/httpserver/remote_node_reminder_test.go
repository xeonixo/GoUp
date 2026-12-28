package httpserver

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"goup/internal/monitor"
	"goup/internal/notify"
	store "goup/internal/store/sqlite"
)

type reminderSpy struct {
	mu          sync.Mutex
	reminders   int
	transitions []monitor.Transition
}

func (s *reminderSpy) Enabled() bool     { return true }
func (s *reminderSpy) EndpointID() int64 { return 42 }
func (s *reminderSpy) EventType() string { return "status_transition" }
func (s *reminderSpy) Notify(_ context.Context, transition monitor.Transition) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.transitions = append(s.transitions, transition)
	if transition.Reminder {
		s.reminders++
	}
	return nil
}

// Reminders are a monitor setting, so the remote-node report path must hand the
// dispatcher the full monitor, not just the assignment. Two buffered results of
// one outage must still produce a single reminder.
func TestRemoteNodeReportSendsDueReminder(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	ctx := context.Background()
	monitorID := env.createMonitor(t, "web", env.node.NodeID, func(p *store.CreateMonitorParams) {
		p.RemindEveryMinutes = 60
	})
	spy := &reminderSpy{}
	original := heartbeatNotifierBuilder
	heartbeatNotifierBuilder = func(context.Context, *store.ControlPlaneStore, *store.Store, notify.Options) ([]monitor.Notifier, error) {
		return []monitor.Notifier{spy}, nil
	}
	t.Cleanup(func() { heartbeatNotifierBuilder = original })

	now := time.Now().UTC()
	announced := now.Add(-5 * time.Hour)
	if err := env.appStore.SaveMonitorResult(ctx, monitor.Result{
		MonitorID: monitorID, CheckedAt: announced, Status: monitor.StatusDown, Message: "refused",
	}); err != nil {
		t.Fatalf("seed result: %v", err)
	}
	if err := env.appStore.SetMonitorAnnouncedStatus(ctx, monitorID, monitor.StatusDown); err != nil {
		t.Fatalf("seed announced status: %v", err)
	}
	if err := env.appStore.SetMonitorLastAlert(ctx, monitorID, &announced); err != nil {
		t.Fatalf("seed last alert: %v", err)
	}

	rec, _ := env.postReport(t, env.token, []remoteNodeResultPayload{
		resultPayload(monitorID, now, monitor.StatusDown),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("report = %d", rec.Code)
	}
	if spy.reminders != 1 {
		t.Fatalf("reminders after one down result = %d, want 1", spy.reminders)
	}

	// Two buffered results of one outage arrive together: the first one sends
	// the reminder, the second must see it and stay quiet.
	if err := env.appStore.SetMonitorLastAlert(ctx, monitorID, &announced); err != nil {
		t.Fatalf("reset last alert: %v", err)
	}
	rec, _ = env.postReport(t, env.token, []remoteNodeResultPayload{
		resultPayload(monitorID, now.Add(time.Second), monitor.StatusDown),
		resultPayload(monitorID, now.Add(2*time.Second), monitor.StatusDown),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("second report = %d", rec.Code)
	}
	if spy.reminders != 2 {
		t.Fatalf("reminders after two buffered results = %d, want exactly one more", spy.reminders)
	}
}
