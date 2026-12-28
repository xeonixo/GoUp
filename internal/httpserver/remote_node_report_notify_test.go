package httpserver

import (
	"context"
	"net/http"
	"testing"
	"time"

	"goup/internal/monitor"
	"goup/internal/notify"
	store "goup/internal/store/sqlite"
)

func withTransitionNotifier(t *testing.T) *recordingTransitionNotifier {
	t.Helper()
	notifier := &recordingTransitionNotifier{}
	original := heartbeatNotifierBuilder
	heartbeatNotifierBuilder = func(context.Context, *store.ControlPlaneStore, *store.Store, notify.Options) ([]monitor.Notifier, error) {
		return []monitor.Notifier{notifier}, nil
	}
	t.Cleanup(func() { heartbeatNotifierBuilder = original })
	return notifier
}

// TestRemoteNodeReportAnnouncesBufferedResultsOnce covers a report with several buffered results
// for one monitor: only the first one is a transition, the rest carry the changed state.
func TestRemoteNodeReportAnnouncesBufferedResultsOnce(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	notifier := withTransitionNotifier(t)
	ctx := context.Background()
	monitorID := env.createMonitor(t, "buffered", env.node.NodeID, nil)
	now := time.Now().UTC()
	if err := env.appStore.SaveMonitorResult(ctx, monitor.Result{MonitorID: monitorID, Status: monitor.StatusUp, CheckedAt: now.Add(-time.Hour)}); err != nil {
		t.Fatalf("save result: %v", err)
	}
	if err := env.appStore.SetMonitorAnnouncedStatus(ctx, monitorID, monitor.StatusUp); err != nil {
		t.Fatalf("announced status: %v", err)
	}

	results := make([]remoteNodeResultPayload, 0, 4)
	for i := 3; i >= 0; i-- {
		results = append(results, resultPayload(monitorID, now.Add(-time.Duration(i)*time.Minute), monitor.StatusDown))
	}
	rec, decoded := env.postReport(t, env.token, results)
	if rec.Code != http.StatusOK || decoded["accepted"].(float64) != 4 {
		t.Fatalf("report: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if notifier.calls != 1 {
		t.Fatalf("notifications = %d, want one alert for the buffered outage", notifier.calls)
	}
}

func TestRemoteNodeReportDiscardsResultFromOldCheckHash(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	notifier := withTransitionNotifier(t)
	ctx := context.Background()
	monitorID := env.createMonitor(t, "edited", env.node.NodeID, nil)
	now := time.Now().UTC()
	if err := env.appStore.SaveMonitorResult(ctx, monitor.Result{MonitorID: monitorID, Status: monitor.StatusUp, CheckedAt: now.Add(-time.Hour)}); err != nil {
		t.Fatalf("save baseline: %v", err)
	}
	if err := env.appStore.SetMonitorAnnouncedStatus(ctx, monitorID, monitor.StatusUp); err != nil {
		t.Fatalf("announce baseline: %v", err)
	}
	code, poll := env.postPollJSON(t, `{}`, nil)
	if code != http.StatusOK || len(poll.AssignedMonitors) != 1 {
		t.Fatalf("poll: status=%d monitors=%d", code, len(poll.AssignedMonitors))
	}
	oldHash, _ := poll.AssignedMonitors[0]["check_hash"].(string)
	if oldHash == "" {
		t.Fatal("poll assignment has no check hash")
	}
	if err := env.appStore.UpdateMonitorTarget(ctx, monitorID, "https://example.org"); err != nil {
		t.Fatalf("edit target: %v", err)
	}
	result := resultPayload(monitorID, now, monitor.StatusDown)
	result.CheckHash = oldHash
	rec, decoded := env.postReport(t, env.token, []remoteNodeResultPayload{result})
	if rec.Code != http.StatusOK || decoded["accepted"].(float64) != 1 {
		t.Fatalf("report: status=%d body=%s", rec.Code, rec.Body.String())
	}
	stored, err := env.appStore.ListMonitorResults(ctx, monitorID, 10)
	if err != nil || len(stored) != 1 {
		t.Fatalf("stored results = %d, want only the baseline (err %v)", len(stored), err)
	}
	if notifier.calls != 0 {
		t.Fatalf("stale remote result sent %d notifications", notifier.calls)
	}
}

func TestRemoteNodePollReportRoundTripStoresCurrentSettings(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	notifier := withTransitionNotifier(t)
	ctx := context.Background()
	status := 201
	monitorID := env.createMonitor(t, "complete", env.node.NodeID, func(params *store.CreateMonitorParams) {
		params.TLSMode = monitor.TLSMode(" TLS ")
		params.ExpectedStatusCode = &status
		params.ExpectedText = "ok"
		params.HTTPMethod = "POST"
		params.RequestHeaders = "X-Test: value"
		params.RequestBody = `{"ping":true}`
		params.JSONPath = "$.status"
		params.JSONPathExpected = "ok"
		params.CheckMode = monitor.CheckModeHTTP
		params.NotifyOnRecovery = true
		params.RetryCount = 2
		params.RetryInterval = 3 * time.Second
		params.CertWarningDays = 30
	})
	code, poll := env.postPollJSON(t, `{}`, nil)
	if code != http.StatusOK || len(poll.AssignedMonitors) != 1 {
		t.Fatalf("poll: status=%d monitors=%d", code, len(poll.AssignedMonitors))
	}
	checkHash, _ := poll.AssignedMonitors[0]["check_hash"].(string)
	if checkHash == "" {
		t.Fatal("poll assignment has no check hash")
	}
	result := resultPayload(monitorID, time.Now().UTC(), monitor.StatusUp)
	result.CheckHash = checkHash
	rec, decoded := env.postReport(t, env.token, []remoteNodeResultPayload{result})
	if rec.Code != http.StatusOK || decoded["accepted"].(float64) != 1 {
		t.Fatalf("report: status=%d body=%s", rec.Code, rec.Body.String())
	}
	stored, err := env.appStore.ListMonitorResults(ctx, monitorID, 10)
	if err != nil || len(stored) != 1 {
		t.Fatalf("stored results after complete poll/report round trip = %d, want one (err %v)", len(stored), err)
	}
	if notifier.calls != 0 {
		t.Fatalf("first healthy result sent %d notifications", notifier.calls)
	}
}

// TestRemoteNodeReportRemindsMonitorsWithReminders covers reminders for monitors checked by a
// remote node: the report path used a config without the reminder columns.
func TestRemoteNodeReportRemindsMonitorsWithReminders(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	notifier := withTransitionNotifier(t)
	ctx := context.Background()
	monitorID := env.createMonitor(t, "reminder", env.node.NodeID, func(params *store.CreateMonitorParams) {
		params.RemindEveryMinutes = 60
	})
	now := time.Now().UTC()
	if err := env.appStore.SaveMonitorResult(ctx, monitor.Result{MonitorID: monitorID, Status: monitor.StatusDown, CheckedAt: now.Add(-3 * time.Hour)}); err != nil {
		t.Fatalf("save result: %v", err)
	}
	// The outage was announced and its reminder interval has passed.
	if err := env.appStore.SetMonitorAnnouncedStatus(ctx, monitorID, monitor.StatusDown); err != nil {
		t.Fatalf("announced status: %v", err)
	}
	lastAlert := now.Add(-2 * time.Hour)
	if err := env.appStore.SetMonitorLastAlert(ctx, monitorID, &lastAlert); err != nil {
		t.Fatalf("last alert: %v", err)
	}

	rec, decoded := env.postReport(t, env.token, []remoteNodeResultPayload{
		resultPayload(monitorID, now.Add(-time.Minute), monitor.StatusDown),
	})
	if rec.Code != http.StatusOK || decoded["accepted"].(float64) != 1 {
		t.Fatalf("report: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if notifier.calls != 1 || !notifier.lastTransition.Reminder {
		t.Fatalf("notifications = %d (last %+v), want one reminder", notifier.calls, notifier.lastTransition)
	}
}
