package sqlite

import (
	"context"
	"testing"
	"time"

	"goup/internal/monitor"
	"goup/internal/notify/route"
)

// Maintenance windows and notification routes refer to groups by name: a rename has to follow, a
// delete must neither widen the filter to "everything" nor leave a name a later group inherits.
func TestGroupRenameAndDeleteFollowTargets(t *testing.T) {
	ctx := context.Background()
	st, monitorID := openDataQualityStore(t)
	now := time.Now().UTC()
	if err := st.ensureMonitorGroupExists(ctx, "Prod"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateMaintenanceWindow(ctx, monitor.MaintenanceWindow{
		Title: "w", StartsAt: now.Add(-time.Minute), EndsAt: now.Add(time.Hour), Scope: monitor.MaintenanceScopeGroups, Groups: []string{"Prod"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertWebhookEndpoint(ctx, WebhookEndpoint{Name: "only", URL: "https://example.com", Enabled: true, Route: route.Route{Groups: []string{"Prod"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertWebhookEndpoint(ctx, WebhookEndpoint{Name: "or id", URL: "https://example.com", Enabled: true, Route: route.Route{Groups: []string{"Prod"}, MonitorIDs: []int64{monitorID}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.EnsureSystemNotificationEndpoint(ctx, "email", "email", `{"keep":1,"route":{"groups":["Prod","Other"]}}`, true); err != nil {
		t.Fatal(err)
	}
	system := func() route.Route {
		raw, err := st.GetNotificationEndpointConfigJSON(ctx, "email")
		if err != nil {
			t.Fatal(err)
		}
		rt, err := route.Parse([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return rt
	}
	check := func(step, group string, window, webhook, sys bool) {
		t.Helper()
		hooks, err := st.ListWebhookEndpoints(ctx)
		if err != nil || len(hooks) != 2 || hooks[0].URL != "https://example.com" {
			t.Fatalf("%s: webhooks = %+v err=%v", step, hooks, err)
		}
		if got := st.ActiveMaintenance(ctx, 999, group, now); got != window {
			t.Errorf("%s: maintenance for %q = %v", step, group, got)
		}
		if got := hooks[0].Route.Matches(group, 999, route.SeverityDown, now); got != webhook {
			t.Errorf("%s: webhook for %q = %v", step, group, got)
		}
		if got := system().Matches(group, 999, route.SeverityDown, now); got != sys {
			t.Errorf("%s: system route for %q = %v", step, group, got)
		}
		if !hooks[1].Route.Matches("", monitorID, route.SeverityDown, now) || hooks[1].Route.Matches("x", 999, route.SeverityDown, now) {
			t.Errorf("%s: monitor filter changed: %+v", step, hooks[1].Route)
		}
	}
	check("before", "Prod", true, true, true)
	if err := st.RenameMonitorGroup(ctx, "Prod", "Production"); err != nil {
		t.Fatal(err)
	}
	check("renamed, new name", "Production", true, true, true)
	check("renamed, old name", "Prod", false, false, false)
	if err := st.DeleteMonitorGroup(ctx, "Production"); err != nil {
		t.Fatal(err)
	}
	check("deleted", "Production", false, false, false)
	check("deleted, other", "Other", false, false, true)
}
