package httpserver

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"goup/internal/monitor"
	"goup/internal/notify/route"
	store "goup/internal/store/sqlite"
)

func webhookForm(kv ...string) url.Values {
	form := url.Values{"name": {"Hook"}, "url": {"https://93.184.216.34/x"}, "timeout_seconds": {"10"}, "secret": {"0123456789abcdef"}, "enabled": {"on"}, "route_scope": {"all"}}
	for i := 0; i+1 < len(kv); i += 2 {
		form.Set(kv[i], kv[i+1])
	}
	return form
}

func TestWebhookFilterFormRejectsInvalidValues(t *testing.T) {
	env := newMaintenanceEnv(t)
	quiet := func(tz, start, end string) url.Values {
		return webhookForm("quiet_hours_enabled", "on", "quiet_hours_tz", tz, "quiet_hours_start", start, "quiet_hours_end", end)
	}
	for name, tc := range map[string]struct {
		form url.Values
		want []string // the message and what was typed
	}{
		"monitor id":     {webhookForm("route_scope", "selected", "route_monitor_ids", "web"), []string{`Monitors: "web"`, `value="web" checked`}},
		"group":          {webhookForm("route_scope", "selected", "route_groups", "Prdo"), []string{`Groups: "Prdo"`, `value="Prdo" checked`}},
		"nothing chosen": {webhookForm("route_scope", "selected"), []string{"tick at least one group or monitor"}},
		"contradiction":  {webhookForm("route_monitor_ids", strconv.FormatInt(env.upID, 10)), []string{`"All monitors" is chosen`}},
		"time zone":      {quiet("Berlin", "22:00", "07:00"), []string{`Quiet hours timezone: "Berlin"`, `name="quiet_hours_tz" value="Berlin"`}},
		"start":          {quiet("Europe/Berlin", "29:00", "07:00"), []string{`Quiet hours start: "29:00"`, `value="29:00"`}},
		"end":            {quiet("Europe/Berlin", "22:00", ""), []string{`Quiet hours end: ""`}},
		"range":          {quiet("", "22:00", "22:00"), []string{"start and end must differ"}},
		"timeout":        {webhookForm("timeout_seconds", "90"), []string{"Timeout: enter 1 to 30 seconds", `value="90"`}},
		"url":            {webhookForm("url", "http://example.com/typed"), []string{"https", `value="http://example.com/typed"`}},
	} {
		rec := env.do("admin", http.MethodPost, "/acme/settings/webhooks/save", tc.form)
		body := html.UnescapeString(rec.Body.String())
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d location %q", name, rec.Code, rec.Header().Get("Location"))
			continue
		}
		for _, want := range append(tc.want, `value="Hook"`, `value="0123456789abcdef"`) {
			if !strings.Contains(body, want) {
				t.Errorf("%s: page lacks %q", name, want)
			}
		}
	}
	if hooks, err := env.st.ListWebhookEndpoints(context.Background()); err != nil || len(hooks) != 0 {
		t.Fatalf("rejected forms were stored: %+v err=%v", hooks, err)
	}
}

func TestWebhookFilterFormKeepsNamesAndUnknownEntries(t *testing.T) {
	env := newMaintenanceEnv(t)
	ctx := context.Background()
	for _, group := range []string{"Berlin, Office", "Web", "web"} {
		if err := env.st.UpdateMonitorGroupIcon(ctx, group, ""); err != nil { // creates the group
			t.Fatal(err)
		}
	}
	form := webhookForm("route_scope", "selected")
	form["route_groups"] = []string{"Berlin, Office", "Web", "web"}
	if rec := env.do("admin", http.MethodPost, "/acme/settings/webhooks/save", form); rec.Code != http.StatusSeeOther {
		t.Fatalf("save = %d %s", rec.Code, rec.Body.String())
	}
	hooks, err := env.st.ListWebhookEndpoints(ctx)
	if err != nil || len(hooks) != 1 || strings.Join(hooks[0].Route.Groups, "|") != "Berlin, Office|Web|web" {
		t.Fatalf("stored = %+v err=%v", hooks, err)
	}

	// A stored entry that is gone stays visible and survives a save; broken values are reported.
	hook := hooks[0]
	hook.Route = route.Route{MonitorIDs: []int64{987}, QuietHours: &route.QuietHours{TZ: "Berlin", Start: "22:00", End: "07:00", Mode: route.QuietModeSuppress}}
	if _, err := env.st.UpsertWebhookEndpoint(ctx, hook); err != nil {
		t.Fatal(err)
	}
	body := html.UnescapeString(env.do("admin", http.MethodGet, "/acme/settings/webhooks", nil).Body.String())
	for _, want := range []string{`name="route_monitor_ids" value="987" checked`, "This webhook sends no alerts", `Quiet hours timezone: "Berlin" is unknown`, `<option value="selected" selected>`} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	id := strconv.FormatInt(hook.ID, 10)
	if rec := env.do("admin", http.MethodPost, "/acme/settings/webhooks/save", webhookForm("id", id, "secret", "", "route_scope", "selected", "route_monitor_ids", "987")); rec.Code != http.StatusSeeOther {
		t.Fatalf("save with unknown entry = %d", rec.Code)
	}
	// Without the entry the filter must not turn into "all monitors".
	if rec := env.do("admin", http.MethodPost, "/acme/settings/webhooks/save", webhookForm("id", id, "secret", "", "route_scope", "selected")); rec.Code != http.StatusBadRequest {
		t.Fatalf("save without target = %d", rec.Code)
	}
}

func TestStoredWebhookFormShowsBrokenFilter(t *testing.T) {
	tr := map[string]string{}
	targets := webhookTargets{groups: []string{"Prod"}, monitors: []monitor.Snapshot{{Monitor: monitor.Monitor{ID: 1, Name: "a"}}}}
	for raw, problems := range map[string]int{
		`{}`:                                  0,
		`{"route":{"groups":["Prod"]}}`:       0,
		`{"route":{"monitor_ids":[0]}}`:       1,
		`{"route":{"monitor_ids":["x"]}}`:     1,
		`{"route":{"match_none":true}}`:       1,
		`{"route":{"groups":["Prod","old"]}}`: 0,
	} {
		form, got := storedWebhookForm(store.WebhookEndpoint{ConfigJSON: raw}, targets, tr)
		if len(got) != problems || form.Filtered != (raw != `{}`) {
			t.Errorf("%s: problems %v filtered %v", raw, got, form.Filtered)
		}
	}
}
