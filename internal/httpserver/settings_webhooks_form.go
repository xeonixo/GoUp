package httpserver

import (
	"context"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"goup/internal/monitor"
	"goup/internal/notify/route"
	store "goup/internal/store/sqlite"
)

type webhookTargetOption struct {
	Value    string
	Name     string
	Group    string
	Selected bool
	// Missing marks a stored target that no longer exists; it stays visible until it is unticked.
	Missing bool
}

// webhookFormView prefills the webhook form. Values are strings, so rejected input is shown as typed.
type webhookFormView struct {
	Tr         map[string]string
	ID         int64
	Name       string
	URL        string
	Timeout    string
	Secret     string
	Enabled    bool
	Filtered   bool
	Groups     []webhookTargetOption
	Monitors   []webhookTargetOption
	Severities map[string]bool
	QuietHours bool
	QuietTZ    string
	QuietStart string
	QuietEnd   string
}

type webhookRowView struct {
	store.WebhookEndpoint
	Form     webhookFormView
	Problems []string
}

type webhookAdminView struct {
	Draft webhookFormView
	Rows  []webhookRowView
}

// webhookTargets are the groups and monitors a filter can choose from.
type webhookTargets struct {
	groups   []string
	monitors []monitor.Snapshot
}

func loadWebhookTargets(ctx context.Context, appStore *store.Store) (webhookTargets, error) {
	snapshots, err := appStore.ListMonitorSnapshots(ctx)
	if err != nil {
		return webhookTargets{}, err
	}
	groups, err := appStore.ListMonitorGroups(ctx)
	if err != nil {
		return webhookTargets{}, err
	}
	seen := make(map[string]bool, len(groups))
	for _, group := range groups {
		seen[group] = true
	}
	for _, snap := range snapshots {
		if group := strings.TrimSpace(snap.Monitor.Group); group != "" && !seen[group] {
			seen[group] = true
			groups = append(groups, group)
		}
	}
	sort.Strings(groups)
	return webhookTargets{groups: groups, monitors: snapshots}, nil
}

func selectedOptions(options []webhookTargetOption, selected []string) []webhookTargetOption {
	index := make(map[string]int, len(options))
	for i, option := range options {
		index[option.Value] = i
	}
	for _, value := range selected {
		if value = strings.TrimSpace(value); value == "" {
			continue
		}
		if i, ok := index[value]; ok {
			options[i].Selected = true
			continue
		}
		index[value] = len(options)
		options = append(options, webhookTargetOption{Value: value, Name: value, Selected: true, Missing: true})
	}
	return options
}

func (t webhookTargets) groupOptions(selected []string) []webhookTargetOption {
	options := make([]webhookTargetOption, 0, len(t.groups))
	for _, group := range t.groups {
		options = append(options, webhookTargetOption{Value: group, Name: group})
	}
	return selectedOptions(options, selected)
}

func (t webhookTargets) monitorOptions(selected []string) []webhookTargetOption {
	options := make([]webhookTargetOption, 0, len(t.monitors))
	for _, snap := range t.monitors {
		options = append(options, webhookTargetOption{
			Value: strconv.FormatInt(snap.Monitor.ID, 10), Name: snap.Monitor.Name, Group: strings.TrimSpace(snap.Monitor.Group),
		})
	}
	return selectedOptions(options, selected)
}

// storedWebhookForm prefills the edit form and lists what is wrong with the stored filter.
func storedWebhookForm(endpoint store.WebhookEndpoint, targets webhookTargets, tr map[string]string) (webhookFormView, []string) {
	var problems []string
	report := func(key, value string) {
		problems = append(problems, strings.ReplaceAll(statusPageTr(tr, key, key), "{value}", value))
	}
	rt, err := route.Parse([]byte(endpoint.ConfigJSON))
	if err != nil {
		report("settings.webhooks.problem_unreadable", "")
	}
	var ids []string
	for _, id := range rt.MonitorIDs {
		ids = append(ids, strconv.FormatInt(id, 10))
	}
	for _, id := range rt.InvalidMonitorIDs {
		ids = append(ids, strconv.FormatInt(id, 10))
		report("settings.webhooks.error_monitor", strconv.FormatInt(id, 10))
	}
	form := webhookFormView{
		Tr: tr, ID: endpoint.ID, Name: endpoint.Name, URL: endpoint.URL,
		Timeout: strconv.Itoa(endpoint.TimeoutSeconds), Enabled: endpoint.Enabled,
		// A filter that is broken or lost its targets must not turn into "all monitors" on save.
		Filtered:   err != nil || rt.MatchNone || len(rt.Groups) > 0 || len(ids) > 0,
		Groups:     targets.groupOptions(rt.Groups),
		Monitors:   targets.monitorOptions(ids),
		Severities: map[string]bool{},
	}
	for _, severity := range rt.Severities {
		form.Severities[severity] = true
	}
	alive := 0
	for _, option := range append(append([]webhookTargetOption(nil), form.Groups...), form.Monitors...) {
		if option.Selected && !option.Missing {
			alive++
		}
	}
	if rt.MatchNone || (alive == 0 && len(rt.Groups)+len(rt.MonitorIDs) > 0) {
		report("settings.webhooks.problem_no_target", "")
	}
	if q := rt.QuietHours; q != nil {
		form.QuietHours, form.QuietTZ, form.QuietStart, form.QuietEnd = true, q.TZ, q.Start, q.End
		if problem := quietHoursProblem(*q); problem != nil {
			report(problem.key, problem.value)
		}
	}
	return form, problems
}

// submittedWebhookForm repeats a posted form, valid or not.
func submittedWebhookForm(r *http.Request, targets webhookTargets) *webhookFormView {
	id, _ := strconv.ParseInt(strings.TrimSpace(r.FormValue("id")), 10, 64)
	form := &webhookFormView{
		ID: id, Name: r.FormValue("name"), URL: r.FormValue("url"), Timeout: r.FormValue("timeout_seconds"),
		Secret: r.FormValue("secret"), Enabled: r.FormValue("enabled") == "on",
		Filtered:   r.FormValue("route_scope") != "all",
		Groups:     targets.groupOptions(r.Form["route_groups"]),
		Monitors:   targets.monitorOptions(r.Form["route_monitor_ids"]),
		Severities: map[string]bool{},
		QuietHours: r.FormValue("quiet_hours_enabled") == "on",
		QuietTZ:    r.FormValue("quiet_hours_tz"), QuietStart: r.FormValue("quiet_hours_start"), QuietEnd: r.FormValue("quiet_hours_end"),
	}
	for _, severity := range r.Form["route_severities"] {
		form.Severities[severity] = true
	}
	return form
}

// webhookFormProblem names the field that was rejected.
type webhookFormProblem struct {
	key   string
	value string
}

func quietHoursProblem(q route.QuietHours) *webhookFormProblem {
	switch q.InvalidField() {
	case route.QuietFieldTZ:
		return &webhookFormProblem{"settings.webhooks.error_quiet_tz", q.TZ}
	case route.QuietFieldStart:
		return &webhookFormProblem{"settings.webhooks.error_quiet_start", q.Start}
	case route.QuietFieldEnd:
		return &webhookFormProblem{"settings.webhooks.error_quiet_end", q.End}
	case route.QuietFieldRange:
		return &webhookFormProblem{"settings.webhooks.error_quiet_range", ""}
	}
	return nil
}

func parseWebhookRouteForm(r *http.Request, targets webhookTargets, stored route.Route) (route.Route, *webhookFormProblem) {
	rt := route.Route{Severities: normalizeRouteSeverities(r.Form["route_severities"])}

	groups := make(map[string]bool)
	for _, group := range append(append([]string(nil), targets.groups...), stored.Groups...) {
		groups[group] = true
	}
	for _, raw := range r.Form["route_groups"] {
		group := strings.TrimSpace(raw)
		if group == "" {
			continue
		}
		if !groups[group] {
			return rt, &webhookFormProblem{"settings.webhooks.error_group", group}
		}
		rt.Groups = append(rt.Groups, group)
	}
	ids := make(map[int64]bool)
	for _, snap := range targets.monitors {
		ids[snap.Monitor.ID] = true
	}
	for _, id := range stored.MonitorIDs {
		ids[id] = true
	}
	for _, raw := range r.Form["route_monitor_ids"] {
		if raw = strings.TrimSpace(raw); raw == "" {
			continue
		}
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || !ids[id] {
			return rt, &webhookFormProblem{"settings.webhooks.error_monitor", raw}
		}
		rt.MonitorIDs = append(rt.MonitorIDs, id)
	}
	hasTargets := len(rt.Groups)+len(rt.MonitorIDs) > 0
	switch scope := r.FormValue("route_scope"); {
	case scope == "all" && hasTargets:
		return rt, &webhookFormProblem{"settings.webhooks.error_scope_all", ""}
	case scope == "selected" && !hasTargets:
		return rt, &webhookFormProblem{"settings.webhooks.error_scope_selected", ""}
	}

	if r.FormValue("quiet_hours_enabled") == "on" {
		q := route.QuietHours{
			TZ:    strings.TrimSpace(r.FormValue("quiet_hours_tz")),
			Start: strings.TrimSpace(r.FormValue("quiet_hours_start")),
			End:   strings.TrimSpace(r.FormValue("quiet_hours_end")),
			Mode:  route.QuietModeSuppress,
		}
		if q.TZ == "" {
			q.TZ = "UTC"
		}
		if problem := quietHoursProblem(q); problem != nil {
			return rt, problem
		}
		rt.QuietHours = &q
	}
	return rt, nil
}
