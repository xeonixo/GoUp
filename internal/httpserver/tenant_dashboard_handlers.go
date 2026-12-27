package httpserver

import (
	"context"
	"goup/internal/notify"
	store "goup/internal/store/sqlite"
	"net/http"
	"strings"
	"time"
)

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	appStore, err := s.appStore(r)
	if err != nil {
		http.Error(w, "unable to resolve tenant", http.StatusInternalServerError)
		return
	}

	data, err := s.loadDashboardPageData(r, appStore, strings.TrimSpace(r.URL.Query().Get("trend")), strings.TrimSpace(r.URL.Query().Get("notice")), strings.TrimSpace(r.URL.Query().Get("error")))
	if err != nil {
		http.Error(w, "unable to load dashboard", http.StatusInternalServerError)
		return
	}

	s.render(w, "dashboard", data)
}

func (s *Server) loadDashboardPageData(r *http.Request, appStore *store.Store, trendValue string, noticeText string, errorText string) (pageData, error) {
	snapshots, err := appStore.ListMonitorSnapshots(r.Context())
	if err != nil {
		return pageData{}, err
	}

	stats, err := appStore.DashboardStatsFromSnapshots(r.Context(), snapshots)
	if err != nil {
		return pageData{}, err
	}

	events, err := appStore.ListRecentNotificationEvents(r.Context(), 100)
	if err != nil {
		s.logger.Warn("load notification events failed", "error", err)
		events = nil
	}

	stateEvents, err := appStore.ListRecentMonitorStateEvents(r.Context(), 200)
	if err != nil {
		s.logger.Warn("load monitor state events failed", "error", err)
		stateEvents = nil
	}

	groupMetadata, err := appStore.ListMonitorGroupMetadata(r.Context())
	if err != nil {
		return pageData{}, err
	}

	now := time.Now().UTC()
	selectedTrend := parseTrendRange(strings.TrimSpace(trendValue))
	trendSince := trendRangeStart(now, selectedTrend)
	var rollups []store.MonitorHourlyRollup
	if selectedTrend.Step == "hour" {
		rollups, err = appStore.ListMonitorHourlyRollupsSince(r.Context(), trendSince)
	} else {
		rollups, err = appStore.ListMonitorDailyRollupsSince(r.Context(), trendSince)
	}
	if err != nil {
		s.logger.Warn("load monitor trends failed", "error", err)
		rollups = nil
	}

	tenantID := tenantIDFromRequest(r)
	remoteNodes, err := s.controlStore.ListRemoteNodesByTenant(r.Context(), tenantID)
	if err != nil {
		s.logger.Warn("load remote nodes failed", "tenant_id", tenantID, "error", err)
		remoteNodes = nil
	}
	monitorViews := buildMonitorViews(snapshots, rollups, now, selectedTrend, buildRemoteNodeNameMap(remoteNodes), appStore.MaintenanceSet(r.Context()))
	s.applyHeartbeatURLs(r, monitorViews)
	availableGroups := buildAvailableGroups(groupMetadata)
	availableGroups = mergeAvailableGroups(availableGroups, monitorViews)
	remoteNodeViews := buildRemoteNodeViews(remoteNodes, now, s.cfg.BaseURL, nil)

	curUser := s.currentUser(r)
	preferredLanguage := s.requestLanguage(r)
	translations := s.translationsForLanguage(preferredLanguage)
	localExecutorLabel := strings.TrimSpace(translations["dashboard.modal.executor_local"])
	if localExecutorLabel == "" {
		localExecutorLabel = "Control-Plane (lokal)"
	}
	onlineLabel := strings.TrimSpace(translations["admin.remote_nodes.online"])
	if onlineLabel == "" {
		onlineLabel = "ONLINE"
	}
	offlineLabel := strings.TrimSpace(translations["admin.remote_nodes.offline"])
	if offlineLabel == "" {
		offlineLabel = "OFFLINE"
	}
	executorOptions := buildMonitorExecutorOptions(remoteNodes, now, localExecutorLabel, onlineLabel, offlineLabel)
	noticeLocalized := localizeFlashMessage(translations, noticeText)
	errorLocalized := localizeFlashMessage(translations, errorText)

	incidentStarts, err := appStore.ListOpenIncidentStarts(r.Context())
	if err != nil {
		s.logger.Warn("load open incidents failed", "error", err)
	}
	monitorGroups := buildMonitorGroups(s.tenantAppBase(r), monitorViews, groupMetadata)
	hero := buildDashboardHero(monitorGroups, stats, incidentStarts, selectedTrend, translations)

	return pageData{
		Hero:             hero,
		Title:            "Dashboard · GoUp",
		User:             curUser,
		UILanguage:       preferredLanguage,
		Translations:     translations,
		IsAdmin:          sessionIsAdmin(curUser),
		CanWrite:         sessionCanWrite(curUser),
		Stats:            stats,
		Notice:           noticeLocalized,
		Error:            errorLocalized,
		ChannelFaults:    s.channelFaultViews(r.Context(), appStore, translations),
		TrendValue:       selectedTrend.Value,
		TrendLabel:       selectedTrend.Label,
		TrendRanges:      buildTrendRangeOptions(selectedTrend),
		Monitors:         monitorViews,
		MonitorGroups:    monitorGroups,
		AvailableGroups:  availableGroups,
		RemoteNodes:      remoteNodeViews,
		HasRemoteNodes:   len(executorOptions) > 1,
		MonitorExecutors: executorOptions,
		Events:           buildNotificationEventViews(events),
		StateEvents:      buildMonitorStateEventViews(stateEvents),
		AppBase:          s.tenantAppBase(r),
	}, nil
}

// requestLanguage picks the user's saved UI language, falling back to the browser's Accept-Language.
func (s *Server) requestLanguage(r *http.Request) string {
	if curUser := s.currentUser(r); curUser != nil && strings.TrimSpace(curUser.PreferredLanguage) != "" {
		return normalizeUILanguage(curUser.PreferredLanguage)
	}
	return detectPreferredLanguage(r)
}

type channelFaultView struct{ Title, Text string }

// channelFaultViews returns the warnings about notification channels that no longer deliver.
func (s *Server) channelFaultViews(ctx context.Context, appStore *store.Store, translations map[string]string) []channelFaultView {
	faults, err := appStore.ChannelFaults(ctx)
	if err != nil {
		s.logger.Warn("load notification channel faults failed", "error", err)
	}
	views := make([]channelFaultView, 0, len(faults))
	for _, fault := range faults {
		title, text := notify.ChannelFaultText(translations, fault, "broken")
		views = append(views, channelFaultView{Title: title, Text: text})
	}
	return views
}
