package httpserver

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"goup/internal/monitor"
	store "goup/internal/store/sqlite"
)

const (
	monitorTestsPerTenant = 2
	monitorTestsTotal     = 8
	monitorTestMaxTimeout = 30 * time.Second
)

// monitorTestSlots bounds the tests in flight; a test holds an outbound connection for up to
// monitorTestMaxTimeout. The zero value is ready to use.
type monitorTestSlots struct {
	mu       sync.Mutex
	total    int
	byTenant map[int64]int
}

// acquire never blocks: ok is false when a limit is reached.
func (m *monitorTestSlots) acquire(tenantID int64) (release func(), ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.total >= monitorTestsTotal || m.byTenant[tenantID] >= monitorTestsPerTenant {
		return nil, false
	}
	if m.byTenant == nil {
		m.byTenant = make(map[int64]int)
	}
	m.total++
	m.byTenant[tenantID]++
	return func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.total--
		if m.byTenant[tenantID]--; m.byTenant[tenantID] == 0 {
			delete(m.byTenant, tenantID)
		}
	}, true
}

type monitorTestResponse struct {
	Status           monitor.Status `json:"status"`
	LatencyMS        int64          `json:"latency_ms"`
	Message          string         `json:"message"`
	HTTPStatus       *int           `json:"http_status"`
	TLSDaysRemaining *int           `json:"tls_days_remaining"`
	TLSNotAfter      *string        `json:"tls_not_after"`
	CheckedAt        string         `json:"checked_at"`
}

// handleTestMonitor runs one check of the unsaved monitor form. It stores nothing, records no
// state and notifies nobody.
func (s *Server) handleTestMonitor(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	fail := func(status int, message string) {
		writeAPIError(w, status, localizeFlashMessage(s.translationsForRequest(r), message))
	}

	appStore, err := s.appStore(r)
	if err != nil {
		fail(http.StatusUnprocessableEntity, "Tenant konnte nicht aufgelöst werden")
		return
	}
	// FormData arrives as multipart, which ParseForm alone ignores.
	if err := r.ParseMultipartForm(defaultMaxRequestBodyBytes); err != nil && !errors.Is(err, http.ErrNotMultipart) {
		fail(http.StatusUnprocessableEntity, "Formular konnte nicht gelesen werden")
		return
	}
	if monitor.NormalizeKind(r.FormValue("kind")) == monitor.KindHeartbeat {
		fail(http.StatusUnprocessableEntity, "Heartbeat-Monitore können nicht getestet werden")
		return
	}
	if executor, _ := parseMonitorExecutorSelection(r.FormValue("executor")); executor == "remote" {
		fail(http.StatusUnprocessableEntity, "Monitore auf Remote-Nodes können von hier aus nicht getestet werden")
		return
	}

	form, errMsg := s.parseMonitorForm(r)
	if errMsg != "" {
		fail(http.StatusUnprocessableEntity, errMsg)
		return
	}
	if form.id > 0 {
		if _, err := appStore.GetMonitorSnapshot(r.Context(), form.id); err != nil {
			if !errors.Is(err, sql.ErrNoRows) {
				s.logger.Warn("test monitor: load monitor failed", "monitor_id", form.id, "error", err)
			}
			fail(http.StatusUnprocessableEntity, "Monitor wurde nicht gefunden")
			return
		}
	}
	if form.params.Name == "" {
		form.params.Name = "test" // a test needs no name
	}
	item, err := store.PreviewMonitor(form.params)
	if err != nil {
		fail(http.StatusUnprocessableEntity, err.Error())
		return
	}
	item.ID = form.id
	checker, ok := checkerForMonitorKind(item.Kind)
	if !ok {
		fail(http.StatusUnprocessableEntity, errUnsupportedMonitorKind.Error())
		return
	}

	release, ok := s.monitorTests.acquire(tenantIDFromRequest(r))
	if !ok {
		fail(http.StatusTooManyRequests, "Zu viele gleichzeitige Tests. Bitte kurz warten.")
		return
	}
	defer release()

	s.writeAudit(r, "monitor.test", "tenant", tenantIDFromRequest(r), "kind="+string(item.Kind))

	item.Timeout = min(item.Timeout, monitorTestMaxTimeout)
	// Same effective budget as a scheduled run (a non-positive timeout means one minute), bounded
	// by the test cap so one manual check cannot hold a slot longer than that.
	budget := min(effectiveMonitorCheckTimeout(item.Timeout), monitorTestMaxTimeout)
	ctx, cancel := context.WithTimeout(r.Context(), budget+monitorCheckTimeoutGrace)
	defer cancel()
	result := checker.Check(ctx, item)

	response := monitorTestResponse{
		Status:           result.Status,
		LatencyMS:        result.Latency.Milliseconds(),
		Message:          strings.TrimSpace(result.Message),
		HTTPStatus:       result.HTTPStatusCode,
		TLSDaysRemaining: result.TLSDaysRemaining,
		CheckedAt:        result.CheckedAt.UTC().Format(time.RFC3339),
	}
	if result.TLSNotAfter != nil {
		notAfter := result.TLSNotAfter.UTC().Format(time.RFC3339)
		response.TLSNotAfter = &notAfter
	}
	writeAPIJSON(w, http.StatusOK, response)
}
