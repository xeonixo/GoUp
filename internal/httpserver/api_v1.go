package httpserver

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"goup/internal/monitor"
	store "goup/internal/store/sqlite"
)

type apiMonitorDTO struct {
	ID int64 `json:"id"`
	monitorExportRecord
}

type apiIncidentDTO struct {
	ID         int64   `json:"id"`
	StartedAt  string  `json:"started_at"`
	ResolvedAt *string `json:"resolved_at"`
	Cause      string  `json:"cause"`
}

type apiResultDTO struct {
	ID               int64   `json:"id"`
	CheckedAt        string  `json:"checked_at"`
	Status           string  `json:"status"`
	LatencyMs        int64   `json:"latency_ms"`
	Message          string  `json:"message"`
	HTTPStatusCode   *int    `json:"http_status_code,omitempty"`
	TLSValid         *bool   `json:"tls_valid,omitempty"`
	TLSNotAfter      *string `json:"tls_not_after,omitempty"`
	TLSDaysRemaining *int    `json:"tls_days_remaining,omitempty"`
	InMaintenance    bool    `json:"in_maintenance"`
}

func snapshotToAPIMonitor(snap monitor.Snapshot) apiMonitorDTO {
	m := snap.Monitor
	executorKind := m.ExecutorKind
	if executorKind == "" {
		executorKind = "local"
	}
	return apiMonitorDTO{
		ID: m.ID,
		monitorExportRecord: monitorExportRecord{
			Name:                 m.Name,
			Group:                m.Group,
			Kind:                 string(m.Kind),
			Target:               m.Target,
			IntervalSeconds:      int(m.Interval.Seconds()),
			TimeoutSeconds:       int(m.Timeout.Seconds()),
			Enabled:              m.Enabled,
			TLSMode:              string(m.TLSMode),
			ExpectedStatusCode:   m.ExpectedStatusCode,
			ExpectedText:         m.ExpectedText,
			HTTPMethod:           m.HTTPMethod,
			RequestHeaders:       m.RequestHeaders,
			RequestBody:          m.RequestBody,
			JSONPath:             m.JSONPath,
			JSONPathExpected:     m.JSONPathExpected,
			CheckMode:            m.CheckMode,
			PromQuery:            m.PromQuery,
			PromExpectedValue:    m.PromExpectedValue,
			PromComparison:       m.PromComparison,
			GRPCService:          m.GRPCService,
			NotifyOnRecovery:     m.NotifyOnRecovery,
			RetryCount:           m.RetryCount,
			RetryIntervalSeconds: int(m.RetryInterval.Seconds()),
			ConfirmAfter:         max(m.ConfirmAfter, 1),
			RemindEveryMinutes:   m.RemindEveryMinutes,
			CertWarningDays:      m.EffectiveCertWarningDays(),
			ExecutorKind:         executorKind,
			ExecutorRef:          m.ExecutorRef,
		},
	}
}

// keepsEmptyTLSModeKind reports whether an empty tls_mode is a meaningful value instead of
// "plain". SMTP/IMAP read it as verified TLS (see monitor.ParseMailTLSMode) and HTTPS/Prometheus
// as verified TLS as well (see monitor.ParseHTTPSTLSMode), so the API must not rewrite it to
// "none"; doing so made GET->PUT of such a row fail with "http mode requires an http URL".
func keepsEmptyTLSModeKind(kind string) bool {
	switch monitor.NormalizeKind(kind) {
	case monitor.KindSMTP, monitor.KindIMAP, monitor.KindHTTPS, monitor.KindPrometheus:
		return true
	default:
		return false
	}
}

func exportRecordToCreateParams(rec monitorExportRecord) store.CreateMonitorParams {
	intervalSec := rec.IntervalSeconds
	if intervalSec <= 0 {
		intervalSec = 60
	}
	timeoutSec := rec.TimeoutSeconds
	if monitor.NormalizeKind(rec.Kind) == monitor.KindHeartbeat {
		if timeoutSec == 0 && !rec.timeoutSecondsProvided {
			timeoutSec = 300
		}
	} else if timeoutSec <= 0 {
		timeoutSec = 5
	}
	executorKind := strings.TrimSpace(rec.ExecutorKind)
	if executorKind == "" {
		executorKind = "local"
	}
	tlsMode := strings.TrimSpace(rec.TLSMode)
	if tlsMode == "" && !keepsEmptyTLSModeKind(rec.Kind) {
		tlsMode = string(monitor.TLSModeNone)
	}
	return store.CreateMonitorParams{
		Name:               strings.TrimSpace(rec.Name),
		Group:              strings.TrimSpace(rec.Group),
		Kind:               monitor.Kind(strings.TrimSpace(rec.Kind)),
		Target:             strings.TrimSpace(rec.Target),
		Interval:           time.Duration(intervalSec) * time.Second,
		Timeout:            time.Duration(timeoutSec) * time.Second,
		Enabled:            rec.Enabled,
		TLSMode:            monitor.TLSMode(tlsMode),
		ExpectedStatusCode: rec.ExpectedStatusCode,
		ExpectedText:       strings.TrimSpace(rec.ExpectedText),
		HTTPMethod:         strings.TrimSpace(rec.HTTPMethod),
		RequestHeaders:     strings.TrimSpace(rec.RequestHeaders),
		RequestBody:        rec.RequestBody,
		JSONPath:           strings.TrimSpace(rec.JSONPath),
		JSONPathExpected:   strings.TrimSpace(rec.JSONPathExpected),
		CheckMode:          strings.TrimSpace(rec.CheckMode),
		PromQuery:          strings.TrimSpace(rec.PromQuery),
		PromExpectedValue:  strings.TrimSpace(rec.PromExpectedValue),
		PromComparison:     strings.TrimSpace(rec.PromComparison),
		GRPCService:        strings.TrimSpace(rec.GRPCService),
		NotifyOnRecovery:   rec.NotifyOnRecovery,
		RetryCount:         rec.RetryCount,
		RetryInterval:      time.Duration(rec.RetryIntervalSeconds) * time.Second,
		ConfirmAfter:       rec.ConfirmAfter,
		RemindEveryMinutes: sanitizeRemindEvery(rec.RemindEveryMinutes),
		ExecutorKind:       executorKind,
		ExecutorRef:        strings.TrimSpace(rec.ExecutorRef),
		CertWarningDays:    rec.CertWarningDays, // 0 becomes the default in the store
	}
}

func (s *Server) requireAPIToken(scopes ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tenantID := tenantIDFromRequest(r)
			if tenantID <= 0 {
				writeAPIError(w, http.StatusNotFound, "not found")
				return
			}
			limiterKey := "api-v1|" + s.rateLimitIP(r)
			if allowed, wait := s.bootstrapAllowed(limiterKey, time.Now()); !allowed {
				w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
				writeAPIError(w, http.StatusTooManyRequests, "too many failed attempts")
				return
			}
			ok, err := s.controlStore.AuthenticateAPITokenWithScopes(r.Context(), tenantID, bearerToken(r), scopes...)
			if err != nil {
				s.logger.Error("api v1 token lookup failed", "tenant_id", tenantID, "error", err)
				writeAPIError(w, http.StatusInternalServerError, "internal error")
				return
			}
			if !ok {
				s.registerBootstrapFailure(limiterKey, time.Now())
				w.Header().Set("WWW-Authenticate", `Bearer realm="goup-api"`)
				writeAPIError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// remoteNodeMissing reports whether params assign the monitor to a remote node the tenant does not
// have. Nobody would check such a monitor: the local runner skips it and no node picks it up.
func (s *Server) remoteNodeMissing(r *http.Request, params store.CreateMonitorParams) (bool, error) {
	if !strings.EqualFold(strings.TrimSpace(params.ExecutorKind), "remote") {
		return false, nil
	}
	if params.ExecutorRef == "" {
		return true, nil
	}
	_, err := s.controlStore.GetRemoteNodeByTenantAndNodeID(r.Context(), tenantIDFromRequest(r), params.ExecutorRef)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	return false, err
}

// apiExecutorOK answers the request and returns false when the remote node does not exist.
func (s *Server) apiExecutorOK(w http.ResponseWriter, r *http.Request, params store.CreateMonitorParams) bool {
	missing, err := s.remoteNodeMissing(r, params)
	switch {
	case err != nil:
		writeAPIError(w, http.StatusInternalServerError, "unable to check remote node")
	case missing && params.ExecutorRef == "":
		writeAPIError(w, http.StatusBadRequest, "executor_ref: a remote monitor needs the ID of an existing remote node")
	case missing:
		writeAPIError(w, http.StatusBadRequest, fmt.Sprintf("executor_ref: remote node %q does not exist", params.ExecutorRef))
	default:
		return true
	}
	return false
}

func writeAPIJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeAPIError(w http.ResponseWriter, status int, message string) {
	writeAPIJSON(w, status, map[string]string{"error": message})
}

// decodeAPIMonitor reads a monitor from the request body and rejects unknown fields, so
// that typos do not go unnoticed. "id" is accepted and ignored: clients send back what they read.
func decodeAPIMonitor(r *http.Request) (monitorExportRecord, error) {
	var dto struct {
		ID int64 `json:"id"`
		monitorExportRecord
		TimeoutSeconds *int `json:"timeout_seconds"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&dto); err != nil {
		if field, ok := strings.CutPrefix(err.Error(), "json: unknown field "); ok {
			return monitorExportRecord{}, fmt.Errorf("unknown field %s", field)
		}
		return monitorExportRecord{}, errors.New("invalid json body")
	}
	rec := dto.monitorExportRecord
	rec.timeoutSecondsProvided = dto.TimeoutSeconds != nil
	if dto.TimeoutSeconds != nil {
		rec.TimeoutSeconds = *dto.TimeoutSeconds
	} else {
		rec.TimeoutSeconds = 0
	}
	return rec, nil
}

// apiPositiveParam reads an optional positive number from the query; 0 means it is not set.
func apiPositiveParam(r *http.Request, name string) (int64, error) {
	raw := strings.TrimSpace(r.URL.Query().Get(name))
	if raw == "" {
		return 0, nil
	}
	v, err := strconv.ParseInt(raw, 10, 32)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("%s must be a positive number", name)
	}
	return v, nil
}

func (s *Server) handleAPIV1NotFound(w http.ResponseWriter, _ *http.Request) {
	writeAPIError(w, http.StatusNotFound, "unknown endpoint or method")
}

func (s *Server) handleAPIV1ListMonitors(w http.ResponseWriter, r *http.Request) {
	appStore, err := s.appStore(r)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "unable to resolve tenant")
		return
	}
	snapshots, err := appStore.ListMonitorSnapshots(r.Context())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "unable to list monitors")
		return
	}
	items := make([]apiMonitorDTO, 0, len(snapshots))
	for _, snap := range snapshots {
		items = append(items, snapshotToAPIMonitor(snap))
	}
	writeAPIJSON(w, http.StatusOK, map[string]any{"monitors": items})
}

func (s *Server) handleAPIV1CreateMonitor(w http.ResponseWriter, r *http.Request) {
	appStore, err := s.appStore(r)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "unable to resolve tenant")
		return
	}
	rec, err := decodeAPIMonitor(r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	params := exportRecordToCreateParams(rec)
	if !s.apiExecutorOK(w, r, params) {
		return
	}
	id, err := appStore.CreateMonitor(r.Context(), params)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	snap, err := appStore.GetMonitorSnapshot(r.Context(), id)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "monitor created but could not be loaded")
		return
	}
	s.writeAudit(r, "api.monitor.create", "tenant", tenantIDFromRequest(r), fmt.Sprintf("monitor_id=%d", id))
	writeAPIJSON(w, http.StatusCreated, snapshotToAPIMonitor(snap))
}

func (s *Server) parseAPIMonitorID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("invalid monitor id")
	}
	return id, nil
}

func (s *Server) handleAPIV1GetMonitor(w http.ResponseWriter, r *http.Request) {
	id, err := s.parseAPIMonitorID(r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	appStore, err := s.appStore(r)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "unable to resolve tenant")
		return
	}
	snap, err := appStore.GetMonitorSnapshot(r.Context(), id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "monitor not found")
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "unable to load monitor")
		return
	}
	writeAPIJSON(w, http.StatusOK, snapshotToAPIMonitor(snap))
}

func (s *Server) handleAPIV1UpdateMonitor(w http.ResponseWriter, r *http.Request) {
	id, err := s.parseAPIMonitorID(r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	appStore, err := s.appStore(r)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "unable to resolve tenant")
		return
	}
	rec, err := decodeAPIMonitor(r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if rec.CertWarningDays == 0 {
		// Clients written before this field existed omit it; keep the stored value.
		current, err := appStore.GetMonitorSnapshot(r.Context(), id)
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "monitor not found")
			return
		}
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "unable to load monitor")
			return
		}
		rec.CertWarningDays = current.Monitor.CertWarningDays
	}
	params := exportRecordToCreateParams(rec)
	if !s.apiExecutorOK(w, r, params) {
		return
	}
	if err := appStore.UpdateMonitor(r.Context(), store.UpdateMonitorParams{ID: id, CreateMonitorParams: params}); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "monitor not found")
			return
		}
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	snap, err := appStore.GetMonitorSnapshot(r.Context(), id)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "monitor updated but could not be loaded")
		return
	}
	s.writeAudit(r, "api.monitor.update", "tenant", tenantIDFromRequest(r), fmt.Sprintf("monitor_id=%d", id))
	writeAPIJSON(w, http.StatusOK, snapshotToAPIMonitor(snap))
}

func (s *Server) handleAPIV1DeleteMonitor(w http.ResponseWriter, r *http.Request) {
	id, err := s.parseAPIMonitorID(r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	appStore, err := s.appStore(r)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "unable to resolve tenant")
		return
	}
	// Goes on when the client gives up; repeating the request then answers 404.
	if err := appStore.DeleteMonitor(context.WithoutCancel(r.Context()), id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "monitor not found")
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "unable to delete monitor")
		return
	}
	s.writeAudit(r, "api.monitor.delete", "tenant", tenantIDFromRequest(r), fmt.Sprintf("monitor_id=%d", id))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAPIV1MonitorIncidents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id, err := s.parseAPIMonitorID(r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	appStore, err := s.appStore(r)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "unable to resolve tenant")
		return
	}
	if _, err := appStore.GetMonitorSnapshot(r.Context(), id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "monitor not found")
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "unable to load monitor")
		return
	}
	limit, err := apiPositiveParam(r, "limit")
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	before, err := apiPositiveParam(r, "before")
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if limit == 0 {
		limit = 50
	}
	items, err := appStore.ListMonitorIncidentsBefore(r.Context(), id, before, min(int(limit), 500))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "unable to list incidents")
		return
	}
	out := make([]apiIncidentDTO, 0, len(items))
	for _, item := range items {
		dto := apiIncidentDTO{
			ID:        item.ID,
			StartedAt: item.StartedAt.UTC().Format(time.RFC3339),
			Cause:     item.Cause,
		}
		if item.ResolvedAt != nil {
			v := item.ResolvedAt.UTC().Format(time.RFC3339)
			dto.ResolvedAt = &v
		}
		out = append(out, dto)
	}
	writeAPIJSON(w, http.StatusOK, map[string]any{"incidents": out})
}

func (s *Server) handleAPIV1MonitorResults(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id, err := s.parseAPIMonitorID(r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	limit, err := apiPositiveParam(r, "limit")
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	appStore, err := s.appStore(r)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "unable to resolve tenant")
		return
	}
	if _, err := appStore.GetMonitorSnapshot(r.Context(), id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "monitor not found")
			return
		}
		writeAPIError(w, http.StatusInternalServerError, "unable to load monitor")
		return
	}
	items, err := appStore.ListMonitorResults(r.Context(), id, int(limit))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "unable to list results")
		return
	}
	out := make([]apiResultDTO, 0, len(items))
	for _, item := range items {
		dto := apiResultDTO{
			ID:               item.ID,
			CheckedAt:        item.CheckedAt.UTC().Format(time.RFC3339),
			Status:           string(item.Status),
			LatencyMs:        item.Latency.Milliseconds(),
			Message:          item.Message,
			HTTPStatusCode:   item.HTTPStatusCode,
			TLSValid:         item.TLSValid,
			TLSDaysRemaining: item.TLSDaysRemaining,
			InMaintenance:    item.InMaintenance,
		}
		if item.TLSNotAfter != nil {
			v := item.TLSNotAfter.UTC().Format(time.RFC3339)
			dto.TLSNotAfter = &v
		}
		out = append(out, dto)
	}
	writeAPIJSON(w, http.StatusOK, map[string]any{"results": out})
}

func (s *Server) handleAPIV1CheckMonitorNow(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id, err := s.parseAPIMonitorID(r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	appStore, err := s.appStore(r)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "unable to resolve tenant")
		return
	}
	result, err := s.runMonitorCheckNow(r.Context(), appStore, s.monitorCheckTenantID(r), id)
	if err != nil {
		switch {
		case errors.Is(err, sql.ErrNoRows):
			writeAPIError(w, http.StatusNotFound, "monitor not found")
		case errors.Is(err, errRemoteCheckDisabled), errors.Is(err, errMonitorPaused):
			writeAPIError(w, http.StatusConflict, err.Error())
		case errors.Is(err, errUnsupportedMonitorKind):
			writeAPIError(w, http.StatusBadRequest, err.Error())
		default:
			writeAPIError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	s.writeAudit(r, "api.monitor.check_now", "tenant", tenantIDFromRequest(r), fmt.Sprintf("monitor_id=%d", id))
	writeAPIJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"checked_at": result.CheckedAt.UTC().Format(time.RFC3339),
		"status":     string(result.Status),
		"message":    strings.TrimSpace(result.Message),
	})
}

// monitorCheckTenantID resolves the tenant whose notifier set a manual check uses.
func (s *Server) monitorCheckTenantID(r *http.Request) int64 {
	if tenantID := tenantIDFromRequest(r); tenantID > 0 {
		return tenantID
	}
	if currentUser := s.currentUser(r); currentUser != nil && currentUser.TenantID > 0 {
		return currentUser.TenantID
	}
	return s.defaultTenant.ID
}

var (
	errRemoteCheckDisabled    = errors.New("manual checks are disabled for remote-node monitors")
	errMonitorPaused          = errors.New("monitor is paused")
	errUnsupportedMonitorKind = errors.New("monitor kind is not supported")
)

func (s *Server) runMonitorCheckNow(ctx context.Context, appStore *store.Store, tenantID, id int64) (monitor.Result, error) {
	snap, err := appStore.GetMonitorSnapshot(ctx, id)
	if err != nil {
		return monitor.Result{}, err
	}
	if strings.EqualFold(strings.TrimSpace(snap.Monitor.ExecutorKind), "remote") {
		return monitor.Result{}, errRemoteCheckDisabled
	}
	if !snap.Monitor.Enabled {
		return monitor.Result{}, errMonitorPaused // its results are not stored
	}
	checker, ok := checkerForMonitorKind(snap.Monitor.Kind)
	if !ok {
		return monitor.Result{}, errUnsupportedMonitorKind
	}
	runCtx, cancel := context.WithTimeout(ctx, effectiveMonitorCheckTimeout(snap.Monitor.Timeout)+monitorCheckTimeoutGrace)
	result := checker.Check(runCtx, snap.Monitor)
	cancel()
	// The manual result goes through the same dispatcher as the runner: a "check now" that sees
	// the outage must announce it (and open the incident, honour mute, maintenance and
	// reminders). Saving the state directly left the next scheduled check with down == down, so
	// the alert was lost for good.
	if tenantID > 0 {
		if dispatcher, err := s.heartbeatDispatcher(ctx, appStore, tenantID); err != nil {
			s.logger.Warn("build notifiers for manual monitor check failed", "monitor_id", id, "tenant_id", tenantID, "error", err)
		} else if !dispatcher.ProcessResult(ctx, snap, result) {
			return monitor.Result{}, fmt.Errorf("unable to store check result")
		} else {
			return result, nil
		}
	}
	// Without a tenant notifier set the result is still recorded, as before.
	//
	// The manual check shares the per-monitor dispatch lock with the runner and the
	// heartbeat path, and applies the same freshness gate before writing state, so a
	// manual result cannot overwrite the state of a newer scheduled result or reopen
	// an incident the newer result already closed.
	unlock := monitor.LockMonitorDispatch(strconv.FormatInt(tenantID, 10), snap.Monitor.ID)
	defer unlock()
	if err := appStore.SaveMonitorResult(ctx, result); err != nil {
		return monitor.Result{}, fmt.Errorf("unable to store check result")
	}
	if advances, err := appStore.MonitorResultAdvancesLatest(ctx, snap.Monitor.ID, result.CheckedAt); err == nil && !advances {
		// A newer result already recorded the state; keep this row as history only.
		return result, nil
	}
	if err := appStore.RecordMonitorState(ctx, snap.Monitor.ID, result.Status, result.Message, result.CheckedAt); err != nil {
		return monitor.Result{}, fmt.Errorf("unable to store monitor state")
	}
	return result, nil
}
