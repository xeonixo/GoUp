package httpserver

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"goup/internal/monitor"
	store "goup/internal/store/sqlite"
	"goup/internal/version"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// remoteNodeAssignmentHashHeader carries the assignment_hash value the server
// last sent with a FULL poll response. When it still matches, the server
// short-circuits the assignment list. Absent (old agent) = full response.
const remoteNodeAssignmentHashHeader = "X-GoUp-Assignment-Hash"

// remoteNodeAdvertisedFeatures is included in every bootstrap and poll
// response. Agents enable optional behaviors (gzip report bodies, poll
// telemetry) only after seeing their feature here; old agents ignore it.
var remoteNodeAdvertisedFeatures = []string{"gzip_report", "poll_telemetry"}

// requireNodeProtocol refuses agents that speak a newer node protocol than this
// server. Agents up to v0.8 send no header and speak version 1.
func requireNodeProtocol(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if raw := r.Header.Get(version.NodeProtocolHeader); raw != "" {
			protocol, err := strconv.Atoi(raw)
			if err != nil || protocol < 1 {
				http.Error(w, "invalid "+version.NodeProtocolHeader+" header", http.StatusBadRequest)
				return
			}
			if protocol > version.NodeProtocol {
				// Not 401/403: agents treat those as a deleted node.
				http.Error(w, fmt.Sprintf("node protocol version %d is not supported, this server supports up to %d: update the GoUp server first, then the remote node", protocol, version.NodeProtocol), http.StatusBadRequest)
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) handleRemoteNodeBootstrap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var payload remoteNodeBootstrapRequest
	if err := decodeNodeJSON(w, r, &payload, remoteNodeBootstrapBodyLimit); err != nil {
		writeDecodeNodeJSONError(w, err)
		return
	}
	if strings.TrimSpace(payload.NodeID) == "" || strings.TrimSpace(payload.BootstrapKey) == "" {
		http.Error(w, "invalid payload", http.StatusBadRequest)
		return
	}
	now := time.Now()
	attemptKey := s.bootstrapAttemptKey(r)
	if allowed, _ := s.bootstrapAllowed(attemptKey, now); !allowed {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	node, err := s.controlStore.AuthenticateRemoteNodeBootstrap(r.Context(), payload.NodeID, payload.BootstrapKey)
	if err != nil {
		s.registerBootstrapFailure(attemptKey, now)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	s.clearBootstrapAttempts(attemptKey)
	accessToken, expiresAt, err := s.controlStore.IssueRemoteNodeAccessToken(r.Context(), node.ID, remoteNodeAccessTokenTTL)
	if err != nil {
		http.Error(w, "unable to issue access token", http.StatusInternalServerError)
		return
	}
	_ = s.controlStore.TouchRemoteNodeLastSeen(r.Context(), node.ID, time.Now().UTC())
	_ = s.controlStore.InsertRemoteNodeEvent(r.Context(), node.TenantID, node.NodeID, "bootstrap", s.clientIP(r), strings.TrimSpace(r.UserAgent()), "bootstrap successful", time.Now().UTC())

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":                    true,
		"server_time":           time.Now().UTC().Format(time.RFC3339),
		"access_token":          accessToken,
		"access_token_expires":  expiresAt.UTC().Format(time.RFC3339),
		"poll_interval_seconds": remoteNodeDefaultPollIntervalS,
		"features":              remoteNodeAdvertisedFeatures,
	})
}

func (s *Server) handleRemoteNodePoll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var payload remoteNodePollRequest
	if err := decodeNodeJSON(w, r, &payload, remoteNodePollBodyLimit); err != nil {
		writeDecodeNodeJSONError(w, err)
		return
	}
	node, ok := s.authenticateRemoteNodeRequest(w, r)
	if !ok {
		return
	}
	_ = s.controlStore.TouchRemoteNodeLastSeen(r.Context(), node.ID, time.Now().UTC())
	// Only write the version when it changed; polls arrive every ~20s per node.
	if reported := store.NormalizeRemoteNodeAgentVersion(payload.AgentVersion); reported != "" && reported != node.AgentVersion {
		if err := s.controlStore.UpdateRemoteNodeAgentVersion(r.Context(), node.ID, reported, time.Now().UTC()); err != nil {
			s.logger.Warn("update remote node agent version failed", "node_id", node.NodeID, "error", err)
		}
	}
	if pending, lagMS, checksLastMinute, present := payload.telemetryValues(); present {
		if err := s.controlStore.UpdateRemoteNodeTelemetry(r.Context(), node.ID, pending, lagMS, checksLastMinute, time.Now().UTC()); err != nil {
			s.logger.Warn("update remote node telemetry failed", "node_id", node.NodeID, "error", err)
		}
	}

	appStore, err := s.tenantStores.StoreForTenant(r.Context(), node.TenantID)
	if err != nil {
		http.Error(w, "unable to resolve tenant store", http.StatusInternalServerError)
		return
	}
	assigned, err := appStore.ListMonitorsByExecutor(r.Context(), "remote", node.NodeID)
	if err != nil {
		http.Error(w, "unable to list assigned monitors", http.StatusInternalServerError)
		return
	}
	monitors := make([]remoteNodeMonitorPayload, 0, len(assigned))
	for _, item := range assigned {
		monitors = append(monitors, remoteNodeMonitorPayload{
			ID:                   item.ID,
			Name:                 item.Name,
			Kind:                 string(item.Kind),
			Target:               item.Target,
			IntervalSeconds:      int(item.Interval / time.Second),
			TimeoutSeconds:       int(item.Timeout / time.Second),
			TLSMode:              string(item.TLSMode),
			ExpectedStatusCode:   item.ExpectedStatusCode,
			ExpectedText:         item.ExpectedText,
			HTTPMethod:           item.HTTPMethod,
			RequestHeaders:       item.RequestHeaders,
			RequestBody:          item.RequestBody,
			JSONPath:             item.JSONPath,
			JSONPathExpected:     item.JSONPathExpected,
			CheckMode:            item.CheckMode,
			PromQuery:            item.PromQuery,
			PromExpectedValue:    item.PromExpectedValue,
			PromComparison:       item.PromComparison,
			GRPCService:          item.GRPCService,
			NotifyOnRecovery:     item.NotifyOnRecovery,
			RetryCount:           item.RetryCount,
			RetryIntervalSeconds: int(item.RetryInterval / time.Second),
			CertWarningDays:      item.CertWarningDays,
			CheckHash:            item.CheckSettingsHash(),
		})
	}
	accessToken, expiresAt, err := s.controlStore.IssueRemoteNodeAccessToken(r.Context(), node.ID, remoteNodeAccessTokenTTL)
	if err != nil {
		http.Error(w, "unable to rotate access token", http.StatusInternalServerError)
		return
	}

	// The hash covers exactly the canonical JSON of the assignment payload this
	// response would carry; the agent echoes it back on the next poll instead of
	// computing anything itself.
	assignmentsJSON, err := json.Marshal(monitors)
	if err != nil {
		http.Error(w, "unable to encode assignments", http.StatusInternalServerError)
		return
	}
	assignmentHashSum := sha256.Sum256(assignmentsJSON)
	assignmentHash := hex.EncodeToString(assignmentHashSum[:])

	response := map[string]any{
		"ok":                    true,
		"server_time":           time.Now().UTC().Format(time.RFC3339),
		"access_token":          accessToken,
		"access_token_expires":  expiresAt.UTC().Format(time.RFC3339),
		"poll_interval_seconds": remoteNodeDefaultPollIntervalS,
		"features":              remoteNodeAdvertisedFeatures,
		"assigned_monitors":     monitors,
		"assignment_hash":       assignmentHash,
	}
	if clientHash := strings.TrimSpace(r.Header.Get(remoteNodeAssignmentHashHeader)); clientHash != "" && clientHash == assignmentHash {
		response["assignments_unchanged"] = true
		delete(response, "assigned_monitors")
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

const remoteNodeReportMaxWaiting = 4

type remoteNodeReportGate struct {
	turn  chan struct{}
	slots chan struct{}
}

func newRemoteNodeReportGate() *remoteNodeReportGate {
	return &remoteNodeReportGate{
		turn:  make(chan struct{}, 1),
		slots: make(chan struct{}, remoteNodeReportMaxWaiting+1),
	}
}

func (g *remoteNodeReportGate) acquire(ctx context.Context) (func(), bool) {
	if ctx.Err() != nil {
		return nil, false
	}
	select {
	case g.slots <- struct{}{}:
	default:
		return nil, false
	}
	select {
	case g.turn <- struct{}{}:
		if ctx.Err() != nil {
			<-g.turn
			<-g.slots
			return nil, false
		}
		return func() {
			<-g.turn
			<-g.slots
		}, true
	case <-ctx.Done():
		<-g.slots
		return nil, false
	}
}

func (s *Server) remoteNodeReportGate(node store.RemoteNode) *remoteNodeReportGate {
	value, _ := s.nodeReportGates.LoadOrStore(node.ID, newRemoteNodeReportGate())
	return value.(*remoteNodeReportGate)
}

func (s *Server) handleRemoteNodeReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Authentication happens before the JSON body is parsed: otherwise an
	// unauthenticated client makes the server decode up to 512 KiB per request.
	node, ok := s.authenticateRemoteNodeRequest(w, r)
	if !ok {
		return
	}
	var payload remoteNodeReportRequest
	if err := decodeNodeJSON(w, r, &payload, remoteNodeReportBodyLimit); err != nil {
		writeDecodeNodeJSONError(w, err)
		return
	}
	if len(payload.Results) > remoteNodeReportMaxResults {
		http.Error(w, "too many results", http.StatusRequestEntityTooLarge)
		return
	}
	release, acquired := s.remoteNodeReportGate(node).acquire(r.Context())
	if !acquired {
		if r.Context().Err() != nil {
			http.Error(w, "report wait canceled", http.StatusRequestTimeout)
		} else {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many concurrent reports", http.StatusTooManyRequests)
		}
		return
	}
	defer release()
	// Results are stored and dispatched even if the node gives up waiting (its
	// client times out after 30 s), otherwise a slow disk loses check results.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), remoteNodeReportProcessTimeout)
	defer cancel()

	// last_seen only proves reachability; last_accepted (touched below) proves
	// that results actually made it into the tenant store.
	_ = s.controlStore.TouchRemoteNodeLastSeen(ctx, node.ID, time.Now().UTC())

	appStore, err := s.tenantStores.StoreForTenant(ctx, node.TenantID)
	if err != nil {
		http.Error(w, "unable to resolve tenant store", http.StatusInternalServerError)
		return
	}

	assigned, err := appStore.ListMonitorsByExecutor(ctx, "remote", node.NodeID)
	if err != nil {
		http.Error(w, "unable to list assigned monitors", http.StatusInternalServerError)
		return
	}
	assignedByID := make(map[int64]monitor.Monitor, len(assigned))
	for _, item := range assigned {
		assignedByID[item.ID] = item
	}

	// Load last results only for the assigned monitors instead of every monitor
	// of the tenant.
	assignedIDs := make([]int64, 0, len(assigned))
	for _, item := range assigned {
		assignedIDs = append(assignedIDs, item.ID)
	}
	snapshots, err := appStore.ListMonitorSnapshotsByIDs(ctx, assignedIDs)
	if err != nil {
		http.Error(w, "unable to load monitor snapshots", http.StatusInternalServerError)
		return
	}
	previousByID := make(map[int64]*monitor.Result, len(snapshots))
	// The snapshot carries the reminder setting and the last announcement time;
	// the assignment list alone would silence reminders of remote monitors.
	snapshotByID := make(map[int64]monitor.Snapshot, len(snapshots))
	for i := range snapshots {
		snapshotByID[snapshots[i].Monitor.ID] = snapshots[i]
		if snapshots[i].LastResult != nil {
			result := *snapshots[i].LastResult
			previousByID[snapshots[i].Monitor.ID] = &result
		}
	}

	// Remote results go through the same dispatcher as the local runner: identical notifier set
	// (including webhooks), mute and confirm_after handling, and the persistent retry queue.
	// A broken notifier set fails the whole report, so the node retries instead of the results
	// being stored and their alerts dropped.
	dispatcher, err := s.heartbeatDispatcher(ctx, appStore, node.TenantID)
	if err != nil {
		s.logger.Error("build notifiers for remote node report failed", "tenant_id", node.TenantID, "error", err)
		http.Error(w, "unable to build notifiers", http.StatusServiceUnavailable)
		return
	}

	accepted := 0
	rejections := make([]remoteNodeReportRejection, 0, len(payload.Results))
	// Indexes into rejections whose monitor is not assigned to this node; their
	// reason is resolved to unknown_monitor/not_assigned below.
	unresolved := make([]int, 0)
	for _, item := range payload.Results {
		monitorConfig, ok := assignedByID[item.MonitorID]
		snapshot, hasSnapshot := snapshotByID[item.MonitorID]
		if !ok {
			unresolved = append(unresolved, len(rejections))
			rejections = append(rejections, remoteNodeReportRejection{MonitorID: item.MonitorID, Reason: remoteNodeRejectNotAssigned})
			continue
		}
		if hasSnapshot {
			monitorConfig = snapshot.Monitor
		}
		result, reason, err := decodeRemoteNodeResult(item, time.Now().UTC())
		if err != nil {
			rejections = append(rejections, remoteNodeReportRejection{MonitorID: item.MonitorID, Reason: reason})
			continue
		}
		result.MonitorID = monitorConfig.ID
		duplicate, err := appStore.MonitorResultExists(ctx, monitorConfig.ID, result.CheckedAt)
		if err != nil {
			s.logger.Error("check stored remote node result failed", "node_id", node.NodeID, "monitor_id", monitorConfig.ID, "error", err)
			http.Error(w, "unable to check stored results", http.StatusInternalServerError)
			return
		}
		if duplicate {
			accepted++
			continue
		}
		// Monotonicity guard: a result that does not advance the stored checked_at
		// would poison the monitor history (duplicate or back-dated entries).
		previous := previousByID[monitorConfig.ID]
		if previous != nil && !result.CheckedAt.After(previous.CheckedAt) {
			if result.CheckedAt.Equal(previous.CheckedAt) {
				accepted++
			} else {
				rejections = append(rejections, remoteNodeReportRejection{MonitorID: item.MonitorID, Reason: remoteNodeRejectStale})
			}
			continue
		}
		if !dispatcher.ProcessResult(ctx, monitor.Snapshot{Monitor: monitorConfig, LastResult: previous}, result) {
			rejections = append(rejections, remoteNodeReportRejection{MonitorID: item.MonitorID, Reason: remoteNodeRejectInvalid})
			continue
		}
		// Reload what the dispatcher persisted: several buffered results of one
		// outage in a single report must not each send their own reminder.
		if fresh, err := appStore.GetMonitorSnapshot(ctx, monitorConfig.ID); err == nil {
			snapshotByID[monitorConfig.ID] = fresh
			if fresh.LastResult != nil {
				copied := *fresh.LastResult
				previousByID[monitorConfig.ID] = &copied
			} else {
				delete(previousByID, monitorConfig.ID)
			}
		} else {
			resultCopy := result
			previousByID[monitorConfig.ID] = &resultCopy
			snapshot.LastResult = &resultCopy
			snapshot.Monitor = monitorConfig
			snapshotByID[monitorConfig.ID] = snapshot
		}
		accepted++
	}
	if len(unresolved) > 0 {
		ids := make([]int64, 0, len(unresolved))
		for _, idx := range unresolved {
			ids = append(ids, rejections[idx].MonitorID)
		}
		existing, existErr := appStore.MonitorIDsExist(ctx, ids)
		if existErr != nil {
			s.logger.Warn("resolve rejected monitor ids failed", "node_id", node.NodeID, "error", existErr)
		} else {
			for _, idx := range unresolved {
				if !existing[rejections[idx].MonitorID] {
					rejections[idx].Reason = remoteNodeRejectUnknownMonitor
				}
			}
		}
	}

	received := len(payload.Results)
	if accepted > 0 {
		if err := s.controlStore.TouchRemoteNodeLastAccepted(ctx, node.ID, time.Now().UTC()); err != nil {
			s.logger.Warn("touch remote node last accepted failed", "node_id", node.NodeID, "error", err)
		}
	}
	// A reachable node whose results are all rejected would otherwise look
	// perfectly healthy ("stuttering" monitoring death), so the total rejection
	// gets its own event type and a warning log.
	if accepted < received {
		eventType := "report"
		details := fmt.Sprintf("accepted=%d received=%d", accepted, received)
		if received > 0 && accepted == 0 {
			eventType = "report_rejected"
			s.logger.Warn("remote node report fully rejected", "node_id", node.NodeID, "received", received, "reasons", summarizeRemoteNodeRejections(rejections))
		} else {
			details += " rejected=" + summarizeRemoteNodeRejections(rejections)
		}
		_ = s.controlStore.InsertRemoteNodeEvent(ctx, node.TenantID, node.NodeID, eventType, s.clientIP(r), strings.TrimSpace(r.UserAgent()), details, time.Now().UTC())
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":       true,
		"accepted": accepted,
		"received": received,
		"rejected": rejections,
	})
}

func (s *Server) authenticateRemoteNodeRequest(w http.ResponseWriter, r *http.Request) (store.RemoteNode, bool) {
	now := time.Now().UTC()
	attemptKey := s.nodeBearerAttemptKey(r)
	if allowed, wait := s.bootstrapAllowed(attemptKey, now); !allowed {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", int(wait.Seconds())+1))
		http.Error(w, "too many failed authentication attempts", http.StatusTooManyRequests)
		return store.RemoteNode{}, false
	}
	token := bearerTokenFromHeader(r)
	if token == "" {
		s.registerBootstrapFailure(attemptKey, now)
		http.Error(w, "missing bearer token", http.StatusUnauthorized)
		return store.RemoteNode{}, false
	}
	node, err := s.controlStore.AuthenticateRemoteNodeAccessToken(r.Context(), token)
	if err != nil {
		s.registerBootstrapFailure(attemptKey, now)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return store.RemoteNode{}, false
	}
	s.clearBootstrapAttempts(attemptKey)
	return node, true
}

var errInvalidJSONPayload = errors.New("invalid json payload")
var errUnsupportedContentEncoding = errors.New("unsupported content encoding")

// writeDecodeNodeJSONError maps decodeNodeJSON failures onto status codes.
func writeDecodeNodeJSONError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errInvalidJSONPayload):
		http.Error(w, "invalid payload", http.StatusBadRequest)
	case errors.Is(err, errUnsupportedContentEncoding):
		http.Error(w, "unsupported content encoding", http.StatusUnsupportedMediaType)
	default:
		http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
	}
}

// decodeNodeJSON decodes exactly one JSON value of at most maxBytes. Unknown
// fields are ignored so that an agent may send additional ones without a new
// protocol version. A Content-Encoding: gzip body is decompressed first, so
// the size limit applies to the decoded payload, not the compressed wire
// size (a gzip bomb is cut off once it expands past maxBytes).
func decodeNodeJSON(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	if maxBytes <= 0 {
		maxBytes = 4096
	}
	body := r.Body
	switch encoding := strings.TrimSpace(strings.ToLower(r.Header.Get("Content-Encoding"))); encoding {
	case "":
	case "gzip":
		gz, err := gzip.NewReader(body)
		if err != nil {
			return errInvalidJSONPayload
		}
		defer gz.Close()
		body = gz
	default:
		return errUnsupportedContentEncoding
	}
	r.Body = http.MaxBytesReader(w, body, maxBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return maxBytesErr
		}
		return errInvalidJSONPayload
	}
	if err := dec.Decode(&struct{}{}); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return maxBytesErr
		}
		return errInvalidJSONPayload
	}
	return errInvalidJSONPayload
}

func decodeRemoteNodeResult(item remoteNodeResultPayload, now time.Time) (monitor.Result, string, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	checkedAt := now
	if strings.TrimSpace(item.CheckedAt) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(item.CheckedAt))
		if err != nil {
			return monitor.Result{}, remoteNodeRejectInvalid, err
		}
		checkedAt = parsed.UTC()
	}
	if checkedAt.Before(now.Add(-remoteNodeReportMaxPastSkew)) || checkedAt.After(now.Add(remoteNodeReportMaxFutureSkew)) {
		return monitor.Result{}, remoteNodeRejectOutsideTimeWindow, fmt.Errorf("checked_at outside accepted window")
	}
	status := monitor.Status(strings.ToLower(strings.TrimSpace(item.Status)))
	switch status {
	case monitor.StatusUp, monitor.StatusDown, monitor.StatusDegraded:
	default:
		return monitor.Result{}, remoteNodeRejectInvalid, fmt.Errorf("unsupported status")
	}
	if item.LatencyMS < 0 || item.LatencyMS > remoteNodeReportMaxLatencyMS {
		return monitor.Result{}, remoteNodeRejectInvalid, fmt.Errorf("invalid latency")
	}
	message := truncateAtRune(strings.TrimSpace(item.Message), remoteNodeReportMaxMessageLen)
	result := monitor.Result{
		MonitorID:        item.MonitorID,
		CheckedAt:        checkedAt,
		Status:           status,
		Latency:          time.Duration(item.LatencyMS) * time.Millisecond,
		Message:          message,
		HTTPStatusCode:   item.HTTPStatusCode,
		TLSValid:         item.TLSValid,
		TLSDaysRemaining: item.TLSDaysRemaining,
		CheckHash:        item.CheckHash,
	}
	if item.TLSNotAfter != nil && strings.TrimSpace(*item.TLSNotAfter) != "" {
		if parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(*item.TLSNotAfter)); err == nil {
			value := parsed.UTC()
			result.TLSNotAfter = &value
		}
	}
	return result, "", nil
}

func summarizeRemoteNodeRejections(rejections []remoteNodeReportRejection) string {
	if len(rejections) == 0 {
		return "none"
	}
	counts := make(map[string]int, len(rejections))
	for _, item := range rejections {
		counts[item.Reason]++
	}
	order := []string{
		remoteNodeRejectUnknownMonitor,
		remoteNodeRejectNotAssigned,
		remoteNodeRejectOutsideTimeWindow,
		remoteNodeRejectStale,
		remoteNodeRejectInvalid,
	}
	parts := make([]string, 0, len(counts))
	for _, reason := range order {
		if count := counts[reason]; count > 0 {
			parts = append(parts, fmt.Sprintf("%s:%d", reason, count))
		}
	}
	return strings.Join(parts, ",")
}

// remoteNodeDispatcher builds the tenant dispatcher and logs construction failures. Production
// request paths use heartbeatDispatcher and fail instead, so a broken notifier set cannot silently
// drop alerts (see handleRemoteNodeReport and the heartbeat ping handler).
func (s *Server) remoteNodeDispatcher(ctx context.Context, appStore *store.Store, tenantID int64) *monitor.Dispatcher {
	dispatcher, err := s.heartbeatDispatcher(ctx, appStore, tenantID)
	if err != nil {
		s.logger.Warn("build notifiers for remote node report failed", "tenant_id", tenantID, "error", err)
	}
	return dispatcher
}
