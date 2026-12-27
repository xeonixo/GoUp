package httpserver

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"goup/internal/monitor"
)

// pollResponse mirrors the poll response fields the protocol upgrade adds.
type pollResponse struct {
	OK                   bool             `json:"ok"`
	AccessToken          string           `json:"access_token"`
	AssignedMonitors     []map[string]any `json:"assigned_monitors"`
	AssignmentHash       string           `json:"assignment_hash"`
	AssignmentsUnchanged bool             `json:"assignments_unchanged"`
	Features             []string         `json:"features"`
}

func (e *remoteNodeAPITestEnv) postPollJSON(t *testing.T, body string, headers map[string]string) (int, pollResponse) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/node/poll", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+e.token)
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	e.s.handleRemoteNodePoll(rec, req)
	var decoded pollResponse
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
			t.Fatalf("decode poll response: %v (body %s)", err, rec.Body.String())
		}
	}
	// The poll rotates the access token; the next call must use the new one
	// (only the previous token keeps a short grace period).
	if decoded.AccessToken != "" {
		e.token = decoded.AccessToken
	}
	return rec.Code, decoded
}

// gzipBytes compresss payload with a gzip writer (what an agent that saw
// "gzip_report" advertised sends).
func gzipBytes(t *testing.T, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(payload); err != nil {
		t.Fatalf("gzip payload: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip writer: %v", err)
	}
	return buf.Bytes()
}

func isHexSha256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

func TestRemoteNodeBootstrapAndPollAdvertiseFeatures(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	env.createMonitor(t, "assigned", env.node.NodeID, nil)

	body := `{"agent_version":"vtest"}`
	code, poll := env.postPollJSON(t, body, nil)
	if code != http.StatusOK {
		t.Fatalf("poll status = %d", code)
	}
	want := map[string]bool{"gzip_report": true, "poll_telemetry": true}
	for _, feature := range poll.Features {
		delete(want, feature)
	}
	if len(want) > 0 {
		t.Fatalf("poll features = %v, want gzip_report and poll_telemetry", poll.Features)
	}

	// Bootstrap advertises the same set.
	bootBody := fmt.Sprintf(`{"node_id":%q,"bootstrap_key":%q}`, env.node.NodeID, env.bootstrapKey)
	req := httptest.NewRequest(http.MethodPost, "/node/bootstrap", strings.NewReader(bootBody))
	rec := httptest.NewRecorder()
	env.s.handleRemoteNodeBootstrap(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("bootstrap status = %d (body %s)", rec.Code, rec.Body.String())
	}
	var boot struct {
		Features []string `json:"features"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &boot); err != nil {
		t.Fatalf("decode bootstrap response: %v", err)
	}
	seen := make(map[string]bool, len(boot.Features))
	for _, feature := range boot.Features {
		seen[feature] = true
	}
	if !seen["gzip_report"] || !seen["poll_telemetry"] {
		t.Fatalf("bootstrap features = %v", boot.Features)
	}
}

func TestRemoteNodePollAssignmentHashShortCircuit(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	env.createMonitor(t, "assigned", env.node.NodeID, nil)
	body := `{"agent_version":"vtest"}`

	// Without the header (old agent, or first poll) the response is full.
	code, full := env.postPollJSON(t, body, nil)
	if code != http.StatusOK {
		t.Fatalf("full poll status = %d", code)
	}
	if !isHexSha256(full.AssignmentHash) {
		t.Fatalf("assignment_hash = %q, want sha256 hex", full.AssignmentHash)
	}
	if len(full.AssignedMonitors) != 1 || full.AssignmentsUnchanged {
		t.Fatalf("full poll: monitors=%d unchanged=%v", len(full.AssignedMonitors), full.AssignmentsUnchanged)
	}

	// Echoing the hash back short-circuits: assignments_unchanged, no list.
	code, short := env.postPollJSON(t, body, map[string]string{remoteNodeAssignmentHashHeader: full.AssignmentHash})
	if code != http.StatusOK {
		t.Fatalf("short poll status = %d", code)
	}
	if !short.AssignmentsUnchanged {
		t.Fatalf("short poll must set assignments_unchanged: %+v", short)
	}
	if short.AssignedMonitors != nil {
		t.Fatalf("short poll must omit assigned_monitors, got %v", short.AssignedMonitors)
	}
	if !isHexSha256(short.AssignmentHash) || short.AssignmentHash == "" {
		t.Fatalf("short poll must still carry assignment_hash: %q", short.AssignmentHash)
	}

	// A stale/wrong hash gets the full list again.
	code, again := env.postPollJSON(t, body, map[string]string{remoteNodeAssignmentHashHeader: strings.Repeat("0", 64)})
	if code != http.StatusOK {
		t.Fatalf("mismatch poll status = %d", code)
	}
	if again.AssignmentsUnchanged || len(again.AssignedMonitors) != 1 {
		t.Fatalf("hash mismatch must return the full list: %+v", again)
	}
	if again.AssignmentHash != full.AssignmentHash {
		t.Fatalf("assignment hash must be stable for identical assignments: %q vs %q", again.AssignmentHash, full.AssignmentHash)
	}

	// An empty assignment list has its own hash and short-circuits too.
	emptyEnv := newRemoteNodeAPITestEnv(t)
	code, empty := emptyEnv.postPollJSON(t, body, nil)
	if code != http.StatusOK || len(empty.AssignedMonitors) != 0 || !isHexSha256(empty.AssignmentHash) {
		t.Fatalf("empty poll: status=%d hash=%q monitors=%d", code, empty.AssignmentHash, len(empty.AssignedMonitors))
	}
	code, emptyShort := emptyEnv.postPollJSON(t, body, map[string]string{remoteNodeAssignmentHashHeader: empty.AssignmentHash})
	if code != http.StatusOK || !emptyShort.AssignmentsUnchanged || emptyShort.AssignedMonitors != nil {
		t.Fatalf("empty short poll: status=%d unchanged=%v monitors=%v", code, emptyShort.AssignmentsUnchanged, emptyShort.AssignedMonitors)
	}
}

func TestRemoteNodePollTelemetryPersisted(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	ctx := context.Background()

	// Old agent: no telemetry fields — nothing must be stored.
	code, _ := env.postPollJSON(t, `{"agent_version":"v0.8.0"}`, nil)
	if code != http.StatusOK {
		t.Fatalf("poll status = %d", code)
	}
	node, err := env.cp.GetRemoteNodeByTenantAndNodeID(ctx, env.tenantID, env.node.NodeID)
	if err != nil {
		t.Fatalf("reload node: %v", err)
	}
	if node.TelemetryPendingResults != nil || node.TelemetryObservedAt != nil {
		t.Fatalf("old agent poll must not store telemetry: %+v", node)
	}

	// New agent: telemetry persists with an observation time.
	code, _ = env.postPollJSON(t, `{"agent_version":"vnew","pending_results":3,"scheduler_lag_ms":250,"checks_last_minute":42}`, nil)
	if code != http.StatusOK {
		t.Fatalf("telemetry poll status = %d", code)
	}
	node, err = env.cp.GetRemoteNodeByTenantAndNodeID(ctx, env.tenantID, env.node.NodeID)
	if err != nil {
		t.Fatalf("reload node: %v", err)
	}
	if node.TelemetryPendingResults == nil || *node.TelemetryPendingResults != 3 ||
		node.TelemetrySchedulerLagMS == nil || *node.TelemetrySchedulerLagMS != 250 ||
		node.TelemetryChecksLastMinute == nil || *node.TelemetryChecksLastMinute != 42 {
		t.Fatalf("telemetry not persisted: %+v", node)
	}
	if node.TelemetryObservedAt == nil || time.Since(*node.TelemetryObservedAt) > time.Minute {
		t.Fatalf("telemetry observation time missing: %+v", node)
	}

	// A later poll without telemetry fields must keep the stored values.
	code, _ = env.postPollJSON(t, `{"agent_version":"vnew"}`, nil)
	if code != http.StatusOK {
		t.Fatalf("plain poll status = %d", code)
	}
	node, err = env.cp.GetRemoteNodeByTenantAndNodeID(ctx, env.tenantID, env.node.NodeID)
	if err != nil {
		t.Fatalf("reload node: %v", err)
	}
	if node.TelemetryPendingResults == nil || *node.TelemetryPendingResults != 3 {
		t.Fatalf("telemetry lost after plain poll: %+v", node)
	}
}

func TestRemoteNodeReportGzipBody(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	now := time.Now().UTC()
	assignedID := env.createMonitor(t, "assigned", env.node.NodeID, nil)

	plain := remoteNodeReportRequest{Results: []remoteNodeResultPayload{resultPayload(assignedID, now.Add(-time.Second), monitor.StatusUp)}}
	encoded, err := json.Marshal(plain)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}

	post := func(contentEncoding string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/node/report", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+env.token)
		if contentEncoding != "" {
			req.Header.Set("Content-Encoding", contentEncoding)
		}
		rec := httptest.NewRecorder()
		env.s.handleRemoteNodeReport(rec, req)
		return rec
	}

	// Gzipped report body is decompressed transparently and accepted.
	rec := post("gzip", gzipBytes(t, encoded))
	if rec.Code != http.StatusOK {
		t.Fatalf("gzip report status = %d (body %s)", rec.Code, rec.Body.String())
	}
	var decoded struct {
		Accepted int `json:"accepted"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil || decoded.Accepted != 1 {
		t.Fatalf("gzip report response: %v (%s)", err, rec.Body.String())
	}

	// Plain bodies keep working (old agents).
	rec = post("", encoded)
	if rec.Code != http.StatusOK {
		t.Fatalf("plain report status = %d (body %s)", rec.Code, rec.Body.String())
	}

	// The size limit applies AFTER decompression: a tiny gzip body that
	// expands past the limit is rejected as too large.
	huge := `{"padding":"` + strings.Repeat("x", 600*1024) + `"}`
	rec = post("gzip", gzipBytes(t, []byte(huge)))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("gzip bomb status = %d, want 413", rec.Code)
	}

	// Unsupported content encodings are refused instead of being parsed as JSON.
	rec = post("deflate", []byte(`{"results":[]}`))
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("deflate body status = %d, want 415", rec.Code)
	}
}

func TestRemoteNodeGzipResponses(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	env.createMonitor(t, "assigned", env.node.NodeID, nil)
	h, err := env.s.routes()
	if err != nil {
		t.Fatalf("routes: %v", err)
	}

	// With Accept-Encoding: gzip the response arrives gzip-compressed.
	req := httptest.NewRequest(http.MethodPost, "/node/poll", strings.NewReader(v080PollBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+env.token)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("gzip poll status = %d (body %s)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", got)
	}
	zr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatalf("response is not gzip: %v", err)
	}
	decoded, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("decompress response: %v", err)
	}
	var poll pollResponse
	if err := json.Unmarshal(decoded, &poll); err != nil || !poll.OK || !isHexSha256(poll.AssignmentHash) {
		t.Fatalf("decompressed poll response: %v (%s)", err, string(decoded))
	}

	// Without the header (old agents) responses stay plain. The poll above
	// rotated the token, so this request carries the new one.
	if poll.AccessToken == "" {
		t.Fatal("poll response did not rotate the access token")
	}
	req = httptest.NewRequest(http.MethodPost, "/node/poll", strings.NewReader(v080PollBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+poll.AccessToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("plain poll status = %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Encoding"); got != "" {
		t.Fatalf("plain poll must not be compressed, Content-Encoding = %q", got)
	}
	var plain pollResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &plain); err != nil || !plain.OK {
		t.Fatalf("plain poll response: %v (%s)", err, rec.Body.String())
	}
}
