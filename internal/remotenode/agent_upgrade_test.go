package remotenode

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"goup/internal/version"
)

// --- 1) assignment hash short-circuit ---

func TestPollAssignmentHashEchoAndUnchanged(t *testing.T) {
	var mu sync.Mutex
	var hashHeaders []string
	fullList := []assignedMonitorSpec{{ID: 1, Kind: "https", IntervalSeconds: 60}}
	otherList := []assignedMonitorSpec{{ID: 2, Kind: "tcp", IntervalSeconds: 60}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/node/poll" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		mu.Lock()
		hashHeaders = append(hashHeaders, r.Header.Get(assignmentHashHeader))
		calls := len(hashHeaders)
		mu.Unlock()
		var response pollResponse
		switch calls {
		case 1: // first poll: no stored hash yet, full response with hash-1
			response = pollResponse{OK: true, AccessToken: "t", AssignmentHash: "hash-1", AssignedMonitors: fullList}
		case 2: // hash echoed, server short-circuits
			unchanged := true
			response = pollResponse{OK: true, AccessToken: "t", AssignmentHash: "hash-2", AssignmentsUnchanged: &unchanged}
		case 3: // old-style response (no hash fields): hash must be cleared
			response = pollResponse{OK: true, AccessToken: "t", AssignedMonitors: otherList}
		default:
			response = pollResponse{OK: true, AccessToken: "t", AssignmentHash: "hash-3", AssignedMonitors: otherList}
		}
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()

	agent := newTestAgent(t, server.URL)
	agent.setToken("token")

	// poll 1: no header sent before the server ever provided a hash.
	assigned, unchanged, err := agent.poll(context.Background())
	if err != nil || unchanged || len(assigned) != 1 {
		t.Fatalf("poll 1: %v unchanged=%v assigned=%d", err, unchanged, len(assigned))
	}
	agent.updateAssignments(assigned, time.Now().UTC())

	// poll 2: hash-1 echoed; assignments_unchanged keeps the current list.
	assigned, unchanged, err = agent.poll(context.Background())
	if err != nil || !unchanged || assigned != nil {
		t.Fatalf("poll 2: %v unchanged=%v assigned=%v", err, unchanged, assigned)
	}
	if !unchanged {
		t.Fatal("simulated Run must not call updateAssignments here")
	}
	if len(agent.assignments) != 1 {
		t.Fatalf("assignments must survive unchanged response, got %d", len(agent.assignments))
	}

	// poll 3: hash-2 echoed; old-style response clears the stored hash.
	assigned, unchanged, err = agent.poll(context.Background())
	if err != nil || unchanged || len(assigned) != 1 || assigned[0].ID != 2 {
		t.Fatalf("poll 3: %v unchanged=%v assigned=%+v", err, unchanged, assigned)
	}
	agent.updateAssignments(assigned, time.Now().UTC())

	// poll 4: no header anymore after the old-style response.
	if _, _, err := agent.poll(context.Background()); err != nil {
		t.Fatalf("poll 4: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	want := []string{"", "hash-1", "hash-2", ""}
	if len(hashHeaders) != len(want) {
		t.Fatalf("polls = %d, want %d", len(hashHeaders), len(want))
	}
	for i := range want {
		if hashHeaders[i] != want[i] {
			t.Errorf("poll %d hash header = %q, want %q", i+1, hashHeaders[i], want[i])
		}
	}
}

// --- 2b) gzip report bodies ---

func TestReportGzipWhenAdvertised(t *testing.T) {
	var mu sync.Mutex
	encodings := map[string]string{}
	var reportBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		encodings[r.URL.Path] = r.Header.Get("Content-Encoding")
		switch r.URL.Path {
		case "/node/poll":
			_ = json.NewEncoder(w).Encode(pollResponse{OK: true, AccessToken: "t", Features: []string{nodeFeatureGzipReport}})
		case "/node/report":
			reader := io.Reader(r.Body)
			if r.Header.Get("Content-Encoding") == "gzip" {
				gr, err := gzip.NewReader(reader)
				if err != nil {
					t.Errorf("report body not gzip: %v", err)
					http.Error(w, "bad gzip", http.StatusBadRequest)
					return
				}
				defer gr.Close()
				reader = gr
			}
			reportBody, _ = io.ReadAll(reader)
			_ = json.NewEncoder(w).Encode(reportResponse{OK: true, Accepted: 1, Received: 1})
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer server.Close()

	agent := newTestAgent(t, server.URL)
	agent.setToken("token")
	if _, _, err := agent.poll(context.Background()); err != nil {
		t.Fatalf("poll: %v", err)
	}
	result := reportResult{MonitorID: 7, CheckedAt: "2026-01-02T03:04:05Z", Status: "up", LatencyMS: 42, Message: "ok"}
	if err := agent.report(context.Background(), []reportResult{result}); err != nil {
		t.Fatalf("report: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if encodings["/node/poll"] != "" {
		t.Errorf("poll must stay plain, got Content-Encoding %q", encodings["/node/poll"])
	}
	if encodings["/node/report"] != "gzip" {
		t.Fatalf("report Content-Encoding = %q, want gzip", encodings["/node/report"])
	}
	var decoded reportRequest
	if err := json.Unmarshal(reportBody, &decoded); err != nil {
		t.Fatalf("decompressed report body not JSON: %v", err)
	}
	if len(decoded.Results) != 1 || decoded.Results[0].MonitorID != 7 {
		t.Fatalf("decoded results = %+v", decoded.Results)
	}
}

func TestReportStaysPlainWhenGzipNotAdvertised(t *testing.T) {
	var mu sync.Mutex
	encoding := "sentinel"
	var raw []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/node/poll":
			_ = json.NewEncoder(w).Encode(pollResponse{OK: true, AccessToken: "t", AssignedMonitors: []assignedMonitorSpec{}})
		case "/node/report":
			encoding = r.Header.Get("Content-Encoding")
			raw, _ = io.ReadAll(r.Body)
			_ = json.NewEncoder(w).Encode(reportResponse{OK: true, Accepted: 1, Received: 1})
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer server.Close()

	agent := newTestAgent(t, server.URL)
	agent.setToken("token")
	if _, _, err := agent.poll(context.Background()); err != nil {
		t.Fatalf("poll: %v", err)
	}
	result := reportResult{MonitorID: 1, CheckedAt: "2026-01-02T03:04:05Z", Status: "up", LatencyMS: 1, Message: "ok"}
	if err := agent.report(context.Background(), []reportResult{result}); err != nil {
		t.Fatalf("report: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if encoding != "" {
		t.Errorf("old server must get plain bodies, got Content-Encoding %q", encoding)
	}
	if want := `{"results":[{"monitor_id":1,"checked_at":"2026-01-02T03:04:05Z","status":"up","latency_ms":1,"message":"ok"}]}`; string(raw) != want {
		t.Fatalf("report body = %s, want %s", raw, want)
	}
}

// --- 3) poll telemetry ---

func TestPollTelemetryFieldsOnlyWhenAdvertised(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(body))
		calls := len(bodies)
		mu.Unlock()
		switch calls {
		case 1:
			// Feature advertised only in the response: the request that
			// triggered it must already be plain.
			_ = json.NewEncoder(w).Encode(pollResponse{OK: true, AccessToken: "t", Features: []string{nodeFeaturePollTelemetry}})
		case 2:
			_ = json.NewEncoder(w).Encode(pollResponse{OK: true, AccessToken: "t", Features: []string{nodeFeaturePollTelemetry}})
		case 3:
			// Old-style response without features: agent must fall back.
			_ = json.NewEncoder(w).Encode(pollResponse{OK: true, AccessToken: "t", AssignedMonitors: []assignedMonitorSpec{}})
		default:
			// Old-style response without features: agent must fall back.
			_ = json.NewEncoder(w).Encode(pollResponse{OK: true, AccessToken: "t", AssignedMonitors: []assignedMonitorSpec{}})
		}
	}))
	defer server.Close()

	agent := newTestAgent(t, server.URL)
	agent.setToken("token")

	if _, _, err := agent.poll(context.Background()); err != nil {
		t.Fatalf("poll 1: %v", err)
	}
	mu.Lock()
	firstBody := bodies[0]
	mu.Unlock()
	if want := fmt.Sprintf(`{"agent_version":%q}`, version.Version); firstBody != want {
		t.Fatalf("poll 1 body = %s, want %s", firstBody, want)
	}

	// Seed the scheduler and counters, then poll again.
	agent.results.push(mkResult(1), mkResult(2))
	now := time.Now()
	agent.assignments[10] = assignedMonitorSpec{ID: 10}
	agent.schedule[10] = &remoteScheduleState{nextDue: now.Add(-2500 * time.Millisecond)}
	agent.assignments[11] = assignedMonitorSpec{ID: 11}
	agent.schedule[11] = &remoteScheduleState{inFlight: true, nextDue: now.Add(-30 * time.Second)} // in flight: ignored
	agent.assignments[12] = assignedMonitorSpec{ID: 12}
	agent.schedule[12] = &remoteScheduleState{nextDue: now.Add(time.Minute)} // future: ignored
	agent.completed.record(now.Add(-10 * time.Second))
	agent.completed.record(now.Add(-40 * time.Second))
	agent.completed.record(now.Add(-90 * time.Second)) // outside the window

	if _, _, err := agent.poll(context.Background()); err != nil {
		t.Fatalf("poll 2: %v", err)
	}

	mu.Lock()
	secondBody := bodies[1]
	mu.Unlock()
	var fields map[string]any
	if err := json.Unmarshal([]byte(secondBody), &fields); err != nil {
		t.Fatalf("poll 2 body not JSON: %v\n%s", err, secondBody)
	}
	if got := fields["pending_results"]; got != float64(2) {
		t.Errorf("pending_results = %v, want 2", got)
	}
	if got := fields["scheduler_lag_ms"]; got != float64(2500) {
		t.Errorf("scheduler_lag_ms = %v, want 2500", got)
	}
	if got := fields["checks_last_minute"]; got != float64(2) {
		t.Errorf("checks_last_minute = %v, want 2", got)
	}

	// Feature withdrawn (old server response): the next body is plain again.
	if _, _, err := agent.poll(context.Background()); err != nil {
		t.Fatalf("poll 3: %v", err)
	}
	// Poll 3 was answered old-style; poll 4 must be plain.
	if _, _, err := agent.poll(context.Background()); err != nil {
		t.Fatalf("poll 4: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 4 {
		t.Fatalf("polls = %d, want 4", len(bodies))
	}
	plainBody := bodies[3]
	if want := fmt.Sprintf(`{"agent_version":%q}`, version.Version); plainBody != want {
		t.Fatalf("poll 4 body = %s, want %s", plainBody, want)
	}
}

func TestSchedulerLagMS(t *testing.T) {
	agent := newTestAgent(t, "")
	now := time.Now()
	agent.assignments[1] = assignedMonitorSpec{ID: 1}
	agent.schedule[1] = &remoteScheduleState{nextDue: now.Add(-4 * time.Second)}
	agent.assignments[2] = assignedMonitorSpec{ID: 2}
	agent.schedule[2] = &remoteScheduleState{nextDue: now.Add(-9 * time.Second)}
	agent.assignments[3] = assignedMonitorSpec{ID: 3}
	agent.schedule[3] = &remoteScheduleState{nextDue: now.Add(time.Second)}

	if got := agent.schedulerLagMS(now); got < 9000 || got > 9100 {
		t.Fatalf("schedulerLagMS = %d, want ~9000", got)
	}
	// Nothing due at all: 0.
	agent.schedule[1].nextDue = now.Add(time.Hour)
	agent.schedule[2].nextDue = now.Add(time.Hour)
	if got := agent.schedulerLagMS(now); got != 0 {
		t.Fatalf("schedulerLagMS = %d, want 0", got)
	}
}

func TestTelemetryWindowCountsLastMinute(t *testing.T) {
	var window telemetryWindow
	now := time.Now()
	window.record(now.Add(-30 * time.Second))
	window.record(now.Add(-50 * time.Second))
	window.record(now.Add(-70 * time.Second))

	if got := window.countLastMinute(now); got != 2 {
		t.Fatalf("count = %d, want 2", got)
	}
	window.record(now)
	if got := window.countLastMinute(now); got != 3 {
		t.Fatalf("count after new record = %d, want 3", got)
	}
}

// --- 4) persistent report spool ---

func spoolPath(dataDir string) string {
	return filepath.Join(dataDir, spoolFileName)
}

func writeSpoolLines(t *testing.T, dataDir string, lines ...string) {
	t.Helper()
	if err := os.WriteFile(spoolPath(dataDir), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatalf("write spool: %v", err)
	}
}

func spoolLine(t *testing.T, result reportResult) string {
	t.Helper()
	line, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(line)
}

func newSpoolAgent(t *testing.T, serverURL, dataDir string) (*Agent, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	agent, err := New(Config{ControlPlaneURL: serverURL, DataDir: dataDir}, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return agent, &logs
}

func TestConfigRemoteNodeDataDirEnv(t *testing.T) {
	t.Setenv("REMOTE_NODE_CONTROL_PLANE_URL", "https://example.com")
	t.Setenv("REMOTE_NODE_ID", "n1")
	t.Setenv("REMOTE_NODE_BOOTSTRAP_KEY", "k1")
	t.Setenv("REMOTE_NODE_DATA_DIR", " /var/lib/goup-node ")

	cfg, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("LoadConfigFromEnv: %v", err)
	}
	if cfg.DataDir != "/var/lib/goup-node" {
		t.Fatalf("DataDir = %q, want trimmed path", cfg.DataDir)
	}
}

func TestConfigDataDirDefaultEmpty(t *testing.T) {
	t.Setenv("REMOTE_NODE_CONTROL_PLANE_URL", "https://example.com")
	t.Setenv("REMOTE_NODE_ID", "n1")
	t.Setenv("REMOTE_NODE_BOOTSTRAP_KEY", "k1")

	cfg, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("LoadConfigFromEnv: %v", err)
	}
	if cfg.DataDir != "" {
		t.Fatalf("DataDir = %q, want empty default", cfg.DataDir)
	}
}

func TestSpoolDisabledWithoutDataDir(t *testing.T) {
	agent := newTestAgent(t, "")
	if agent.results.spool != nil {
		t.Fatal("spool must be nil without REMOTE_NODE_DATA_DIR")
	}
	// Byte-identical behavior: push/reportSent must not touch any file.
	agent.results.push(mkResult(1))
	agent.results.reportSent()
	if got := agent.results.len(); got != 1 {
		t.Fatalf("queue len = %d, want 1", got)
	}
}

func TestSpoolRestoresPendingResultsOnStart(t *testing.T) {
	dataDir := t.TempDir()
	first := reportResult{MonitorID: 1, CheckedAt: "2026-01-02T03:04:05Z", Status: "up", LatencyMS: 5, Message: "ok"}
	second := reportResult{MonitorID: 2, CheckedAt: "2026-01-02T03:04:06Z", Status: "down", LatencyMS: 15, Message: "no"}
	writeSpoolLines(t, dataDir, "{not json", spoolLine(t, first), spoolLine(t, second), "")

	agent, logs := newSpoolAgent(t, "", dataDir)
	if got := agent.results.len(); got != 2 {
		t.Fatalf("restored = %d, want 2", got)
	}
	restored := agent.results.take(2)
	if restored[0].MonitorID != 1 || restored[1].MonitorID != 2 {
		t.Fatalf("restored order = %+v, want oldest first", restored)
	}
	if !strings.Contains(logs.String(), "restored pending results") {
		t.Fatalf("restore not logged: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "skipping invalid line") {
		t.Fatalf("invalid line not logged: %s", logs.String())
	}
}

func TestSpoolLoadDropsOverflowOldestFirst(t *testing.T) {
	dataDir := t.TempDir()
	var lines []string
	for i := 1; i <= reportQueueCapacity+5; i++ {
		lines = append(lines, spoolLine(t, reportResult{MonitorID: int64(i), Status: "up", CheckedAt: "2026-01-02T03:04:05Z"}))
	}
	writeSpoolLines(t, dataDir, lines...)

	agent, logs := newSpoolAgent(t, "", dataDir)
	if got := agent.results.len(); got != reportQueueCapacity {
		t.Fatalf("restored = %d, want %d", got, reportQueueCapacity)
	}
	all := agent.results.take(reportQueueCapacity)
	if all[0].MonitorID != 6 {
		t.Fatalf("oldest surviving = %d, want 6", all[0].MonitorID)
	}
	if all[len(all)-1].MonitorID != reportQueueCapacity+5 {
		t.Fatalf("newest = %d", all[len(all)-1].MonitorID)
	}
	if !strings.Contains(logs.String(), "dropping oldest") {
		t.Fatalf("overflow warning missing: %s", logs.String())
	}
}

func TestSpoolPersistsEnqueueAndPrunesAfter2xx(t *testing.T) {
	dataDir := t.TempDir()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload reportRequest
		_ = json.NewDecoder(r.Body).Decode(&payload)
		_ = json.NewEncoder(w).Encode(reportResponse{OK: true, Accepted: len(payload.Results), Received: len(payload.Results)})
	}))
	defer server.Close()

	agent, _ := newSpoolAgent(t, server.URL, dataDir)
	agent.setToken("token")

	// Enqueue: each result is appended to the spool file.
	agent.results.push(mkResult(1))
	agent.results.push(mkResult(2))
	data, err := os.ReadFile(spoolPath(dataDir))
	if err != nil {
		t.Fatalf("read spool: %v", err)
	}
	if got := len(strings.Split(strings.TrimSpace(string(data)), "\n")); got != 2 {
		t.Fatalf("spool lines after enqueue = %d, want 2\n%s", got, data)
	}

	// Flush: the accepted batch is pruned from the spool.
	agent.flushReports(context.Background())
	if got := agent.results.len(); got != 0 {
		t.Fatalf("queue after flush = %d, want 0", got)
	}
	data, err = os.ReadFile(spoolPath(dataDir))
	if err != nil {
		t.Fatalf("read spool: %v", err)
	}
	if trimmed := strings.TrimSpace(string(data)); trimmed != "" {
		t.Fatalf("spool after accepted batch = %q, want empty", trimmed)
	}

	// Failed flush keeps the entries on disk (they are still pending).
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer second.Close()
	agent.cfg.ControlPlaneURL = second.URL
	agent.results.push(mkResult(3))
	agent.flushReports(context.Background())
	data, _ = os.ReadFile(spoolPath(dataDir))
	if !strings.Contains(string(data), `"monitor_id":3`) {
		t.Fatalf("failed flush must keep the entry on disk:\n%s", data)
	}
	if got := agent.results.len(); got != 1 {
		t.Fatalf("queue after failed flush = %d, want 1", got)
	}
}

func TestSpoolRestartsWithPendingResults(t *testing.T) {
	dataDir := t.TempDir()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "control plane away", http.StatusServiceUnavailable)
	}))
	defer server.Close()

	crashed, _ := newSpoolAgent(t, server.URL, dataDir)
	crashed.setToken("token")
	crashed.results.push(mkResult(11))
	crashed.results.push(mkResult(12))
	// Simulated crash: no flush, no graceful shutdown.

	restarted, _ := newSpoolAgent(t, server.URL, dataDir)
	if got := restarted.results.len(); got != 2 {
		t.Fatalf("restored = %d, want 2", got)
	}
	restored := restarted.results.take(2)
	if restored[0].MonitorID != 11 || restored[1].MonitorID != 12 {
		t.Fatalf("restored = %+v", restored)
	}
}

func TestSpoolIOErrorDegradesToMemoryOnly(t *testing.T) {
	dataDir := t.TempDir()
	// The spool path is occupied by a directory: every file I/O fails.
	if err := os.MkdirAll(spoolPath(dataDir), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	agent, logs := newSpoolAgent(t, "", dataDir)
	if agent.results.spool == nil {
		t.Fatal("spool must be attached even when its file is unusable")
	}
	if got := agent.results.len(); got != 0 {
		t.Fatalf("queue = %d, want 0 after failed load", got)
	}

	// Enqueue still works in memory; the spool degrades with one warning.
	agent.results.push(mkResult(1))
	if got := agent.results.len(); got != 1 {
		t.Fatalf("in-memory queue broken after spool error: %d", got)
	}
	if !strings.Contains(logs.String(), "spool disabled") {
		t.Fatalf("degradation not logged: %s", logs.String())
	}
	if agent.results.spool.failed != true {
		t.Fatal("spool must be marked failed")
	}

	// The agent keeps reporting from memory: no crash, no further attempts.
	logs.Reset()
	agent.results.push(mkResult(2))
	agent.results.reportSent()
	if got := agent.results.len(); got != 2 {
		t.Fatalf("queue = %d, want 2", got)
	}
	if logs.String() != "" {
		t.Fatalf("degraded spool must stay silent, got: %s", logs.String())
	}
}
