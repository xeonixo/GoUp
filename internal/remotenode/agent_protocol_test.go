package remotenode

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Servers up to v0.8.0 reject unknown body fields, so the protocol version
// travels in a header and the bodies stay what those servers accept.
func TestAgentSendsProtocolHeaderAndV080Bodies(t *testing.T) {
	bodies := map[string]string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-GoUp-Node-Protocol"); got != "1" {
			t.Errorf("%s protocol header = %q, want 1", r.URL.Path, got)
		}
		body, _ := io.ReadAll(r.Body)
		bodies[r.URL.Path] = string(body)
		// Unknown response fields must not break the agent either.
		_, _ = io.WriteString(w, `{"ok":true,"access_token":"t","added_later":1,"accepted":1,"received":1,"assigned_monitors":[{"id":1,"kind":"https","added_later":{"x":1}}]}`)
	}))
	defer server.Close()

	agent := newTestAgent(t, server.URL)
	agent.cfg.NodeID, agent.cfg.BootstrapKey = "rn_1", "key"
	if err := agent.bootstrapOnce(context.Background()); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if assigned, _, err := agent.poll(context.Background()); err != nil || len(assigned) != 1 {
		t.Fatalf("poll: %v %+v", err, assigned)
	}
	if err := agent.report(context.Background(), []reportResult{{MonitorID: 1, CheckedAt: "2026-01-02T03:04:05Z", Status: "up", LatencyMS: 42, Message: "ok"}}); err != nil {
		t.Fatalf("report: %v", err)
	}
	for path, want := range map[string]string{
		"/node/bootstrap": `{"node_id":"rn_1","bootstrap_key":"key"}`,
		"/node/poll":      `{"agent_version":"dev"}`,
		"/node/report":    `{"results":[{"monitor_id":1,"checked_at":"2026-01-02T03:04:05Z","status":"up","latency_ms":42,"message":"ok"}]}`,
	} {
		if bodies[path] != want {
			t.Errorf("%s body = %s, want %s", path, bodies[path], want)
		}
	}
}

// A server that is too old must be visible in the log, retried with backoff
// and not be mistaken for a deleted node.
func TestAgentLogsProtocolRefusalAndStopsRetrying(t *testing.T) {
	old := bootstrapRetryBaseDelay
	bootstrapRetryBaseDelay = time.Millisecond
	t.Cleanup(func() { bootstrapRetryBaseDelay = old })
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		http.Error(w, "update the GoUp server first", http.StatusBadRequest)
	}))
	defer server.Close()

	agent, logs := newLoggingAgent(t, server.URL)
	err := agent.bootstrapWithRetry(context.Background(), bootstrapMaxAttempts)
	if err == nil || errors.Is(err, errTerminalAuth) || calls != bootstrapMaxAttempts {
		t.Fatalf("err = %v, calls = %d", err, calls)
	}
	if !strings.Contains(logs.String(), "update the GoUp server first") {
		t.Fatalf("refusal reason not logged: %s", logs.String())
	}
}
