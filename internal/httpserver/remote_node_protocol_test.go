package httpserver

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Request bodies exactly as the v0.8.0 agent marshals them
// (git show v0.8.0:internal/remotenode/agent_types.go and agent.go). They are
// literals on purpose: do not build them from the current structs, and do not
// change them to make a test pass. Only ids, key and time are filled in.
const (
	v080BootstrapBody = `{"node_id":"%s","bootstrap_key":"%s"}`
	v080PollBody      = `{"agent_version":"v0.8.0"}`
	v080ReportBody    = `{"results":[{"monitor_id":%d,"checked_at":"%s","status":"up","latency_ms":42,"message":"HTTP 200","http_status_code":200,"tls_valid":true,"tls_not_after":"2030-01-02T03:04:05Z","tls_days_remaining":90}]}`
)

// postNode sends a request through the full route and middleware chain. An
// empty protocol sends no protocol header, like a v0.8.0 agent.
func postNode(t *testing.T, h http.Handler, path, token, protocol, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if protocol != "" {
		req.Header.Set("X-GoUp-Node-Protocol", protocol)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestRemoteNodeAcceptsCompatibleAgents(t *testing.T) {
	// A field unknown to this server, at the top level and inside a result.
	extra := func(body string) string {
		return strings.ReplaceAll(body, `{"`, `{"added_later":{"x":[1]},"`)
	}
	same := func(body string) string { return body }
	for _, tc := range []struct {
		name     string
		protocol string
		body     func(string) string
	}{
		{"v0.8.0 agent without header", "", same},
		{"current protocol", "1", same},
		{"additional fields", "1", extra},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newRemoteNodeAPITestEnv(t)
			monitorID := env.createMonitor(t, "assigned", env.node.NodeID, nil)
			h, err := env.s.routes()
			if err != nil {
				t.Fatalf("routes: %v", err)
			}

			var boot struct {
				AccessToken string `json:"access_token"`
			}
			code, body := postNode(t, h, "/node/bootstrap", "", tc.protocol, tc.body(fmt.Sprintf(v080BootstrapBody, env.node.NodeID, env.bootstrapKey)))
			if err := json.Unmarshal([]byte(body), &boot); code != http.StatusOK || err != nil || boot.AccessToken == "" {
				t.Fatalf("bootstrap: status=%d body=%s", code, body)
			}

			var poll struct {
				AccessToken string `json:"access_token"`
				Monitors    []struct {
					ID int64 `json:"id"`
				} `json:"assigned_monitors"`
			}
			code, body = postNode(t, h, "/node/poll", boot.AccessToken, tc.protocol, tc.body(v080PollBody))
			if err := json.Unmarshal([]byte(body), &poll); code != http.StatusOK || err != nil || len(poll.Monitors) != 1 || poll.Monitors[0].ID != monitorID {
				t.Fatalf("poll: status=%d body=%s", code, body)
			}

			var report struct {
				Accepted int `json:"accepted"`
			}
			checkedAt := time.Now().UTC().Format(time.RFC3339)
			code, body = postNode(t, h, "/node/report", poll.AccessToken, tc.protocol, tc.body(fmt.Sprintf(v080ReportBody, monitorID, checkedAt)))
			if err := json.Unmarshal([]byte(body), &report); code != http.StatusOK || err != nil || report.Accepted != 1 {
				t.Fatalf("report: status=%d body=%s", code, body)
			}
		})
	}
}

func TestRemoteNodeRefusesUnsupportedProtocol(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	h, err := env.s.routes()
	if err != nil {
		t.Fatalf("routes: %v", err)
	}
	for path, body := range map[string]string{
		"/node/bootstrap": fmt.Sprintf(v080BootstrapBody, env.node.NodeID, env.bootstrapKey),
		"/node/poll":      v080PollBody,
		"/node/report":    `{"results":[]}`,
	} {
		code, got := postNode(t, h, path, env.token, "2", body)
		if code != http.StatusBadRequest || !strings.Contains(got, "update the GoUp server first") {
			t.Errorf("%s protocol 2: status=%d body=%q", path, code, got)
		}
		for _, invalid := range []string{"0", "-1", "abc"} {
			if code, got := postNode(t, h, path, env.token, invalid, body); code != http.StatusBadRequest {
				t.Errorf("%s protocol %q: status=%d body=%q", path, invalid, code, got)
			}
		}
	}
}
