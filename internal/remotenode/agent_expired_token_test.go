package remotenode

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// After an outage of the control plane the access token has expired. The control
// plane locks a token out after a few refused requests, so the agent must get a
// new one at once instead of sending the old one again.
func TestExpiredTokenOnReportIsReplacedAtOnce(t *testing.T) {
	var mu sync.Mutex
	valid, refused, polls := "", 0, 0
	delivered := make(chan int, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/node/bootstrap" {
			valid = "token-" + time.Now().Format(time.RFC3339Nano)
			_ = json.NewEncoder(w).Encode(bootstrapResponse{OK: true, AccessToken: valid, PollIntervalSeconds: 60})
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+valid {
			refused++
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/node/poll" {
			polls++
			_ = json.NewEncoder(w).Encode(pollResponse{OK: true, PollIntervalSeconds: 60})
			if polls == 1 {
				valid = "expired"
			}
			return
		}
		var payload reportRequest
		_ = json.NewDecoder(r.Body).Decode(&payload)
		_ = json.NewEncoder(w).Encode(reportResponse{OK: true, Accepted: len(payload.Results), Received: len(payload.Results)})
		delivered <- len(payload.Results)
	}))
	defer server.Close()

	agent := newTestAgent(t, server.URL)
	agent.results.push(mkResult(1))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- agent.Run(ctx) }()
	select {
	case got := <-delivered:
		if got != 1 {
			t.Errorf("delivered %d results, want 1", got)
		}
	case <-time.After(10 * time.Second):
		t.Error("the result was not delivered with a new token")
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if refused != 1 {
		t.Errorf("the expired token was sent %d times, want 1", refused)
	}
}
