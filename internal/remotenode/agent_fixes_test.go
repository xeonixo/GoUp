package remotenode

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"goup/internal/monitor"
)

// stubChecker implements monitor.Checker with a scripted function.
type stubChecker struct {
	calls atomic.Int64
	fn    func(call int64, ctx context.Context, mon monitor.Monitor) monitor.Result
}

func (c *stubChecker) Check(ctx context.Context, mon monitor.Monitor) monitor.Result {
	return c.fn(c.calls.Add(1), ctx, mon)
}

func upResult(mon monitor.Monitor) monitor.Result {
	return monitor.Result{MonitorID: mon.ID, Status: monitor.StatusUp, Message: "ok"}
}

func newTestAgent(t *testing.T, serverURL string) *Agent {
	t.Helper()
	agent, err := New(Config{ControlPlaneURL: serverURL}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return agent
}

func newLoggingAgent(t *testing.T, serverURL string) (*Agent, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	agent, err := New(Config{ControlPlaneURL: serverURL}, slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return agent, &buf
}

// --- Fix 1: data race on accessToken ---

func TestTokenAccessRaceSafe(t *testing.T) {
	agent := newTestAgent(t, "")
	agent.setToken("initial")

	var wg sync.WaitGroup
	for writer := 0; writer < 4; writer++ {
		wg.Add(1)
		go func(writer int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				agent.setToken(fmt.Sprintf("writer-%d-call-%d", writer, i))
			}
		}(writer)
	}
	for reader := 0; reader < 4; reader++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				if token := agent.token(); token == "" {
					t.Error("token must never be observed as empty during concurrent writes")
					return
				}
			}
		}()
	}
	wg.Wait()
}

// --- Fix 2 + 3: panic protection and hang guard ---

func TestRunCheckerGuardedPanicReturnsDown(t *testing.T) {
	agent := newTestAgent(t, "")
	checker := &stubChecker{fn: func(_ int64, _ context.Context, _ monitor.Monitor) monitor.Result {
		panic("checker exploded")
	}}

	result := agent.runCheckerGuarded(context.Background(), checker, monitor.Monitor{ID: 7, Kind: monitor.KindTCP}, time.Second)

	if result.Status != monitor.StatusDown {
		t.Fatalf("status = %q, want down", result.Status)
	}
	if result.Message != "monitor check failed unexpectedly" {
		t.Fatalf("message = %q", result.Message)
	}
}

func TestRunCheckerGuardedHangTimeout(t *testing.T) {
	agent := newTestAgent(t, "")
	block := make(chan struct{})
	checker := &stubChecker{fn: func(int64, context.Context, monitor.Monitor) monitor.Result {
		<-block // ignores ctx forever
		return upResult(monitor.Monitor{})
	}}
	defer close(block)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	result := agent.runCheckerGuarded(ctx, checker, monitor.Monitor{ID: 9, Kind: monitor.KindTCP}, 52*time.Millisecond)

	if result.Status != monitor.StatusDown {
		t.Fatalf("status = %q, want down", result.Status)
	}
	if !strings.Contains(result.Message, "timed out") {
		t.Fatalf("message = %q, want timeout message", result.Message)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("hang guard did not fire: %s", elapsed)
	}
}

func TestRunCheckerGuardedPassesResultThrough(t *testing.T) {
	agent := newTestAgent(t, "")
	checker := &stubChecker{fn: func(_ int64, _ context.Context, mon monitor.Monitor) monitor.Result {
		return monitor.Result{MonitorID: mon.ID, Status: monitor.StatusUp, Message: "fine"}
	}}

	result := agent.runCheckerGuarded(context.Background(), checker, monitor.Monitor{ID: 3, Kind: monitor.KindHTTPS}, time.Second)

	if result.Status != monitor.StatusUp || result.Message != "fine" {
		t.Fatalf("result = %+v", result)
	}
}

// --- Fix 5: batching, chunking and pending buffer ---

func mkResult(id int64) reportResult {
	return reportResult{MonitorID: id, Status: string(monitor.StatusUp), CheckedAt: time.Now().UTC().Format(time.RFC3339)}
}

func TestReportQueueFIFOAndOverflowDropsOldest(t *testing.T) {
	q := &reportQueue{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}

	for i := 1; i <= reportQueueCapacity+20; i++ {
		q.push(mkResult(int64(i)))
	}
	if got := q.len(); got != reportQueueCapacity {
		t.Fatalf("len = %d, want %d", got, reportQueueCapacity)
	}
	batch := q.take(reportBatchMaxResults)
	if len(batch) != reportQueueCapacity {
		t.Fatalf("batch len = %d, want %d", len(batch), reportQueueCapacity)
	}
	if batch[0].MonitorID != 21 {
		t.Fatalf("oldest surviving item = %d, want 21 (first 20 dropped)", batch[0].MonitorID)
	}
	if batch[len(batch)-1].MonitorID != reportQueueCapacity+20 {
		t.Fatalf("newest item = %d, want %d", batch[len(batch)-1].MonitorID, reportQueueCapacity+20)
	}
	if q.len() != 0 {
		t.Fatalf("queue not empty after take")
	}
}

func TestReportQueuePushFrontPreservesOrder(t *testing.T) {
	q := &reportQueue{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	q.push(mkResult(1), mkResult(2))
	q.push(mkResult(3))

	q.pushFront(mkResult(99))
	batch := q.take(4)
	if len(batch) != 4 || batch[0].MonitorID != 99 || batch[3].MonitorID != 3 {
		t.Fatalf("pushFront broke FIFO order: %v", batch)
	}
}

func TestFlushReportsChunksBatches(t *testing.T) {
	var mu sync.Mutex
	var requestSizes []int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload reportRequest
		_ = json.NewDecoder(r.Body).Decode(&payload)
		mu.Lock()
		requestSizes = append(requestSizes, len(payload.Results))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reportResponse{OK: true, Accepted: len(payload.Results), Received: len(payload.Results)})
	}))
	defer server.Close()

	agent := newTestAgent(t, server.URL)
	agent.setToken("token")
	// White-box: bypass push() so more results than the queue capacity are queued.
	for i := 0; i < 250; i++ {
		agent.results.items = append(agent.results.items, mkResult(int64(i)))
	}

	agent.flushReports(context.Background())

	mu.Lock()
	defer mu.Unlock()
	if len(requestSizes) != 3 {
		t.Fatalf("requests = %d, want 3", len(requestSizes))
	}
	if requestSizes[0] != 100 || requestSizes[1] != 100 || requestSizes[2] != 50 {
		t.Fatalf("chunk sizes = %v, want [100 100 50]", requestSizes)
	}
}

func TestFlushReportsFailureKeepsPendingAndRetries(t *testing.T) {
	var mu sync.Mutex
	fail := true
	var received int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if fail {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		var payload reportRequest
		_ = json.NewDecoder(r.Body).Decode(&payload)
		received += len(payload.Results)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reportResponse{OK: true, Accepted: len(payload.Results)})
	}))
	defer server.Close()

	agent := newTestAgent(t, server.URL)
	agent.setToken("token")
	for i := 1; i <= 3; i++ {
		agent.results.push(mkResult(int64(i)))
	}

	agent.flushReports(context.Background())
	if got := agent.results.len(); got != 3 {
		t.Fatalf("pending after failed flush = %d, want 3", got)
	}

	mu.Lock()
	fail = false
	mu.Unlock()
	agent.flushReports(context.Background())

	mu.Lock()
	defer mu.Unlock()
	if received != 3 {
		t.Fatalf("results received after recovery = %d, want 3", received)
	}
	if got := agent.results.len(); got != 0 {
		t.Fatalf("pending after recovery = %d, want 0", got)
	}
}

// --- Fix 6: report response evaluation ---

func TestReportResponseAllRejectedEscalatesAndResets(t *testing.T) {
	agent, logs := newLoggingAgent(t, "")

	for cycle := 1; cycle <= allRejectedErrorCycles; cycle++ {
		agent.evaluateReportResponse(reportResponse{OK: true, Accepted: 0, Received: 2}, 2)
	}
	if !strings.Contains(logs.String(), "level=ERROR") {
		t.Fatalf("expected error log after %d fully rejected cycles, got:\n%s", allRejectedErrorCycles, logs.String())
	}
	if agent.allRejectedCycles != allRejectedErrorCycles {
		t.Fatalf("cycles = %d, want %d", agent.allRejectedCycles, allRejectedErrorCycles)
	}

	agent.evaluateReportResponse(reportResponse{OK: true, Accepted: 2, Received: 2}, 2)
	if agent.allRejectedCycles != 0 {
		t.Fatalf("cycles after success = %d, want 0", agent.allRejectedCycles)
	}

	// Old server (accepted only, no received field) must not trip the warning path.
	agent.evaluateReportResponse(reportResponse{OK: true, Accepted: 2}, 2)
	if agent.allRejectedCycles != 0 {
		t.Fatalf("old-server response must not count as rejected cycle")
	}
}

func TestReportResponseRejectedReasonsRateLimited(t *testing.T) {
	agent, logs := newLoggingAgent(t, "")
	rejection := []reportRejection{{MonitorID: 5, Reason: "monitor disabled"}}

	agent.logRejected(rejection)
	first := strings.Count(logs.String(), "report result rejected")
	agent.logRejected(rejection)
	second := strings.Count(logs.String(), "report result rejected")

	if first != 1 || second != 1 {
		t.Fatalf("rejected logs not rate-limited: first=%d second=%d\n%s", first, second, logs.String())
	}
}

// --- Fix 7: typed HTTP status error + 401 re-bootstrap path ---

func TestHTTPStatusErrorTypedWithRetryAfter(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "30")
		http.Error(w, "slow down", http.StatusTooManyRequests)
	}))
	defer server.Close()

	agent := newTestAgent(t, server.URL)
	err := agent.postJSON(context.Background(), server.URL+"/node/poll", "", map[string]any{}, &pollResponse{})
	if err == nil {
		t.Fatal("expected error")
	}
	var statusErr *httpStatusError
	if !errors.As(err, &statusErr) {
		t.Fatalf("expected *httpStatusError, got %T: %v", err, err)
	}
	if statusErr.code != http.StatusTooManyRequests {
		t.Fatalf("code = %d", statusErr.code)
	}
	if statusErr.retryAfter != 30*time.Second {
		t.Fatalf("retryAfter = %s", statusErr.retryAfter)
	}
	if err.Error() != "http 429: slow down" {
		t.Fatalf("error string = %q", err.Error())
	}
}

func TestPoll401RebootstrapRetriesOnceWithFreshToken(t *testing.T) {
	var mu sync.Mutex
	pollCalls := 0
	bootstraps := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/node/bootstrap":
			bootstraps++
			_ = json.NewEncoder(w).Encode(bootstrapResponse{OK: true, AccessToken: "fresh-token", PollIntervalSeconds: 20})
		case "/node/poll":
			pollCalls++
			if pollCalls == 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if got := r.Header.Get("Authorization"); got != "Bearer fresh-token" {
				http.Error(w, "wrong token: "+got, http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(pollResponse{
				OK: true, AccessToken: "rotated-token",
				AssignedMonitors: []assignedMonitorSpec{{ID: 1, Kind: "https", IntervalSeconds: 60}},
			})
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer server.Close()

	agent := newTestAgent(t, server.URL)
	agent.setToken("stale-token")

	assigned, _, err := agent.poll(context.Background())
	if err != nil {
		t.Fatalf("poll after re-bootstrap failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if bootstraps != 1 || pollCalls != 2 {
		t.Fatalf("bootstraps = %d, pollCalls = %d; want 1 and 2", bootstraps, pollCalls)
	}
	if len(assigned) != 1 || assigned[0].ID != 1 {
		t.Fatalf("assigned = %+v", assigned)
	}
	if agent.token() != "rotated-token" {
		t.Fatalf("token = %q, want rotated-token", agent.token())
	}
}

func TestPollTerminalAuthWhenBootstrapRejected(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer server.Close()

	agent := newTestAgent(t, server.URL)
	agent.setToken("stale-token")

	_, _, err := agent.poll(context.Background())
	if err == nil {
		t.Fatal("expected error")
	}
	if !errors.Is(err, errTerminalAuth) {
		t.Fatalf("expected terminal auth error, got: %v", err)
	}
}

// --- Fix 8: bootstrap retry instead of crash loop ---

func TestBootstrapRetryTransientThenSuccess(t *testing.T) {
	oldDelay := bootstrapRetryBaseDelay
	bootstrapRetryBaseDelay = time.Millisecond
	t.Cleanup(func() { bootstrapRetryBaseDelay = oldDelay })

	var attempts atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) <= 2 {
			http.Error(w, "try again", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(bootstrapResponse{OK: true, AccessToken: "token", PollIntervalSeconds: 20})
	}))
	defer server.Close()

	agent := newTestAgent(t, server.URL)
	if err := agent.bootstrapWithRetry(context.Background(), 5); err != nil {
		t.Fatalf("bootstrapWithRetry: %v", err)
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("attempts = %d, want 3", got)
	}
	if agent.token() != "token" {
		t.Fatalf("token = %q", agent.token())
	}
}

func TestBootstrapRetryExhaustion(t *testing.T) {
	oldDelay := bootstrapRetryBaseDelay
	bootstrapRetryBaseDelay = time.Millisecond
	t.Cleanup(func() { bootstrapRetryBaseDelay = oldDelay })

	var attempts atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	defer server.Close()

	agent := newTestAgent(t, server.URL)
	err := agent.bootstrapWithRetry(context.Background(), 5)
	if err == nil || !strings.Contains(err.Error(), "after 5 attempts") {
		t.Fatalf("expected exhaustion error, got: %v", err)
	}
	if got := attempts.Load(); got != 5 {
		t.Fatalf("attempts = %d, want 5", got)
	}
}

func TestBootstrap401TerminalWithoutRetry(t *testing.T) {
	var attempts atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer server.Close()

	agent := newTestAgent(t, server.URL)
	err := agent.bootstrapWithRetry(context.Background(), 5)
	if !errors.Is(err, errTerminalAuth) {
		t.Fatalf("expected terminal auth error, got: %v", err)
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("attempts = %d, want 1 (no retry on 401)", got)
	}
}

// --- Fix 9: poll backoff ---

func TestCurrentPollIntervalBackoff(t *testing.T) {
	agent := newTestAgent(t, "")
	agent.pollSeconds = 20

	if got := agent.currentPollInterval(); got != 20*time.Second {
		t.Fatalf("base interval = %s", got)
	}
	agent.pollFailures = 1
	if got := agent.currentPollInterval(); got != 40*time.Second {
		t.Fatalf("1 failure = %s, want 40s", got)
	}
	agent.pollFailures = 2
	if got := agent.currentPollInterval(); got != 80*time.Second {
		t.Fatalf("2 failures = %s, want 80s", got)
	}
	agent.pollFailures = 10
	if got := agent.currentPollInterval(); got != 100*time.Second {
		t.Fatalf("capped interval = %s, want 100s (5x)", got)
	}
	agent.retryAfter = 2 * time.Minute
	if got := agent.currentPollInterval(); got != 2*time.Minute {
		t.Fatalf("retry-after not honored: %s", got)
	}
}

// --- Fix 10: retry fields applied in checks ---

func overrideChecker(t *testing.T, kind monitor.Kind, checker monitor.Checker) {
	t.Helper()
	previous, existed := remoteCheckers[kind]
	remoteCheckers[kind] = checker
	t.Cleanup(func() {
		if existed {
			remoteCheckers[kind] = previous
			return
		}
		delete(remoteCheckers, kind)
	})
}

func TestRunCheckRetryUntilUp(t *testing.T) {
	agent := newTestAgent(t, "")
	checker := &stubChecker{fn: func(call int64, ctx context.Context, mon monitor.Monitor) monitor.Result {
		if call == 1 {
			return monitor.Result{MonitorID: mon.ID, Status: monitor.StatusDown, Message: "down"}
		}
		return upResult(mon)
	}}
	overrideChecker(t, monitor.KindTCP, checker)

	scheduled := time.Now().UTC()
	result, ok := agent.runCheck(context.Background(), assignedMonitorSpec{
		ID: 5, Kind: string(monitor.KindTCP), IntervalSeconds: 60, TimeoutSeconds: 2,
		RetryCount: 2, RetryIntervalSeconds: 1,
	}, scheduled)
	if !ok {
		t.Fatal("expected result")
	}
	if result.Status != string(monitor.StatusUp) {
		t.Fatalf("status = %q, want up after retry", result.Status)
	}
	if checker.calls.Load() != 2 {
		t.Fatalf("check calls = %d, want 2", checker.calls.Load())
	}
	if !strings.Contains(result.CheckedAt, scheduled.Format(time.RFC3339)) {
		t.Fatalf("checked_at = %q, want scheduled time", result.CheckedAt)
	}
}

func TestRunCheckWithoutRetryCountKeepsOldBehavior(t *testing.T) {
	agent := newTestAgent(t, "")
	checker := &stubChecker{fn: func(call int64, ctx context.Context, mon monitor.Monitor) monitor.Result {
		return monitor.Result{MonitorID: mon.ID, Status: monitor.StatusDown, Message: "down"}
	}}
	overrideChecker(t, monitor.KindTCP, checker)

	result, ok := agent.runCheck(context.Background(), assignedMonitorSpec{
		ID: 5, Kind: string(monitor.KindTCP), IntervalSeconds: 60, TimeoutSeconds: 2,
	}, time.Now().UTC())
	if !ok {
		t.Fatal("expected result")
	}
	if result.Status != string(monitor.StatusDown) {
		t.Fatalf("status = %q", result.Status)
	}
	if checker.calls.Load() != 1 {
		t.Fatalf("check calls = %d, want 1 (no retries when field absent)", checker.calls.Load())
	}
}

// --- Fix 16: timeout default aligned with the local runner (60s) ---

func TestRunCheckDefaultTimeoutSixtySeconds(t *testing.T) {
	agent := newTestAgent(t, "")
	var seenTimeout atomic.Int64
	checker := &stubChecker{fn: func(call int64, ctx context.Context, mon monitor.Monitor) monitor.Result {
		seenTimeout.Store(mon.Timeout.Milliseconds())
		return upResult(mon)
	}}
	overrideChecker(t, monitor.KindTCP, checker)

	_, ok := agent.runCheck(context.Background(), assignedMonitorSpec{
		ID: 5, Kind: string(monitor.KindTCP), IntervalSeconds: 60, TimeoutSeconds: 0,
	}, time.Now().UTC())
	if !ok {
		t.Fatal("expected result")
	}
	if got := seenTimeout.Load(); got != 60000 {
		t.Fatalf("default timeout = %dms, want 60000ms", got)
	}
}

// --- Fix 12: unknown kinds warn once ---

func TestUnknownKindWarnedOnce(t *testing.T) {
	agent, logs := newLoggingAgent(t, "")
	item := assignedMonitorSpec{ID: 1, Kind: "carrier-pigeon", IntervalSeconds: 60}

	if _, ok := agent.runCheck(context.Background(), item, time.Now().UTC()); ok {
		t.Fatal("unknown kind must not produce a result")
	}
	if _, ok := agent.runCheck(context.Background(), item, time.Now().UTC()); ok {
		t.Fatal("unknown kind must not produce a result")
	}
	if got := strings.Count(logs.String(), "no checker registered for monitor kind"); got != 1 {
		t.Fatalf("warn count = %d, want 1:\n%s", got, logs.String())
	}
}

// --- Fix 15: config warnings + poll interval clamp ---

func TestConfigInvalidPollSecondsWarns(t *testing.T) {
	t.Setenv("REMOTE_NODE_CONTROL_PLANE_URL", "https://example.com")
	t.Setenv("REMOTE_NODE_ID", "n1")
	t.Setenv("REMOTE_NODE_BOOTSTRAP_KEY", "k1")
	t.Setenv("REMOTE_NODE_POLL_SECONDS", "not-a-number")

	cfg, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("LoadConfigFromEnv: %v", err)
	}
	if len(cfg.Warnings) != 1 || !strings.Contains(cfg.Warnings[0], "REMOTE_NODE_POLL_SECONDS") {
		t.Fatalf("warnings = %v", cfg.Warnings)
	}
	if cfg.InitialPollSeconds != 20 {
		t.Fatalf("InitialPollSeconds = %d, want default 20", cfg.InitialPollSeconds)
	}
}

func TestApplyPollIntervalClampsToMinimum(t *testing.T) {
	agent := newTestAgent(t, "")
	agent.applyPollInterval(2)
	if agent.pollSeconds != minServerPollSeconds {
		t.Fatalf("pollSeconds = %d, want %d", agent.pollSeconds, minServerPollSeconds)
	}
	agent.applyPollInterval(0)
	if agent.pollSeconds != minServerPollSeconds {
		t.Fatalf("pollSeconds = %d, want unchanged", agent.pollSeconds)
	}
	agent.applyPollInterval(42)
	if agent.pollSeconds != 42 {
		t.Fatalf("pollSeconds = %d, want 42", agent.pollSeconds)
	}
}

// --- Fix 18: clock skew detection ---

func TestCheckClockSkew(t *testing.T) {
	agent, logs := newLoggingAgent(t, "")

	agent.checkClockSkew(time.Now().UTC().Add(-30 * time.Minute).Format(time.RFC3339))
	if !agent.clockSkewWarned {
		t.Fatal("expected skew warning for 30m skew")
	}
	if !strings.Contains(logs.String(), "clock skew") {
		t.Fatalf("missing clock skew warning:\n%s", logs.String())
	}
	logs.Reset()
	agent.checkClockSkew(time.Now().UTC().Add(-45 * time.Minute).Format(time.RFC3339))
	if strings.Contains(logs.String(), "clock skew") {
		t.Fatal("skew warning must be logged once")
	}

	skewAgent := newTestAgent(t, "")
	skewAgent.checkClockSkew(time.Now().UTC().Format(time.RFC3339))
	if skewAgent.clockSkewWarned {
		t.Fatal("small skew must not warn")
	}
	skewAgent.checkClockSkew("")
	if skewAgent.clockSkewWarned {
		t.Fatal("missing server_time must be skipped")
	}
	skewAgent.checkClockSkew("not-a-timestamp")
	if skewAgent.clockSkewWarned {
		t.Fatal("unparseable server_time must be skipped")
	}
}

func TestShutdownDropsInterruptedCheckResult(t *testing.T) {
	var received atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload reportRequest
		_ = json.NewDecoder(r.Body).Decode(&payload)
		received.Add(int64(len(payload.Results)))
		_ = json.NewEncoder(w).Encode(reportResponse{OK: true, Accepted: len(payload.Results), Received: len(payload.Results)})
	}))
	defer server.Close()

	agent := newTestAgent(t, server.URL)
	agent.setToken("token")
	started := make(chan struct{})
	overrideChecker(t, monitor.KindTCP, &stubChecker{fn: func(_ int64, ctx context.Context, mon monitor.Monitor) monitor.Result {
		close(started)
		<-ctx.Done()
		return monitor.Result{MonitorID: mon.ID, Status: monitor.StatusDown, Message: "canceled"}
	}})
	item := assignedMonitorSpec{ID: 41, Kind: string(monitor.KindTCP), IntervalSeconds: 60, TimeoutSeconds: 5}
	agent.schedule[item.ID] = &remoteScheduleState{interval: time.Minute, nextDue: time.Now()}

	ctx, cancel := context.WithCancel(context.Background())
	agent.dispatchCheck(ctx, item)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("checker did not start")
	}
	cancel()
	agent.drainAndFlush(ctx)

	if got := received.Load(); got != 0 {
		t.Fatalf("final flush delivered %d interrupted results, want 0", got)
	}
	if got := agent.results.len(); got != 0 {
		t.Fatalf("pending results = %d, want 0", got)
	}
}

func TestShutdownDropsUnfinishedRetrySeries(t *testing.T) {
	agent := newTestAgent(t, "")
	firstCall := make(chan struct{})
	overrideChecker(t, monitor.KindTCP, &stubChecker{fn: func(call int64, _ context.Context, mon monitor.Monitor) monitor.Result {
		if call == 1 {
			close(firstCall)
			return monitor.Result{MonitorID: mon.ID, Status: monitor.StatusDown, Message: "down"}
		}
		return upResult(mon)
	}})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool, 1)
	go func() {
		_, ok := agent.runCheck(ctx, assignedMonitorSpec{
			ID: 42, Kind: string(monitor.KindTCP), IntervalSeconds: 60, TimeoutSeconds: 5,
			RetryCount: 1, RetryIntervalSeconds: 1,
		}, time.Now().UTC())
		done <- ok
	}()
	select {
	case <-firstCall:
	case <-time.After(time.Second):
		t.Fatal("checker did not start")
	}
	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case ok := <-done:
		if ok {
			t.Fatal("canceled retry series produced a result")
		}
	case <-time.After(time.Second):
		t.Fatal("canceled retry series did not stop")
	}
}

// --- Fix 4: graceful shutdown drains workers and flushes without cancel ---

func TestDrainAndFlushReportsInFlightResults(t *testing.T) {
	var mu sync.Mutex
	received := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload reportRequest
		_ = json.NewDecoder(r.Body).Decode(&payload)
		mu.Lock()
		received += len(payload.Results)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(reportResponse{OK: true, Accepted: len(payload.Results), Received: len(payload.Results)})
	}))
	defer server.Close()

	agent := newTestAgent(t, server.URL)
	agent.setToken("token")

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // shutdown signal already received

	agent.workerWg.Add(1)
	go func() {
		defer agent.workerWg.Done()
		time.Sleep(50 * time.Millisecond) // simulate an in-flight check
		agent.results.push(mkResult(42))
	}()

	agent.drainAndFlush(ctx)

	mu.Lock()
	defer mu.Unlock()
	if received != 1 {
		t.Fatalf("final flush received = %d, want 1 (must survive cancelled ctx)", received)
	}
}

func TestDrainTimeoutFlushesAnyway(t *testing.T) {
	oldTimeout := shutdownDrainTimeout
	shutdownDrainTimeout = 50 * time.Millisecond
	t.Cleanup(func() { shutdownDrainTimeout = oldTimeout })

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload reportRequest
		_ = json.NewDecoder(r.Body).Decode(&payload)
		_ = json.NewEncoder(w).Encode(reportResponse{OK: true, Accepted: len(payload.Results)})
	}))
	defer server.Close()

	agent := newTestAgent(t, server.URL)
	agent.setToken("token")
	agent.results.push(mkResult(1))

	// A worker that never finishes must not block the final flush.
	block := make(chan struct{})
	defer close(block)
	agent.workerWg.Add(1)
	go func() {
		defer agent.workerWg.Done()
		<-block
	}()

	started := time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	agent.drainAndFlush(ctx)
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("drain exceeded bound: %s", elapsed)
	}
	if got := agent.results.len(); got != 0 {
		t.Fatalf("pending = %d, want flushed", got)
	}
}

func TestRunCheckCarriesCheckSettingsHash(t *testing.T) {
	for _, retries := range []int{0, 1} {
		t.Run(fmt.Sprintf("retries_%d", retries), func(t *testing.T) {
			agent := newTestAgent(t, "")
			checker := &stubChecker{fn: func(_ int64, _ context.Context, mon monitor.Monitor) monitor.Result {
				return monitor.Result{MonitorID: mon.ID, Status: monitor.StatusDown}
			}}
			overrideChecker(t, monitor.KindTCP, checker)
			result, ok := agent.runCheck(context.Background(), assignedMonitorSpec{
				ID: 5, Kind: string(monitor.KindTCP), IntervalSeconds: 60, TimeoutSeconds: 2,
				RetryCount: retries, CheckHash: "old-check-hash",
			}, time.Now().UTC())
			if !ok {
				t.Fatal("expected result")
			}
			if result.CheckHash != "old-check-hash" {
				t.Fatalf("check hash = %q, want old-check-hash", result.CheckHash)
			}
		})
	}
}

// --- helpers ---

func TestParseRetryAfter(t *testing.T) {
	if got := parseRetryAfter(""); got != 0 {
		t.Fatalf("empty = %s", got)
	}
	if got := parseRetryAfter("25"); got != 25*time.Second {
		t.Fatalf("seconds = %s", got)
	}
	if got := parseRetryAfter("-5"); got != 0 {
		t.Fatalf("negative = %s", got)
	}
	past := time.Now().UTC().Add(-time.Minute).Format(http.TimeFormat)
	if got := parseRetryAfter(past); got != 0 {
		t.Fatalf("past date = %s", got)
	}
}
