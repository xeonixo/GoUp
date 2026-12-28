package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"goup/internal/config"
	"goup/internal/monitor"
	"goup/internal/notify"
	store "goup/internal/store/sqlite"
)

type remoteNodeAPITestEnv struct {
	cp           *store.ControlPlaneStore
	appStore     *store.Store
	tenantStores *store.TenantStoreManager
	s            *Server
	tenantID     int64
	node         store.RemoteNode
	bootstrapKey string
	token        string
}

func newRemoteNodeAPITestEnv(t *testing.T) *remoteNodeAPITestEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	cp, err := store.OpenControlPlane(ctx, filepath.Join(dir, "controlplane.db"))
	if err != nil {
		t.Fatalf("open control plane: %v", err)
	}
	t.Cleanup(func() { _ = cp.Close() })
	tenant, err := cp.CreateTenant(ctx, "acme", "Acme", filepath.Join(dir, "acme.db"))
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	appStore, err := store.Open(ctx, filepath.Join(dir, "acme.db"))
	if err != nil {
		t.Fatalf("open tenant store: %v", err)
	}
	t.Cleanup(func() { _ = appStore.Close() })
	node, bootstrapKey, err := cp.CreateRemoteNode(ctx, tenant.ID, "edge-1", 120)
	if err != nil {
		t.Fatalf("create remote node: %v", err)
	}
	token, _, err := cp.IssueRemoteNodeAccessToken(ctx, node.ID, remoteNodeAccessTokenTTL)
	if err != nil {
		t.Fatalf("issue access token: %v", err)
	}
	tenantStores := store.NewTenantStoreManager(cp, tenant, appStore)
	s := &Server{
		logger:              slog.New(slog.NewTextHandler(io.Discard, nil)),
		cfg:                 config.Config{BaseURL: "http://127.0.0.1:8080"},
		controlStore:        cp,
		tenantStores:        tenantStores,
		bootstrapAttempts:   make(map[string]localLoginAttempt),
		localLoginAttempts:  make(map[string]localLoginAttempt),
		adminAccessAttempts: make(map[string]localLoginAttempt),
	}
	return &remoteNodeAPITestEnv{
		cp:           cp,
		appStore:     appStore,
		tenantStores: tenantStores,
		s:            s,
		tenantID:     tenant.ID,
		node:         node,
		bootstrapKey: bootstrapKey,
		token:        token,
	}
}

func (e *remoteNodeAPITestEnv) createMonitor(t *testing.T, name, executorRef string, mutate func(*store.CreateMonitorParams)) int64 {
	t.Helper()
	ctx := context.Background()
	params := store.CreateMonitorParams{
		Name:         name,
		ExecutorKind: "remote",
		ExecutorRef:  executorRef,
		Kind:         monitor.KindHTTPS,
		Target:       "https://example.com",
		Interval:     time.Minute,
		Timeout:      5 * time.Second,
		Enabled:      true,
		TLSMode:      monitor.TLSModeTLS,
	}
	if mutate != nil {
		mutate(&params)
	}
	monitorID, err := e.appStore.CreateMonitor(ctx, params)
	if err != nil {
		t.Fatalf("create monitor: %v", err)
	}
	return monitorID
}

func (e *remoteNodeAPITestEnv) postReport(t *testing.T, token string, results []remoteNodeResultPayload) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	payload := remoteNodeReportRequest{Results: results}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/node/report", bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.s.handleRemoteNodeReport(rec, req)
	decoded := map[string]any{}
	if rec.Body.Len() > 0 {
		_ = json.Unmarshal(rec.Body.Bytes(), &decoded)
	}
	return rec, decoded
}

type remoteReportNotifierSpy struct {
	mu    sync.Mutex
	calls int
}

func (s *remoteReportNotifierSpy) Enabled() bool     { return true }
func (s *remoteReportNotifierSpy) EndpointID() int64 { return 7 }
func (s *remoteReportNotifierSpy) EventType() string { return "status_transition" }
func (s *remoteReportNotifierSpy) Notify(context.Context, monitor.Transition) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	return nil
}
func (s *remoteReportNotifierSpy) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func resultPayload(monitorID int64, checkedAt time.Time, status monitor.Status) remoteNodeResultPayload {
	return remoteNodeResultPayload{
		MonitorID: monitorID,
		CheckedAt: checkedAt.UTC().Format(time.RFC3339),
		Status:    string(status),
		LatencyMS: 42,
		Message:   "ok",
	}
}

// Authentication must run before the JSON body is parsed, so an unauthenticated
// client cannot make the server decode 512 KiB per request.
func TestRemoteNodeReportAuthPrecedesBodyParsing(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	huge := `{"padding":"` + strings.Repeat("x", 600*1024) + `"}`

	req := httptest.NewRequest(http.MethodPost, "/node/report", strings.NewReader(huge))
	rec := httptest.NewRecorder()
	env.s.handleRemoteNodeReport(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated oversized body: status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}

	// With a valid token the body limit still applies.
	req = httptest.NewRequest(http.MethodPost, "/node/report", strings.NewReader(huge))
	req.Header.Set("Authorization", "Bearer "+env.token)
	rec = httptest.NewRecorder()
	env.s.handleRemoteNodeReport(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("authenticated oversized body: status = %d, want %d", rec.Code, http.StatusRequestEntityTooLarge)
	}
}

func TestRemoteNodeReportRejectedResponseAndReasons(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	ctx := context.Background()
	now := time.Now().UTC()

	assignedID := env.createMonitor(t, "assigned", env.node.NodeID, nil)
	localID := env.createMonitor(t, "local", "", func(p *store.CreateMonitorParams) {
		p.ExecutorKind = "local"
		p.ExecutorRef = ""
	})

	results := []remoteNodeResultPayload{
		resultPayload(assignedID, now.Add(-10*time.Second), monitor.StatusUp),
		resultPayload(localID, now.Add(-10*time.Second), monitor.StatusUp),                              // not assigned to this node
		resultPayload(99999999, now.Add(-10*time.Second), monitor.StatusUp),                             // does not exist
		{MonitorID: assignedID, CheckedAt: now.Format(time.RFC3339), Status: "bogus", LatencyMS: 1},     // invalid
		resultPayload(assignedID, now.Add(remoteNodeReportMaxFutureSkew+time.Minute), monitor.StatusUp), // outside window
	}
	rec, decoded := env.postReport(t, env.token, results)
	if rec.Code != http.StatusOK {
		t.Fatalf("report status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	if decoded["ok"] != true || decoded["accepted"].(float64) != 1 || decoded["received"].(float64) != 5 {
		t.Fatalf("unexpected summary: %#v", decoded)
	}
	rejectedRaw, ok := decoded["rejected"].([]any)
	if !ok || len(rejectedRaw) != 4 {
		t.Fatalf("expected 4 rejections, got %#v", decoded["rejected"])
	}
	type rejection struct {
		monitorID int64
		reason    string
	}
	got := make([]rejection, 0, len(rejectedRaw))
	for _, item := range rejectedRaw {
		entry := item.(map[string]any)
		got = append(got, rejection{
			monitorID: int64(entry["monitor_id"].(float64)),
			reason:    entry["reason"].(string),
		})
	}
	sort.Slice(got, func(i, j int) bool {
		if got[i].monitorID != got[j].monitorID {
			return got[i].monitorID < got[j].monitorID
		}
		return got[i].reason < got[j].reason
	})
	want := []rejection{
		{monitorID: 1, reason: remoteNodeRejectInvalid},
		{monitorID: 1, reason: remoteNodeRejectOutsideTimeWindow},
		{monitorID: 2, reason: remoteNodeRejectNotAssigned},
		{monitorID: 99999999, reason: remoteNodeRejectUnknownMonitor},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("rejections = %+v, want %+v", got, want)
	}

	// The accepted result must be stored; nothing may leak into the local monitor.
	stored, err := env.appStore.ListMonitorResults(ctx, assignedID, 10)
	if err != nil || len(stored) != 1 {
		t.Fatalf("assigned monitor results = %v (err %v), want 1", len(stored), err)
	}
	localResults, err := env.appStore.ListMonitorResults(ctx, localID, 10)
	if err != nil || len(localResults) != 0 {
		t.Fatalf("local monitor must not receive results, got %d (err %v)", len(localResults), err)
	}

	// last_seen and last_accepted must both be recorded for a partially accepted report.
	node, err := env.cp.GetRemoteNodeByTenantAndNodeID(ctx, env.tenantID, env.node.NodeID)
	if err != nil {
		t.Fatalf("reload node: %v", err)
	}
	if node.LastSeenAt == nil || node.LastAcceptedAt == nil {
		t.Fatalf("expected last_seen and last_accepted to be set: %+v", node)
	}

	// Partial rejections produce a report event row.
	events, err := env.cp.ListRecentRemoteNodeEventsByTenant(ctx, env.tenantID, 50)
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	found := false
	for _, event := range events {
		if event.EventType == "report" && strings.HasPrefix(event.Details, "accepted=1 received=5") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected partial rejection event, got %+v", events)
	}
}

func TestRemoteNodeReportMonotonicityAcknowledgesDuplicatesAndRejectsStaleResults(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	ctx := context.Background()
	now := time.Now().UTC()
	assignedID := env.createMonitor(t, "assigned", env.node.NodeID, nil)

	first := resultPayload(assignedID, now.Add(-time.Minute), monitor.StatusUp)
	rec, decoded := env.postReport(t, env.token, []remoteNodeResultPayload{first})
	if rec.Code != http.StatusOK || decoded["accepted"].(float64) != 1 {
		t.Fatalf("first report: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// An exactly stored result is acknowledged as delivered; an older,
	// different result is rejected as stale.
	rec, decoded = env.postReport(t, env.token, []remoteNodeResultPayload{
		resultPayload(assignedID, now.Add(-time.Minute), monitor.StatusDown),
		resultPayload(assignedID, now.Add(-90*time.Minute), monitor.StatusDown),
	})
	if rec.Code != http.StatusOK || decoded["accepted"].(float64) != 1 {
		t.Fatalf("duplicate report: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rejected := decoded["rejected"].([]any)
	if len(rejected) != 1 {
		t.Fatalf("expected 1 stale rejection, got %#v", decoded["rejected"])
	}
	for _, item := range rejected {
		if item.(map[string]any)["reason"] != remoteNodeRejectStale {
			t.Fatalf("expected stale reason, got %#v", item)
		}
	}

	// A newer result is accepted again.
	rec, decoded = env.postReport(t, env.token, []remoteNodeResultPayload{
		resultPayload(assignedID, now.Add(-time.Second), monitor.StatusDown),
	})
	if rec.Code != http.StatusOK || decoded["accepted"].(float64) != 1 {
		t.Fatalf("newer report: status=%d body=%s", rec.Code, rec.Body.String())
	}

	stored, err := env.appStore.ListMonitorResults(ctx, assignedID, 10)
	if err != nil || len(stored) != 2 {
		t.Fatalf("expected exactly 2 stored results, got %d (err %v)", len(stored), err)
	}
}

func TestRemoteNodeReportAcknowledgesStoredDuplicateBehindLatest(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	ctx := context.Background()
	now := time.Now().UTC()
	assignedID := env.createMonitor(t, "assigned", env.node.NodeID, nil)
	firstAt := now.Add(-2 * time.Minute)

	for _, item := range []remoteNodeResultPayload{
		resultPayload(assignedID, firstAt, monitor.StatusUp),
		resultPayload(assignedID, now.Add(-time.Minute), monitor.StatusUp),
	} {
		rec, decoded := env.postReport(t, env.token, []remoteNodeResultPayload{item})
		if rec.Code != http.StatusOK || decoded["accepted"].(float64) != 1 {
			t.Fatalf("seed report: status=%d body=%s", rec.Code, rec.Body.String())
		}
	}

	rec, decoded := env.postReport(t, env.token, []remoteNodeResultPayload{
		resultPayload(assignedID, firstAt, monitor.StatusDown),
	})
	if rec.Code != http.StatusOK || decoded["accepted"].(float64) != 1 {
		t.Fatalf("stored duplicate: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rejected := decoded["rejected"].([]any); len(rejected) != 0 {
		t.Fatalf("stored duplicate was rejected: %#v", rejected)
	}
	stored, err := env.appStore.ListMonitorResults(ctx, assignedID, 10)
	if err != nil || len(stored) != 2 {
		t.Fatalf("stored results = %d, want 2 (err %v)", len(stored), err)
	}
}

func TestRemoteNodeReportSerializesNodeAndAcknowledgesRetry(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	assignedID := env.createMonitor(t, "assigned", env.node.NodeID, nil)
	spy := &remoteReportNotifierSpy{}
	originalBuilder := heartbeatNotifierBuilder
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	var builderMu sync.Mutex
	builderCalls := 0
	heartbeatNotifierBuilder = func(context.Context, *store.ControlPlaneStore, *store.Store, notify.Options) ([]monitor.Notifier, error) {
		builderMu.Lock()
		builderCalls++
		call := builderCalls
		builderMu.Unlock()
		if call == 1 {
			close(firstEntered)
			<-releaseFirst
		}
		return []monitor.Notifier{spy}, nil
	}
	t.Cleanup(func() { heartbeatNotifierBuilder = originalBuilder })

	body, err := json.Marshal(remoteNodeReportRequest{Results: []remoteNodeResultPayload{
		resultPayload(assignedID, time.Now().UTC().Add(-time.Second), monitor.StatusDown),
	}})
	if err != nil {
		t.Fatal(err)
	}
	send := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/node/report", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+env.token)
		rec := httptest.NewRecorder()
		env.s.handleRemoteNodeReport(rec, req)
		return rec
	}
	receive := func(ch <-chan *httptest.ResponseRecorder) *httptest.ResponseRecorder {
		t.Helper()
		select {
		case rec := <-ch:
			return rec
		case <-time.After(2 * time.Second):
			t.Fatal("report did not finish")
			return nil
		}
	}

	firstDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { firstDone <- send() }()
	select {
	case <-firstEntered:
	case <-time.After(time.Second):
		t.Fatal("first report did not reach the notifier builder")
	}
	secondDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { secondDone <- send() }()

	var secondRec *httptest.ResponseRecorder
	early := false
	select {
	case secondRec = <-secondDone:
		early = true
	case <-time.After(200 * time.Millisecond):
	}
	close(releaseFirst)
	firstRec := receive(firstDone)
	if secondRec == nil {
		secondRec = receive(secondDone)
	}
	if early {
		t.Error("second report finished while the first report was still running")
	}
	for _, rec := range []*httptest.ResponseRecorder{firstRec, secondRec} {
		if rec.Code != http.StatusOK {
			t.Errorf("report status = %d, body %s", rec.Code, rec.Body.String())
			continue
		}
		var response struct {
			Accepted int `json:"accepted"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil || response.Accepted != 1 {
			t.Errorf("report response = %s, err %v; want one accepted result", rec.Body.String(), err)
		}
	}
	stored, err := env.appStore.ListMonitorResults(context.Background(), assignedID, 10)
	if err != nil || len(stored) != 1 {
		t.Errorf("stored results = %d, want 1 (err %v)", len(stored), err)
	}
	if got := spy.count(); got != 1 {
		t.Errorf("notifications = %d, want 1", got)
	}
}

func TestRemoteNodeReportGateCanceledWaiter(t *testing.T) {
	gate := newRemoteNodeReportGate()
	release, ok := gate.acquire(context.Background())
	if !ok {
		t.Fatal("active report did not acquire the gate")
	}
	defer release()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan func(), 1)
	go func() {
		waiterRelease, _ := gate.acquire(ctx)
		done <- waiterRelease
	}()
	deadline := time.Now().Add(time.Second)
	for len(gate.slots) != 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(gate.slots) != 2 {
		t.Fatal("waiter did not join the gate")
	}
	cancel()
	select {
	case waiterRelease := <-done:
		if waiterRelease != nil {
			waiterRelease()
			t.Fatal("canceled waiter acquired the gate")
		}
	case <-time.After(time.Second):
		t.Fatal("canceled waiter did not leave the gate")
	}
}

func TestRemoteNodeReportGateBoundsWaiters(t *testing.T) {
	gate := newRemoteNodeReportGate()
	release, ok := gate.acquire(context.Background())
	if !ok {
		t.Fatal("active report did not acquire the gate")
	}
	defer release()
	for len(gate.slots) < cap(gate.slots) {
		gate.slots <- struct{}{}
	}
	if waiterRelease, acquired := gate.acquire(context.Background()); acquired {
		waiterRelease()
		t.Fatal("report acquired the gate beyond its waiting bound")
	}
}

func TestRemoteNodeReportFullyRejectedRecordsEvent(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	ctx := context.Background()
	now := time.Now().UTC()

	rec, decoded := env.postReport(t, env.token, []remoteNodeResultPayload{
		resultPayload(99999999, now, monitor.StatusUp),
	})
	if rec.Code != http.StatusOK || decoded["accepted"].(float64) != 0 {
		t.Fatalf("fully rejected report: status=%d body=%s", rec.Code, rec.Body.String())
	}

	events, err := env.cp.ListRecentRemoteNodeEventsByTenant(ctx, env.tenantID, 50)
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	found := false
	for _, event := range events {
		if event.EventType == "report_rejected" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected report_rejected event, got %+v", events)
	}

	node, err := env.cp.GetRemoteNodeByTenantAndNodeID(ctx, env.tenantID, env.node.NodeID)
	if err != nil {
		t.Fatalf("reload node: %v", err)
	}
	if node.LastSeenAt == nil {
		t.Fatal("last_seen must still record reachability")
	}
	if node.LastAcceptedAt != nil {
		t.Fatal("last_accepted must stay unset when nothing was accepted")
	}
}

func TestRemoteNodeReportTooManyResults(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	results := make([]remoteNodeResultPayload, remoteNodeReportMaxResults+1)
	for i := range results {
		results[i] = remoteNodeResultPayload{MonitorID: int64(i), Status: "up"}
	}
	rec, _ := env.postReport(t, env.token, results)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", rec.Code)
	}
}

// A failing bearer token must not lock out other tokens from the same NAT
// egress address.
func TestRemoteNodeReportBearerLockoutIsTokenScoped(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	now := time.Now().UTC()
	assignedID := env.createMonitor(t, "assigned", env.node.NodeID, nil)

	// Exhaust the failure budget for one bad token.
	for i := 0; i < bootstrapMaxFailures; i++ {
		rec, _ := env.postReport(t, "bad-token-alpha", []remoteNodeResultPayload{
			resultPayload(assignedID, now, monitor.StatusUp),
		})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("bad token attempt %d: status = %d, want 401", i, rec.Code)
		}
	}
	rec, _ := env.postReport(t, "bad-token-alpha", []remoteNodeResultPayload{
		resultPayload(assignedID, now, monitor.StatusUp),
	})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("locked bad token: status = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429")
	}

	// A different bad token from the same IP is still being processed (401, not 429).
	rec, _ = env.postReport(t, "bad-token-beta", []remoteNodeResultPayload{
		resultPayload(assignedID, now, monitor.StatusUp),
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("other bad token: status = %d, want 401", rec.Code)
	}

	// The healthy node with the correct token behind the same NAT keeps working.
	rec, decoded := env.postReport(t, env.token, []remoteNodeResultPayload{
		resultPayload(assignedID, now.Add(-time.Second), monitor.StatusUp),
	})
	if rec.Code != http.StatusOK || decoded["accepted"].(float64) != 1 {
		t.Fatalf("valid token after foreign lockout: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

// Bootstrap lockouts are keyed by IP only: random node-id sprays must not be
// able to create unlimited lockout state, and the IP must lock for every
// node id once the budget is exhausted.
func TestRemoteNodeBootstrapLockoutIsIPScoped(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	postBootstrap := func(nodeID, key string) *httptest.ResponseRecorder {
		body := fmt.Sprintf(`{"node_id":%q,"bootstrap_key":%q}`, nodeID, key)
		req := httptest.NewRequest(http.MethodPost, "/node/bootstrap", strings.NewReader(body))
		rec := httptest.NewRecorder()
		env.s.handleRemoteNodeBootstrap(rec, req)
		return rec
	}
	for i := 0; i < bootstrapMaxFailures; i++ {
		rec := postBootstrap(fmt.Sprintf("rn_spray_%d", i), "wrong-key")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("spray attempt %d: status = %d, want 401", i, rec.Code)
		}
	}
	// A fresh random node id from the same IP is locked out as well.
	rec := postBootstrap("rn_spray_fresh", "wrong-key")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("spray after exhaustion: status = %d, want 429", rec.Code)
	}
	// The legitimate node from the same IP is locked out too — the bootstrap
	// key is high entropy, so failures from one IP are an attack signal.
	rec = postBootstrap(env.node.NodeID, env.bootstrapKey)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("legit bootstrap from locked IP: status = %d, want 429", rec.Code)
	}
}

func TestRemoteNodeBootstrapAttemptKeyIgnoresNodeID(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	r1 := httptest.NewRequest(http.MethodPost, "/node/bootstrap", nil)
	r2 := httptest.NewRequest(http.MethodPost, "/node/bootstrap", nil)
	if env.s.bootstrapAttemptKey(r1) != env.s.bootstrapAttemptKey(r2) {
		t.Fatal("bootstrap attempt key must not depend on request body contents")
	}
	r2.RemoteAddr = "198.51.100.7:5555"
	if env.s.bootstrapAttemptKey(r1) == env.s.bootstrapAttemptKey(r2) {
		t.Fatal("bootstrap attempt key must differ per IP")
	}
}

func TestRemoteNodePollIncludesRetryAndCertFields(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	assignedID := env.createMonitor(t, "assigned", env.node.NodeID, func(p *store.CreateMonitorParams) {
		p.RetryCount = 2
		p.RetryInterval = 30 * time.Second
		p.CertWarningDays = 21
	})

	body := `{"agent_version":"remote-node/v1.0.0"}`
	req := httptest.NewRequest(http.MethodPost, "/node/poll", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+env.token)
	rec := httptest.NewRecorder()
	env.s.handleRemoteNodePoll(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("poll status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	var decoded struct {
		OK               bool `json:"ok"`
		AssignedMonitors []struct {
			ID                   int64 `json:"id"`
			RetryCount           int   `json:"retry_count"`
			RetryIntervalSeconds int   `json:"retry_interval_seconds"`
			CertWarningDays      int   `json:"cert_warning_days"`
		} `json:"assigned_monitors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("decode poll response: %v", err)
	}
	if !decoded.OK || len(decoded.AssignedMonitors) != 1 {
		t.Fatalf("unexpected poll response: %s", rec.Body.String())
	}
	item := decoded.AssignedMonitors[0]
	if item.ID != assignedID || item.RetryCount != 2 || item.RetryIntervalSeconds != 30 || item.CertWarningDays != 21 {
		t.Fatalf("monitor payload missing retry/cert fields: %+v", item)
	}
}

func TestTruncateAtRune(t *testing.T) {
	cases := []struct {
		in    string
		limit int
		want  string
	}{
		{"", 10, ""},
		{"abc", 10, "abc"},
		{"abcdefghij", 5, "abcde"},
		{"aébc", 2, "a"}, // would cut inside the 2-byte rune
		{"aébc", 3, "aé"},
		{"日本語", 9, "日本語"},
		{"日本語", 8, "日本"},
		{"日本語", 7, "日本"},
		{"日本語", 6, "日本"},
		{"日本語", 3, "日"},
		{"日本語", 2, ""},
	}
	for _, c := range cases {
		if got := truncateAtRune(c.in, c.limit); got != c.want {
			t.Errorf("truncateAtRune(%q, %d) = %q, want %q", c.in, c.limit, got, c.want)
		}
	}
	long := strings.Repeat("é", remoteNodeReportMaxMessageLen)
	got := truncateAtRune(long, remoteNodeReportMaxMessageLen)
	if !utf8.ValidString(got) || len(got) != remoteNodeReportMaxMessageLen {
		t.Fatalf("long multibyte message: len=%d valid=%v", len(got), utf8.ValidString(got))
	}
}

// A deactivated tenant must stop accepting results from its remote nodes at
// once: nothing else may be stored or mailed for it until it is active again.
func TestDeactivatedTenantRejectsNodeResults(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	ctx := context.Background()
	monitorID := env.createMonitor(t, "web", env.node.NodeID, nil)
	now := time.Now().UTC()
	if err := env.appStore.SaveMonitorResult(ctx, monitor.Result{
		MonitorID: monitorID, CheckedAt: now.Add(-time.Minute), Status: monitor.StatusUp, Message: "ok",
	}); err != nil {
		t.Fatalf("seed result: %v", err)
	}
	if err := env.cp.DeactivateTenant(ctx, env.tenantID); err != nil {
		t.Fatalf("deactivate tenant: %v", err)
	}

	rec, _ := env.postReport(t, env.token, []remoteNodeResultPayload{resultPayload(monitorID, now, monitor.StatusDown)})
	if rec.Code == http.StatusOK {
		t.Fatalf("report for a deactivated tenant = %d, want a refusal", rec.Code)
	}
	snapshot, err := env.appStore.GetMonitorSnapshot(ctx, monitorID)
	if err != nil {
		t.Fatalf("load monitor: %v", err)
	}
	if snapshot.LastResult == nil || snapshot.LastResult.Status != monitor.StatusUp {
		t.Fatalf("result of a deactivated tenant was stored: %+v", snapshot.LastResult)
	}
	if events, err := env.appStore.CountNotificationEvents(ctx); err != nil || events != 0 {
		t.Fatalf("notification events = %d, %v, want none", events, err)
	}

	pollBody, err := json.Marshal(remoteNodePollRequest{})
	if err != nil {
		t.Fatal(err)
	}
	poll := httptest.NewRequest(http.MethodPost, "/node/poll", bytes.NewReader(pollBody))
	poll.Header.Set("Authorization", "Bearer "+env.token)
	pollRec := httptest.NewRecorder()
	env.s.handleRemoteNodePoll(pollRec, poll)
	if pollRec.Code == http.StatusOK {
		t.Fatalf("poll for a deactivated tenant = %d, want a refusal", pollRec.Code)
	}
}
