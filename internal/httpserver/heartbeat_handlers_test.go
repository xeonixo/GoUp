package httpserver

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"goup/internal/monitor"
	"goup/internal/notify"
	store "goup/internal/store/sqlite"
)

type heartbeatEnv struct {
	s      *Server
	st     *store.Store
	mux    *http.ServeMux
	id     int64
	token  string
	dbPath string
}

func newHeartbeatEnv(t *testing.T) *heartbeatEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	cp, err := store.OpenControlPlane(ctx, filepath.Join(dir, "controlplane.db"))
	if err != nil {
		t.Fatalf("open control plane: %v", err)
	}
	t.Cleanup(func() { cp.Close() })
	if _, err := cp.CreateTenant(ctx, "acme", "Acme", filepath.Join(dir, "acme.db")); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	dbPath := filepath.Join(dir, "tenant.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	s := &Server{
		store:             st,
		controlStore:      cp,
		logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		bootstrapAttempts: make(map[string]localLoginAttempt),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/hb/{tenantSlug}/{token}", s.handleHeartbeatPing)
	mux.HandleFunc("/hb/{tenantSlug}/{token}/fail", s.handleHeartbeatFail)

	id, err := st.CreateMonitor(ctx, store.CreateMonitorParams{
		Name: "backup", Kind: monitor.KindHeartbeat, Interval: time.Hour, Timeout: 5 * time.Minute, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create heartbeat monitor: %v", err)
	}
	snap, err := st.GetMonitorSnapshot(ctx, id)
	if err != nil || snap.Monitor.HeartbeatToken == "" {
		t.Fatalf("expected token, got %+v err=%v", snap.Monitor, err)
	}
	return &heartbeatEnv{s: s, st: st, mux: mux, id: id, token: snap.Monitor.HeartbeatToken, dbPath: dbPath}
}

func (e *heartbeatEnv) call(method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "203.0.113.7:5555"
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func (e *heartbeatEnv) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", e.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

func (e *heartbeatEnv) snapshot(t *testing.T) monitor.Snapshot {
	t.Helper()
	snap, err := e.st.GetMonitorSnapshot(context.Background(), e.id)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	return snap
}

func TestHeartbeatPingRecordsUp(t *testing.T) {
	e := newHeartbeatEnv(t)
	rec := e.call(http.MethodPost, "/hb/acme/"+e.token, "backup done in 12s")
	if rec.Code != http.StatusOK || rec.Body.String() != "OK" || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("unexpected response %d %q %q", rec.Code, rec.Body.String(), rec.Header().Get("Content-Type"))
	}
	snap := e.snapshot(t)
	if snap.Monitor.LastHeartbeatAt == nil || snap.Monitor.LastHeartbeatFailed {
		t.Fatalf("heartbeat not recorded: %+v", snap.Monitor)
	}
	if snap.LastResult == nil || snap.LastResult.Status != monitor.StatusUp || snap.LastResult.Message != "backup done in 12s" {
		t.Fatalf("unexpected result: %+v", snap.LastResult)
	}

	// GET without body uses the default message; HEAD has no body.
	time.Sleep(2100 * time.Millisecond)
	if rec := e.call(http.MethodGet, "/hb/acme/"+e.token, ""); rec.Code != http.StatusOK {
		t.Fatalf("GET status %d", rec.Code)
	}
	if got := e.snapshot(t).LastResult.Message; got != monitor.HeartbeatMessageReceived {
		t.Fatalf("message = %q", got)
	}
	if rec := e.call(http.MethodHead, "/hb/acme/"+e.token, ""); rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("HEAD status %d body %q", rec.Code, rec.Body.String())
	}
	if rec := e.call(http.MethodDelete, "/hb/acme/"+e.token, ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE status %d", rec.Code)
	}
}

func TestHeartbeatMessageTruncatedAndBinaryIgnored(t *testing.T) {
	e := newHeartbeatEnv(t)
	e.call(http.MethodPost, "/hb/acme/"+e.token, strings.Repeat("x", 500))
	if got := len(e.snapshot(t).LastResult.Message); got != heartbeatMessageMaxRunes {
		t.Fatalf("message length = %d, want %d", got, heartbeatMessageMaxRunes)
	}
	time.Sleep(2100 * time.Millisecond)
	e.call(http.MethodPost, "/hb/acme/"+e.token, "a\x00b\x01")
	if got := e.snapshot(t).LastResult.Message; got != monitor.HeartbeatMessageReceived {
		t.Fatalf("binary body must fall back to default, got %q", got)
	}
	if rec := e.call(http.MethodPost, "/hb/acme/"+e.token, strings.Repeat("x", heartbeatBodyLimit+1)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status %d", rec.Code)
	}
}

func TestHeartbeatFailRecordsDown(t *testing.T) {
	e := newHeartbeatEnv(t)
	rec := e.call(http.MethodPost, "/hb/acme/"+e.token+"/fail", "disk full")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	snap := e.snapshot(t)
	if snap.LastResult == nil || snap.LastResult.Status != monitor.StatusDown || snap.LastResult.Message != "disk full" {
		t.Fatalf("unexpected result: %+v", snap.LastResult)
	}
	if !snap.Monitor.LastHeartbeatFailed {
		t.Fatalf("failed flag not stored")
	}
	// The checker must keep the monitor down until a successful ping arrives.
	if got := (monitor.HeartbeatChecker{}).Check(context.Background(), snap.Monitor); got.Status != monitor.StatusDown {
		t.Fatalf("checker status after /fail = %s", got.Status)
	}
	time.Sleep(2100 * time.Millisecond)
	e.call(http.MethodGet, "/hb/acme/"+e.token, "")
	if got := e.snapshot(t).LastResult.Status; got != monitor.StatusUp {
		t.Fatalf("recovery status = %s", got)
	}
}

func TestHeartbeatUnknownTokenAndSlugLookAlike(t *testing.T) {
	e := newHeartbeatEnv(t)
	bad := e.call(http.MethodGet, "/hb/acme/does-not-exist", "")
	noTenant := e.call(http.MethodGet, "/hb/nobody/"+e.token, "")
	if bad.Code != http.StatusNotFound || noTenant.Code != http.StatusNotFound || bad.Body.String() != noTenant.Body.String() {
		t.Fatalf("expected identical 404s, got %d %q / %d %q", bad.Code, bad.Body.String(), noTenant.Code, noTenant.Body.String())
	}
	if e.snapshot(t).LastResult != nil {
		t.Fatalf("unknown token must not record anything")
	}
}

func TestHeartbeatPausedMonitorRemembersPingOnly(t *testing.T) {
	e := newHeartbeatEnv(t)
	if err := e.st.SetMonitorEnabled(context.Background(), e.id, false); err != nil {
		t.Fatal(err)
	}
	if rec := e.call(http.MethodGet, "/hb/acme/"+e.token, ""); rec.Code != http.StatusOK {
		t.Fatalf("paused status %d", rec.Code)
	}
	snap := e.snapshot(t)
	if snap.LastResult != nil {
		t.Fatalf("paused monitor must not record a result: %+v", snap.LastResult)
	}
	if snap.Monitor.LastHeartbeatAt == nil {
		t.Fatalf("ping time should still be remembered")
	}
}

func TestHeartbeatPathsExemptFromSameOriginAndBodyLimited(t *testing.T) {
	if !isRemoteNodeAPIPath("/hb/acme/abc") || isRemoteNodeAPIPath("/acme/monitors/save") {
		t.Fatalf("same-origin exemption wrong")
	}
	if maxBodyBytesForPath("/hb/acme/abc") != heartbeatBodyLimit {
		t.Fatalf("heartbeat body limit not applied")
	}
}

func TestHeartbeatSubtitle(t *testing.T) {
	server := renderTestServer(t)
	for lang, want := range map[string]string{"de": "Heartbeat · alle 1d · Toleranz 5m", "en": "Heartbeat · every 1d · grace 5m"} {
		got := heartbeatSubtitle(server.translationsForLanguage(lang), monitor.Monitor{Interval: 24 * time.Hour, Timeout: 5 * time.Minute})
		if got != want {
			t.Errorf("%s: subtitle = %q", lang, got)
		}
	}
}

func (e *heartbeatEnv) results(t *testing.T) []monitor.Result {
	t.Helper()
	results, err := e.st.ListMonitorResults(context.Background(), e.id, 10)
	if err != nil {
		t.Fatalf("list results: %v", err)
	}
	return results
}

func TestHeartbeatLatePingRecordsOutageThenRecovery(t *testing.T) {
	e := newHeartbeatEnv(t)
	ctx := context.Background()
	now := time.Now().UTC()
	oldPing := now.Add(-3 * time.Hour)
	if _, err := e.st.RecordHeartbeatPing(ctx, store.HeartbeatPingParams{
		MonitorID: e.id, Token: e.token, At: oldPing, OK: true,
	}); err != nil {
		t.Fatalf("seed ping: %v", err)
	}

	if rec := e.call(http.MethodPost, "/hb/acme/"+e.token, "late run"); rec.Code != http.StatusOK {
		t.Fatalf("late ping status %d", rec.Code)
	}
	results := e.results(t)
	if len(results) != 2 {
		t.Fatalf("results = %+v, want outage and recovery", results)
	}
	recovery, outage := results[0], results[1]
	if recovery.Status != monitor.StatusUp || recovery.Message != "late run" {
		t.Fatalf("recovery = %+v", recovery)
	}
	// The outage is dated at the missed deadline, not at the late arrival.
	if outage.Status != monitor.StatusDown || !outage.CheckedAt.Equal(oldPing.Add(time.Hour+5*time.Minute)) {
		t.Fatalf("outage = %+v, want down at %s", outage, oldPing.Add(time.Hour+5*time.Minute))
	}
	snap := e.snapshot(t)
	if snap.LastResult == nil || snap.LastResult.Status != monitor.StatusUp {
		t.Fatalf("latest result = %+v", snap.LastResult)
	}
}

func TestHeartbeatFutureStoredPingIsNotFresh(t *testing.T) {
	e := newHeartbeatEnv(t)
	ctx := context.Background()
	future := time.Now().UTC().Add(time.Hour)
	if _, err := e.st.RecordHeartbeatPing(ctx, store.HeartbeatPingParams{
		MonitorID: e.id, Token: e.token, At: future, OK: true,
	}); err != nil {
		t.Fatalf("seed future ping: %v", err)
	}

	// A ping with the real clock loses against the stored future timestamp: nothing changes.
	if rec := e.call(http.MethodPost, "/hb/acme/"+e.token, ""); rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	snap := e.snapshot(t)
	if snap.Monitor.LastHeartbeatAt == nil || !snap.Monitor.LastHeartbeatAt.Equal(future) {
		t.Fatalf("future ping must stay monotonic: %+v", snap.Monitor.LastHeartbeatAt)
	}
	if len(e.results(t)) != 0 {
		t.Fatalf("future ping must not emit a result: %+v", e.results(t))
	}
	// The checker reports the clock problem instead of a fresh monitor.
	if got := (monitor.HeartbeatChecker{}).Check(ctx, snap.Monitor); got.Status != monitor.StatusUnknown || got.Message != monitor.HeartbeatMessageClockSkew {
		t.Fatalf("checker = %s (%q)", got.Status, got.Message)
	}
}

func TestHeartbeatUnknownTokenLockoutExemptsValidToken(t *testing.T) {
	e := newHeartbeatEnv(t)
	for i := 0; i < bootstrapMaxFailures; i++ {
		if rec := e.call(http.MethodGet, "/hb/acme/wrong", ""); rec.Code != http.StatusNotFound {
			t.Fatalf("attempt %d status %d", i, rec.Code)
		}
	}
	if rec := e.call(http.MethodGet, "/hb/acme/wrong", ""); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after repeated misses, got %d", rec.Code)
	}
	// A valid token is never blocked by other clients' misses behind the same address.
	if rec := e.call(http.MethodGet, "/hb/acme/"+e.token, ""); rec.Code != http.StatusOK {
		t.Fatalf("valid token from a locked-out address got %d", rec.Code)
	}
	if snap := e.snapshot(t); snap.LastResult == nil || snap.LastResult.Status != monitor.StatusUp {
		t.Fatalf("valid ping not recorded: %+v", snap.LastResult)
	}
}

func TestHeartbeatOperationalFailureIsNotALockout(t *testing.T) {
	e := newHeartbeatEnv(t)
	if err := e.s.controlStore.Close(); err != nil {
		t.Fatalf("close control plane: %v", err)
	}
	for i := 0; i < bootstrapMaxFailures+2; i++ {
		rec := e.call(http.MethodGet, "/hb/acme/"+e.token, "")
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("attempt %d status = %d, want 503", i, rec.Code)
		}
	}
	if len(e.s.bootstrapAttempts) != 0 {
		t.Fatalf("operational failures must not be counted: %+v", e.s.bootstrapAttempts)
	}
}

func TestHeartbeatBodyReadErrorIsRejected(t *testing.T) {
	e := newHeartbeatEnv(t)
	req := httptest.NewRequest(http.MethodPost, "/hb/acme/"+e.token, io.NopCloser(&failingReader{}))
	req.RemoteAddr = "203.0.113.7:5555"
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if snap := e.snapshot(t); snap.Monitor.LastHeartbeatAt != nil || snap.LastResult != nil {
		t.Fatalf("a broken body must not record a ping: %+v", snap.Monitor)
	}
}

type failingReader struct{}

func (*failingReader) Read([]byte) (int, error) {
	return 0, errors.New("connection reset")
}

func TestHeartbeatNotifierBuildFailureFailsRequest(t *testing.T) {
	e := newHeartbeatEnv(t)
	original := heartbeatNotifierBuilder
	heartbeatNotifierBuilder = func(context.Context, *store.ControlPlaneStore, *store.Store, notify.Options) ([]monitor.Notifier, error) {
		return nil, errors.New("email settings unavailable")
	}
	t.Cleanup(func() { heartbeatNotifierBuilder = original })

	if rec := e.call(http.MethodPost, "/hb/acme/"+e.token, ""); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("ping status = %d, want 503", rec.Code)
	}
	if rec := e.call(http.MethodPost, "/hb/acme/"+e.token+"/fail", "disk full"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/fail status = %d, want 503", rec.Code)
	}
	if snap := e.snapshot(t); snap.Monitor.LastHeartbeatAt != nil || snap.LastResult != nil {
		t.Fatalf("a failed notifier build must not record the ping: %+v", snap.Monitor)
	}
}

func TestRemoteNodeReportNotifierBuildFailureIsRetried(t *testing.T) {
	env := newRemoteNodeAPITestEnv(t)
	monitorID := env.createMonitor(t, "assigned", env.node.NodeID, nil)
	original := heartbeatNotifierBuilder
	heartbeatNotifierBuilder = func(context.Context, *store.ControlPlaneStore, *store.Store, notify.Options) ([]monitor.Notifier, error) {
		return nil, errors.New("email settings unavailable")
	}
	t.Cleanup(func() { heartbeatNotifierBuilder = original })

	rec, _ := env.postReport(t, env.token, []remoteNodeResultPayload{
		resultPayload(monitorID, time.Now().UTC(), monitor.StatusDown),
	})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("report status = %d, want 503", rec.Code)
	}
	results, err := env.appStore.ListMonitorResults(context.Background(), monitorID, 10)
	if err != nil {
		t.Fatalf("list results: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("results must not be stored without notifiers: %+v", results)
	}
}

func TestRedactHeartbeatTokenCleansPath(t *testing.T) {
	cases := map[string]string{
		"/hb/acme/SECRET":      "/hb/acme/***",
		"/hb/acme/SECRET/fail": "/hb/acme/***/fail",
		"/hb//acme/SECRET":     "/hb/acme/***",
		"//hb/acme/SECRET":     "/hb/acme/***",
		"/hb/acme/./SECRET":    "/hb/acme/***",
		"/hb/acme/x/../SECRET": "/hb/acme/***",
		"/hb/acme/SECRET/":     "/hb/acme/***",
		"/hb/acme":             "/hb/acme",
		"/acme/hb/SECRET":      "/acme/hb/SECRET",
		"/hbx/acme/SECRET":     "/hbx/acme/SECRET",
		"/acme/monitors/1":     "/acme/monitors/1",
	}
	for path, want := range cases {
		if got := redactHeartbeatToken(path); got != want {
			t.Errorf("redact %q = %q, want %q", path, got, want)
		}
	}
}

func TestHeartbeatMiddlewareChainRedactsToken(t *testing.T) {
	e := newHeartbeatEnv(t)
	var logs strings.Builder
	e.s.logger = slog.New(slog.NewTextHandler(&logs, nil))
	handler, err := e.s.routes()
	if err != nil {
		t.Fatalf("routes: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/hb//acme/"+e.token, nil)
	req.RemoteAddr = "203.0.113.7:5555"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code < 300 || rec.Code >= 400 {
		// ServeMux redirects the non-canonical path; the log line is written either way.
		t.Fatalf("status = %d, want a redirect or 200", rec.Code)
	}
	output := logs.String()
	if strings.Contains(output, e.token) {
		t.Fatalf("access log leaked the heartbeat token: %s", output)
	}
	if !strings.Contains(output, "/hb/acme/***") {
		t.Fatalf("access log is not redacted: %s", output)
	}
}

type heartbeatDelayReader struct {
	reader  *strings.Reader
	delayed bool
}

func (r *heartbeatDelayReader) Read(p []byte) (int, error) {
	if !r.delayed {
		time.Sleep(5 * time.Millisecond)
		r.delayed = true
	}
	return r.reader.Read(p)
}

func TestHeartbeatPushResultMeasuresRequestLatency(t *testing.T) {
	e := newHeartbeatEnv(t)
	body := &heartbeatDelayReader{reader: strings.NewReader("slow body")}
	req := httptest.NewRequest(http.MethodPost, "/hb/acme/"+e.token, io.NopCloser(body))
	req.RemoteAddr = "203.0.113.7:5555"
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := e.snapshot(t).LastResult.Latency; got < time.Millisecond {
		t.Fatalf("persisted push latency = %s, want the delayed request body included", got)
	}
}

func TestHeartbeatRetryAfterPostCommitReloadFailureProcessesResult(t *testing.T) {
	e := newHeartbeatEnv(t)
	original := heartbeatReloadMonitor
	failReload := true
	heartbeatReloadMonitor = func(ctx context.Context, appStore *store.Store, monitorID int64) (monitor.Snapshot, error) {
		if failReload {
			failReload = false
			return monitor.Snapshot{}, errors.New("forced reload failure")
		}
		return original(ctx, appStore, monitorID)
	}
	t.Cleanup(func() { heartbeatReloadMonitor = original })

	if rec := e.call(http.MethodPost, "/hb/acme/"+e.token, "first"); rec.Code != http.StatusInternalServerError {
		t.Fatalf("post-commit reload failure status = %d, want 500", rec.Code)
	}
	if snap := e.snapshot(t); snap.Monitor.LastHeartbeatAt == nil || snap.LastResult != nil {
		t.Fatalf("failed request should have committed only the ping: %+v", snap)
	}
	if rec := e.call(http.MethodPost, "/hb/acme/"+e.token, "retry"); rec.Code != http.StatusOK {
		t.Fatalf("retry status = %d, want 200", rec.Code)
	}
	snap := e.snapshot(t)
	if snap.LastResult == nil || snap.LastResult.Status != monitor.StatusUp || snap.LastResult.Message != "retry" {
		t.Fatalf("rapid retry was suppressed instead of processed: %+v", snap.LastResult)
	}
}

func TestHeartbeatRetryAfterResultSaveFailureProcessesResult(t *testing.T) {
	e := newHeartbeatEnv(t)
	e.exec(t, `
CREATE TRIGGER fail_heartbeat_result_insert
BEFORE INSERT ON monitor_results
BEGIN
    SELECT RAISE(ABORT, 'forced result save failure');
END`)
	if rec := e.call(http.MethodPost, "/hb/acme/"+e.token, "first"); rec.Code != http.StatusInternalServerError {
		t.Fatalf("result save failure status = %d, want 500", rec.Code)
	}
	e.exec(t, `DROP TRIGGER fail_heartbeat_result_insert`)

	if rec := e.call(http.MethodPost, "/hb/acme/"+e.token, "retry"); rec.Code != http.StatusOK {
		t.Fatalf("retry status = %d, want 200", rec.Code)
	}
	if snap := e.snapshot(t); snap.LastResult == nil || snap.LastResult.Message != "retry" {
		t.Fatalf("retry after save failure did not process its result: %+v", snap.LastResult)
	}
}

type heartbeatTransitionRecorder struct {
	mu          sync.Mutex
	transitions []monitor.Transition
}

func (n *heartbeatTransitionRecorder) Enabled() bool     { return true }
func (n *heartbeatTransitionRecorder) EndpointID() int64 { return 1 }
func (n *heartbeatTransitionRecorder) EventType() string { return "status_transition" }
func (n *heartbeatTransitionRecorder) Notify(_ context.Context, transition monitor.Transition) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.transitions = append(n.transitions, transition)
	return nil
}

func TestHeartbeatLatePingDispatchesOutageBeforeRecovery(t *testing.T) {
	e := newHeartbeatEnv(t)
	recorder := &heartbeatTransitionRecorder{}
	original := heartbeatNotifierBuilder
	heartbeatNotifierBuilder = func(context.Context, *store.ControlPlaneStore, *store.Store, notify.Options) ([]monitor.Notifier, error) {
		return []monitor.Notifier{recorder}, nil
	}
	t.Cleanup(func() { heartbeatNotifierBuilder = original })

	ctx := context.Background()
	oldPing := time.Now().UTC().Add(-3 * time.Hour)
	if _, err := e.st.RecordHeartbeatPing(ctx, store.HeartbeatPingParams{MonitorID: e.id, Token: e.token, At: oldPing, OK: true}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveMonitorResult(ctx, monitor.Result{MonitorID: e.id, CheckedAt: oldPing, Status: monitor.StatusUp}); err != nil {
		t.Fatal(err)
	}
	e.exec(t, `UPDATE monitors SET notify_on_recovery = 1 WHERE id = ?`, e.id)
	if rec := e.call(http.MethodPost, "/hb/acme/"+e.token, "late"); rec.Code != http.StatusOK {
		t.Fatalf("late ping status = %d, want 200", rec.Code)
	}

	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	if len(recorder.transitions) != 2 {
		t.Fatalf("transitions = %+v, want outage then recovery", recorder.transitions)
	}
	if recorder.transitions[0].Current != monitor.StatusDown || recorder.transitions[1].Current != monitor.StatusUp {
		t.Fatalf("transition order = %s then %s, want down then up", recorder.transitions[0].Current, recorder.transitions[1].Current)
	}
}
