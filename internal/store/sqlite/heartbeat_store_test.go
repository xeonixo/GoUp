package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"goup/internal/monitor"
)

func openHeartbeatTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func heartbeatParams(name string) CreateMonitorParams {
	return CreateMonitorParams{Name: name, Kind: monitor.KindHeartbeat, Interval: 24 * time.Hour, Timeout: 5 * time.Minute, Enabled: true}
}

func TestHeartbeatMonitorTokenGeneratedAndUnique(t *testing.T) {
	ctx := context.Background()
	st := openHeartbeatTestStore(t)

	first, err := st.CreateMonitor(ctx, heartbeatParams("one"))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	second, err := st.CreateMonitor(ctx, heartbeatParams("two"))
	if err != nil {
		t.Fatalf("create second: %v", err)
	}
	a, _ := st.GetMonitorSnapshot(ctx, first)
	b, _ := st.GetMonitorSnapshot(ctx, second)
	if len(a.Monitor.HeartbeatToken) != 43 || a.Monitor.HeartbeatToken == b.Monitor.HeartbeatToken {
		t.Fatalf("tokens must be 43 chars and unique: %q %q", a.Monitor.HeartbeatToken, b.Monitor.HeartbeatToken)
	}
	if a.Monitor.Target != HeartbeatTarget || a.Monitor.ExecutorKind != "local" || a.Monitor.TLSMode != monitor.TLSModeNone {
		t.Fatalf("heartbeat fields not normalized: %+v", a.Monitor)
	}

	// The unique index rejects a duplicate token; empty tokens of other kinds do not collide.
	if _, err := st.db.ExecContext(ctx, `UPDATE monitors SET heartbeat_token = ? WHERE id = ?`, a.Monitor.HeartbeatToken, second); err == nil {
		t.Fatalf("duplicate token must be rejected")
	}
	for _, name := range []string{"x", "y"} {
		if _, err := st.CreateMonitor(ctx, CreateMonitorParams{Name: name, Kind: monitor.KindTCP, Target: "127.0.0.1:1", Interval: time.Minute, Timeout: time.Second, TLSMode: monitor.TLSModeNone}); err != nil {
			t.Fatalf("create tcp monitor: %v", err)
		}
	}

	found, err := st.GetMonitorSnapshotByHeartbeatToken(ctx, a.Monitor.HeartbeatToken)
	if err != nil || found.Monitor.ID != first {
		t.Fatalf("lookup by token: %+v err=%v", found.Monitor, err)
	}
	for _, token := range []string{"", "nope"} {
		if _, err := st.GetMonitorSnapshotByHeartbeatToken(ctx, token); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("token %q: err = %v, want ErrNoRows", token, err)
		}
	}
}

func TestHeartbeatRecordAndRegenerate(t *testing.T) {
	ctx := context.Background()
	st := openHeartbeatTestStore(t)
	id, err := st.CreateMonitor(ctx, heartbeatParams("job"))
	if err != nil {
		t.Fatal(err)
	}
	before, _ := st.GetMonitorSnapshot(ctx, id)
	if before.Monitor.LastHeartbeatAt != nil || before.Monitor.LastHeartbeatFailed {
		t.Fatalf("new monitor must have no heartbeat: %+v", before.Monitor)
	}

	at := time.Now().UTC().Truncate(time.Second)
	token := before.Monitor.HeartbeatToken
	outcome, err := st.RecordHeartbeatPing(ctx, HeartbeatPingParams{MonitorID: id, Token: token, At: at, OK: false, MinSpacing: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if !outcome.Recorded || !outcome.Enabled || outcome.Repeat {
		t.Fatalf("unexpected ping outcome: %+v", outcome)
	}
	after, _ := st.GetMonitorSnapshot(ctx, id)
	if after.Monitor.LastHeartbeatAt == nil || !after.Monitor.LastHeartbeatAt.Equal(at) || !after.Monitor.LastHeartbeatFailed {
		t.Fatalf("heartbeat not stored: %+v", after.Monitor)
	}

	token, err = st.RegenerateHeartbeatToken(ctx, id)
	if err != nil || token == before.Monitor.HeartbeatToken {
		t.Fatalf("regenerate: %q err=%v", token, err)
	}
	if _, err := st.GetMonitorSnapshotByHeartbeatToken(ctx, before.Monitor.HeartbeatToken); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("old token must stop working, err=%v", err)
	}
	if _, err := st.GetMonitorSnapshotByHeartbeatToken(ctx, token); err != nil {
		t.Fatalf("new token must work: %v", err)
	}

	tcp, _ := st.CreateMonitor(ctx, CreateMonitorParams{Name: "t", Kind: monitor.KindTCP, Target: "127.0.0.1:1", Interval: time.Minute, Timeout: time.Second, TLSMode: monitor.TLSModeNone})
	if _, err := st.RegenerateHeartbeatToken(ctx, tcp); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("non-heartbeat monitor: err = %v", err)
	}
}

func TestHeartbeatUpdateKeepsOrClearsToken(t *testing.T) {
	ctx := context.Background()
	st := openHeartbeatTestStore(t)
	id, _ := st.CreateMonitor(ctx, heartbeatParams("job"))
	orig, _ := st.GetMonitorSnapshot(ctx, id)

	params := heartbeatParams("job renamed")
	params.Interval = time.Hour
	if err := st.UpdateMonitor(ctx, UpdateMonitorParams{ID: id, CreateMonitorParams: params}); err != nil {
		t.Fatal(err)
	}
	kept, _ := st.GetMonitorSnapshot(ctx, id)
	if kept.Monitor.HeartbeatToken != orig.Monitor.HeartbeatToken || kept.Monitor.Interval != time.Hour {
		t.Fatalf("update must keep the token: %+v", kept.Monitor)
	}

	tcp := CreateMonitorParams{Name: "job", Kind: monitor.KindTCP, Target: "127.0.0.1:1", Interval: time.Minute, Timeout: time.Second, TLSMode: monitor.TLSModeNone, Enabled: true}
	if err := st.UpdateMonitor(ctx, UpdateMonitorParams{ID: id, CreateMonitorParams: tcp}); err != nil {
		t.Fatal(err)
	}
	if cleared, _ := st.GetMonitorSnapshot(ctx, id); cleared.Monitor.HeartbeatToken != "" {
		t.Fatalf("switching away from heartbeat must clear the token")
	}

	// Switching an existing monitor to heartbeat issues a token.
	if err := st.UpdateMonitor(ctx, UpdateMonitorParams{ID: id, CreateMonitorParams: heartbeatParams("job")}); err != nil {
		t.Fatal(err)
	}
	if issued, _ := st.GetMonitorSnapshot(ctx, id); len(issued.Monitor.HeartbeatToken) != 43 {
		t.Fatalf("switching to heartbeat must issue a token")
	}
}

func TestHeartbeatValidation(t *testing.T) {
	ctx := context.Background()
	st := openHeartbeatTestStore(t)

	short := heartbeatParams("short")
	short.Interval = 30 * time.Second
	if _, err := st.CreateMonitor(ctx, short); err == nil {
		t.Fatalf("period below 60s must be rejected")
	}
	negative := heartbeatParams("neg")
	negative.Timeout = -time.Second
	if _, err := st.CreateMonitor(ctx, negative); err == nil {
		t.Fatalf("negative grace must be rejected")
	}
	noGrace := heartbeatParams("zero")
	noGrace.Timeout = 0
	if _, err := st.CreateMonitor(ctx, noGrace); err != nil {
		t.Fatalf("zero grace must be allowed: %v", err)
	}
	remote := heartbeatParams("remote")
	remote.ExecutorKind, remote.ExecutorRef = "remote", "node-1"
	id, err := st.CreateMonitor(ctx, remote)
	if err != nil {
		t.Fatalf("executor is forced to local: %v", err)
	}
	if snap, _ := st.GetMonitorSnapshot(ctx, id); snap.Monitor.ExecutorKind != "local" {
		t.Fatalf("executor = %q", snap.Monitor.ExecutorKind)
	}
	if err := st.UpdateMonitorTarget(ctx, id, "https://example.com"); err == nil {
		t.Fatalf("heartbeat monitors have no editable target")
	}
}

func TestHeartbeatSlugReserved(t *testing.T) {
	if !IsReservedTenantSlug("hb") || !IsReservedTenantSlug("HB") {
		t.Fatalf("hb must be a reserved tenant slug")
	}
}

func heartbeatTokenOf(t *testing.T, st *Store, id int64) string {
	t.Helper()
	snap, err := st.GetMonitorSnapshot(context.Background(), id)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	return snap.Monitor.HeartbeatToken
}

func recordHeartbeatPing(t *testing.T, st *Store, id int64, token string, at time.Time, ok bool) HeartbeatPingOutcome {
	t.Helper()
	outcome, err := st.RecordHeartbeatPing(context.Background(), HeartbeatPingParams{
		MonitorID: id, Token: token, At: at, OK: ok, MinSpacing: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("record heartbeat ping: %v", err)
	}
	return outcome
}

func TestHeartbeatLatePingStoresMissedWindow(t *testing.T) {
	ctx := context.Background()
	st := openHeartbeatTestStore(t)
	params := heartbeatParams("late")
	params.Interval, params.Timeout = time.Minute, 0
	id, err := st.CreateMonitor(ctx, params)
	if err != nil {
		t.Fatal(err)
	}
	token := heartbeatTokenOf(t, st, id)
	now := time.Now().UTC()
	oldPing := now.Add(-2 * time.Hour)

	if outcome := recordHeartbeatPing(t, st, id, token, oldPing, true); outcome.MissedWindow != nil || !outcome.Recorded {
		t.Fatalf("first ping must not report an outage: %+v", outcome)
	}

	outcome := recordHeartbeatPing(t, st, id, token, now, true)
	if !outcome.Recorded || outcome.MissedWindow == nil {
		t.Fatalf("late ping must store the missed window: %+v", outcome)
	}
	missed := *outcome.MissedWindow
	if missed.Status != monitor.StatusDown || !missed.CheckedAt.Equal(oldPing.Add(time.Minute)) {
		t.Fatalf("missed window = %+v, want down at %s", missed, oldPing.Add(time.Minute))
	}
	if !strings.Contains(missed.Message, "No heartbeat for") {
		t.Fatalf("missed window message = %q", missed.Message)
	}

	results, err := st.ListMonitorResults(ctx, id, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Status != monitor.StatusDown {
		t.Fatalf("stored results = %+v, want the missed down result", results)
	}
	snap, _ := st.GetMonitorSnapshot(ctx, id)
	if snap.Monitor.LastHeartbeatAt == nil || !snap.Monitor.LastHeartbeatAt.Equal(now) {
		t.Fatalf("ping time not advanced: %+v", snap.Monitor.LastHeartbeatAt)
	}

	// The next ping is inside the window: no second outage.
	if outcome := recordHeartbeatPing(t, st, id, token, now.Add(time.Second), true); outcome.MissedWindow != nil {
		t.Fatalf("ping inside the window reported an outage: %+v", outcome.MissedWindow)
	}
}

func TestHeartbeatMissedWindowUsesMaintenanceAtCheckTime(t *testing.T) {
	ctx := context.Background()
	st := openHeartbeatTestStore(t)
	params := heartbeatParams("late-maintenance")
	params.Group = "jobs"
	params.Interval, params.Timeout = time.Minute, 0
	id, err := st.CreateMonitor(ctx, params)
	if err != nil {
		t.Fatal(err)
	}
	token := heartbeatTokenOf(t, st, id)
	now := time.Now().UTC()
	oldPing := now.Add(-2 * time.Hour)
	recordHeartbeatPing(t, st, id, token, oldPing, true)
	missedAt := oldPing.Add(time.Minute)
	if _, err := st.CreateMaintenanceWindow(ctx, monitor.MaintenanceWindow{
		Title: "job maintenance", StartsAt: missedAt.Add(-time.Minute), EndsAt: missedAt.Add(time.Minute),
		Scope: monitor.MaintenanceScopeGroups, Groups: []string{"jobs"},
	}); err != nil {
		t.Fatal(err)
	}

	outcome := recordHeartbeatPing(t, st, id, token, now, true)
	if outcome.MissedWindow == nil {
		t.Fatal("late ping did not store a missed window")
	}
	if !outcome.MissedWindow.CheckedAt.Equal(missedAt) || !outcome.MissedWindow.InMaintenance {
		t.Fatalf("missed window = %+v, want maintenance at %v", *outcome.MissedWindow, missedAt)
	}
	results, err := st.ListMonitorResults(ctx, id, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || !results[0].InMaintenance {
		t.Fatalf("stored results = %+v, want one maintenance result", results)
	}
	rollups, err := st.ListMonitorHourlyRollupsForMonitorSince(ctx, id, oldPing.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(rollups) != 1 || rollups[0].TotalChecks != 1 || rollups[0].MaintenanceChecks != 1 || rollups[0].DownChecks != 0 || rollups[0].EffectiveChecks() != 0 {
		t.Fatalf("rollups = %+v, want only a maintenance check", rollups)
	}
}

func TestHeartbeatFirstPingAfterInitialDeadline(t *testing.T) {
	ctx := context.Background()
	st := openHeartbeatTestStore(t)
	params := heartbeatParams("never")
	params.Interval, params.Timeout = time.Minute, 0
	id, err := st.CreateMonitor(ctx, params)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	created := now.Add(-10 * time.Minute)
	if _, err := st.db.ExecContext(ctx, `UPDATE monitors SET created_at = ?, updated_at = ? WHERE id = ?`, created, created, id); err != nil {
		t.Fatal(err)
	}

	outcome := recordHeartbeatPing(t, st, id, heartbeatTokenOf(t, st, id), now, true)
	if outcome.MissedWindow == nil || !outcome.MissedWindow.CheckedAt.Equal(created.Add(time.Minute)) {
		t.Fatalf("first ping after the initial deadline = %+v", outcome.MissedWindow)
	}
}

func TestHeartbeatPingIsMonotonicAndSuppressesRepeats(t *testing.T) {
	ctx := context.Background()
	st := openHeartbeatTestStore(t)
	id, err := st.CreateMonitor(ctx, heartbeatParams("monotonic"))
	if err != nil {
		t.Fatal(err)
	}
	token := heartbeatTokenOf(t, st, id)
	base := time.Now().UTC()

	if outcome := recordHeartbeatPing(t, st, id, token, base, true); !outcome.Recorded || outcome.Repeat {
		t.Fatalf("first ping = %+v", outcome)
	}
	if err := st.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, CheckedAt: base, Status: monitor.StatusUp}); err != nil {
		t.Fatalf("save first ping result: %v", err)
	}
	// An older ping that arrives late must not move the state backwards.
	if outcome := recordHeartbeatPing(t, st, id, token, base.Add(-time.Second), false); outcome.Recorded {
		t.Fatalf("older ping must not be recorded: %+v", outcome)
	}
	snap, _ := st.GetMonitorSnapshot(ctx, id)
	if !snap.Monitor.LastHeartbeatAt.Equal(base) || snap.Monitor.LastHeartbeatFailed {
		t.Fatalf("older ping changed the state: %+v", snap.Monitor)
	}

	// Same outcome inside the spacing window: acknowledged but not stored again.
	if outcome := recordHeartbeatPing(t, st, id, token, base.Add(time.Second), true); !outcome.Recorded || !outcome.Repeat {
		t.Fatalf("repeat ping = %+v, want recorded repeat", outcome)
	}
	// A different outcome is never a repeat.
	if outcome := recordHeartbeatPing(t, st, id, token, base.Add(1500*time.Millisecond), false); !outcome.Recorded || outcome.Repeat {
		t.Fatalf("changed outcome = %+v", outcome)
	}
	if outcome := recordHeartbeatPing(t, st, id, token, base.Add(1200*time.Millisecond), true); outcome.Recorded {
		t.Fatalf("out of order ping after the failure must not be recorded: %+v", outcome)
	}
	snap, _ = st.GetMonitorSnapshot(ctx, id)
	if !snap.Monitor.LastHeartbeatFailed {
		t.Fatalf("out of order ping cleared the failure flag")
	}
}

func TestHeartbeatPingRequiresCurrentTokenAndKind(t *testing.T) {
	ctx := context.Background()
	st := openHeartbeatTestStore(t)
	id, err := st.CreateMonitor(ctx, heartbeatParams("token"))
	if err != nil {
		t.Fatal(err)
	}
	token := heartbeatTokenOf(t, st, id)
	now := time.Now().UTC()

	if outcome := recordHeartbeatPing(t, st, id, "wrong-token", now, true); outcome.Recorded {
		t.Fatalf("wrong token must not record")
	}
	if _, err := st.RegenerateHeartbeatToken(ctx, id); err != nil {
		t.Fatal(err)
	}
	if outcome := recordHeartbeatPing(t, st, id, token, now, true); outcome.Recorded {
		t.Fatalf("revoked token must not record")
	}

	fresh := heartbeatTokenOf(t, st, id)
	if outcome := recordHeartbeatPing(t, st, id, fresh, now, true); !outcome.Recorded {
		t.Fatalf("current token must record")
	}
	tcp := CreateMonitorParams{Name: "token", Kind: monitor.KindTCP, Target: "127.0.0.1:1", Interval: time.Minute, Timeout: time.Second, TLSMode: monitor.TLSModeNone, Enabled: true}
	if err := st.UpdateMonitor(ctx, UpdateMonitorParams{ID: id, CreateMonitorParams: tcp}); err != nil {
		t.Fatal(err)
	}
	if outcome := recordHeartbeatPing(t, st, id, fresh, now.Add(time.Second), true); outcome.Recorded {
		t.Fatalf("ping after a kind switch must not record")
	}
}

func TestHeartbeatConcurrentPingsStayMonotonic(t *testing.T) {
	ctx := context.Background()
	st := openHeartbeatTestStore(t)
	id, err := st.CreateMonitor(ctx, heartbeatParams("concurrent"))
	if err != nil {
		t.Fatal(err)
	}
	token := heartbeatTokenOf(t, st, id)
	base := time.Now().UTC()

	const pings = 12
	var wg sync.WaitGroup
	results := make([]HeartbeatPingOutcome, pings)
	for i := 0; i < pings; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			at := base.Add(time.Duration(i) * time.Millisecond)
			outcome, err := st.RecordHeartbeatPing(ctx, HeartbeatPingParams{
				MonitorID: id, Token: token, At: at, OK: i%2 == 0, MinSpacing: 0,
			})
			if err != nil {
				t.Errorf("ping %d: %v", i, err)
				return
			}
			results[i] = outcome
		}(i)
	}
	wg.Wait()

	recorded := 0
	for _, outcome := range results {
		if outcome.Recorded {
			recorded++
		}
	}
	if recorded == 0 {
		t.Fatalf("no ping was recorded")
	}
	snap, _ := st.GetMonitorSnapshot(ctx, id)
	want := base.Add(time.Duration(pings-1) * time.Millisecond)
	if snap.Monitor.LastHeartbeatAt == nil || !snap.Monitor.LastHeartbeatAt.Equal(want) {
		t.Fatalf("last heartbeat = %v, want the newest %v", snap.Monitor.LastHeartbeatAt, want)
	}
}

func TestHeartbeatResumeAndKindSwitchRebase(t *testing.T) {
	ctx := context.Background()
	st := openHeartbeatTestStore(t)
	params := heartbeatParams("resume")
	params.Interval, params.Timeout = time.Minute, 0
	id, err := st.CreateMonitor(ctx, params)
	if err != nil {
		t.Fatal(err)
	}
	token := heartbeatTokenOf(t, st, id)
	now := time.Now().UTC()

	// An ancient ping must not turn the pause into an outage on resume.
	recordHeartbeatPing(t, st, id, token, now.Add(-30*time.Minute), true)
	if err := st.SetMonitorEnabled(ctx, id, false); err != nil {
		t.Fatal(err)
	}
	if err := st.SetMonitorEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	snap, _ := st.GetMonitorSnapshot(ctx, id)
	if snap.Monitor.LastHeartbeatAt != nil {
		t.Fatalf("stale ping survived the resume: %+v", snap.Monitor.LastHeartbeatAt)
	}

	// A ping that arrived during the pause and is still inside the window is kept.
	recordHeartbeatPing(t, st, id, token, time.Now().UTC(), true)
	if err := st.SetMonitorEnabled(ctx, id, false); err != nil {
		t.Fatal(err)
	}
	if err := st.SetMonitorEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	snap, _ = st.GetMonitorSnapshot(ctx, id)
	if snap.Monitor.LastHeartbeatAt == nil {
		t.Fatalf("recent ping was dropped on resume")
	}

	// Switching away from and back to the heartbeat kind starts a fresh window.
	if err := st.SetMonitorEnabled(ctx, id, false); err != nil {
		t.Fatal(err)
	}
	recordHeartbeatPing(t, st, id, token, time.Now().UTC(), true)
	tcp := CreateMonitorParams{Name: "resume", Kind: monitor.KindTCP, Target: "127.0.0.1:1", Interval: time.Minute, Timeout: time.Second, TLSMode: monitor.TLSModeNone, Enabled: true}
	if err := st.UpdateMonitor(ctx, UpdateMonitorParams{ID: id, CreateMonitorParams: tcp}); err != nil {
		t.Fatal(err)
	}
	if snap, _ := st.GetMonitorSnapshot(ctx, id); snap.Monitor.LastHeartbeatAt != nil {
		t.Fatalf("kind switch away must clear the heartbeat state")
	}
	if err := st.UpdateMonitor(ctx, UpdateMonitorParams{ID: id, CreateMonitorParams: heartbeatParams("resume")}); err != nil {
		t.Fatal(err)
	}
	snap, _ = st.GetMonitorSnapshot(ctx, id)
	if snap.Monitor.LastHeartbeatAt != nil || snap.Monitor.LastHeartbeatFailed {
		t.Fatalf("kind switch back must start fresh: %+v", snap.Monitor)
	}
}

func TestHeartbeatRepeatRequiresPersistedPreviousResult(t *testing.T) {
	ctx := context.Background()
	st := openHeartbeatTestStore(t)
	id, err := st.CreateMonitor(ctx, heartbeatParams("retry"))
	if err != nil {
		t.Fatal(err)
	}
	token := heartbeatTokenOf(t, st, id)
	base := time.Now().UTC()

	first := recordHeartbeatPing(t, st, id, token, base, true)
	if !first.Recorded || first.Repeat {
		t.Fatalf("first ping = %+v", first)
	}
	// The first request committed its ping but failed before saving its result. A rapid retry
	// must be processed rather than acknowledged as a repeat.
	retryAt := base.Add(time.Second)
	retry := recordHeartbeatPing(t, st, id, token, retryAt, true)
	if !retry.Recorded || retry.Repeat {
		t.Fatalf("retry after missing result = %+v, want a processed non-repeat", retry)
	}
	if err := st.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, CheckedAt: retryAt, Status: monitor.StatusUp}); err != nil {
		t.Fatalf("save retry result: %v", err)
	}
	repeat := recordHeartbeatPing(t, st, id, token, retryAt.Add(500*time.Millisecond), true)
	if !repeat.Recorded || !repeat.Repeat {
		t.Fatalf("repeat with a persisted previous result = %+v, want suppression", repeat)
	}
}

func TestHeartbeatEqualTimestampDownRecordsIncident(t *testing.T) {
	ctx := context.Background()
	st := openHeartbeatTestStore(t)
	id, err := st.CreateMonitor(ctx, heartbeatParams("equal"))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	if err := st.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, CheckedAt: at, Status: monitor.StatusUp, Message: "up"}); err != nil {
		t.Fatal(err)
	}
	snapshot, err := st.GetMonitorSnapshot(ctx, id)
	if err != nil {
		t.Fatal(err)
	}

	dispatcher := monitor.NewDispatcher(nil, st)
	down := monitor.Result{MonitorID: id, CheckedAt: at, Status: monitor.StatusDown, Message: "down"}
	if !dispatcher.ProcessResult(ctx, snapshot, down) {
		t.Fatal("equal-timestamp down was not processed")
	}
	advanced, err := st.MonitorResultAdvancesLatest(ctx, id, at)
	if err != nil || !advanced {
		t.Fatalf("equal timestamp advances latest = %v, err=%v; want true", advanced, err)
	}
	open, err := st.CountOpenIncidents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if open != 1 {
		t.Fatalf("open incidents after equal-timestamp down = %d, want 1", open)
	}
	if snap, _ := st.GetMonitorSnapshot(ctx, id); snap.LastResult == nil || snap.LastResult.Status != monitor.StatusDown {
		t.Fatalf("latest result = %+v, want down", snap.LastResult)
	}
}

func TestHeartbeatMissedWindowAtLatestTimestampStillAlerts(t *testing.T) {
	ctx := context.Background()
	st := openHeartbeatTestStore(t)
	params := heartbeatParams("equal-missed-window")
	params.Interval, params.Timeout = time.Minute, 0
	id, err := st.CreateMonitor(ctx, params)
	if err != nil {
		t.Fatal(err)
	}
	token := heartbeatTokenOf(t, st, id)
	oldPing := time.Now().UTC().Add(-2 * time.Hour)
	recordHeartbeatPing(t, st, id, token, oldPing, true)
	deadline := oldPing.Add(time.Minute)
	if err := st.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, CheckedAt: deadline, Status: monitor.StatusUp, Message: "still up at deadline"}); err != nil {
		t.Fatal(err)
	}
	before, err := st.GetMonitorSnapshot(ctx, id)
	if err != nil {
		t.Fatal(err)
	}

	outcome := recordHeartbeatPing(t, st, id, token, oldPing.Add(2*time.Hour), true)
	if outcome.MissedWindow == nil {
		t.Fatal("missed-window down at the latest result timestamp was suppressed")
	}
	if !outcome.MissedWindow.CheckedAt.Equal(deadline) {
		t.Fatalf("missed-window time = %s, want %s", outcome.MissedWindow.CheckedAt, deadline)
	}
	dispatcher := monitor.NewDispatcher(nil, st)
	if !dispatcher.ProcessStoredResult(ctx, before, *outcome.MissedWindow) {
		t.Fatal("missed-window result was not processed")
	}
	open, err := st.CountOpenIncidents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if open != 1 {
		t.Fatalf("open incidents after equal-timestamp missed window = %d, want 1", open)
	}
}

func TestHeartbeatStoredDownIsSuppressedByNewerRecovery(t *testing.T) {
	ctx := context.Background()
	st := openHeartbeatTestStore(t)
	params := heartbeatParams("stored-down-race")
	params.Interval, params.Timeout = time.Minute, 0
	id, err := st.CreateMonitor(ctx, params)
	if err != nil {
		t.Fatal(err)
	}
	token := heartbeatTokenOf(t, st, id)
	oldPing := time.Now().UTC().Add(-2 * time.Hour)
	recordHeartbeatPing(t, st, id, token, oldPing, true)
	if err := st.SaveMonitorResult(ctx, monitor.Result{MonitorID: id, CheckedAt: oldPing, Status: monitor.StatusUp}); err != nil {
		t.Fatal(err)
	}
	beforeA, err := st.GetMonitorSnapshot(ctx, id)
	if err != nil {
		t.Fatal(err)
	}

	lateAt := oldPing.Add(2 * time.Hour)
	outcomeA := recordHeartbeatPing(t, st, id, token, lateAt, true)
	if outcomeA.MissedWindow == nil {
		t.Fatal("request A did not store its missed-window down")
	}
	// Request B commits and dispatches a newer recovery while A is paused before dispatch.
	recoveryAt := lateAt.Add(time.Second)
	outcomeB, err := st.RecordHeartbeatPing(ctx, HeartbeatPingParams{MonitorID: id, Token: token, At: recoveryAt, OK: true})
	if err != nil || !outcomeB.Recorded {
		t.Fatalf("request B ping = %+v, err=%v", outcomeB, err)
	}
	beforeB, err := st.GetMonitorSnapshot(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	dispatcher := monitor.NewDispatcher(nil, st)
	recovery := monitor.Result{MonitorID: id, CheckedAt: recoveryAt, Status: monitor.StatusUp, Message: "recovered"}
	if !dispatcher.ProcessResult(ctx, beforeB, recovery) {
		t.Fatal("request B recovery was not processed")
	}

	if !dispatcher.ProcessStoredResult(ctx, beforeA, *outcomeA.MissedWindow) {
		t.Fatal("request A stale result was not acknowledged")
	}
	open, err := st.CountOpenIncidents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if open != 0 {
		t.Fatalf("delayed stale down reopened %d incidents after recovery", open)
	}
	if snap, _ := st.GetMonitorSnapshot(ctx, id); snap.LastResult == nil || snap.LastResult.Status != monitor.StatusUp {
		t.Fatalf("latest result after stale dispatch = %+v, want recovery", snap.LastResult)
	}
}

func TestHeartbeatEnableAndRebaseAreAtomic(t *testing.T) {
	ctx := context.Background()
	st := openHeartbeatTestStore(t)
	params := heartbeatParams("atomic-resume")
	params.Interval, params.Timeout = time.Minute, 0
	id, err := st.CreateMonitor(ctx, params)
	if err != nil {
		t.Fatal(err)
	}
	token := heartbeatTokenOf(t, st, id)
	oldPing := time.Now().UTC().Add(-30 * time.Minute)
	recordHeartbeatPing(t, st, id, token, oldPing, true)
	if err := st.SetMonitorEnabled(ctx, id, false); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `
CREATE TRIGGER fail_heartbeat_rebase
BEFORE UPDATE OF last_heartbeat_at ON monitors
WHEN NEW.last_heartbeat_at IS NULL
BEGIN
    SELECT RAISE(ABORT, 'forced rebase failure');
END`); err != nil {
		t.Fatal(err)
	}

	if err := st.SetMonitorEnabled(ctx, id, true); err == nil {
		t.Fatal("expected the forced rebase failure")
	}
	var enabled int
	var lastAt sql.NullTime
	if err := st.db.QueryRowContext(ctx, `SELECT enabled, last_heartbeat_at FROM monitors WHERE id = ?`, id).Scan(&enabled, &lastAt); err != nil {
		t.Fatal(err)
	}
	if enabled != 0 || !lastAt.Valid || !lastAt.Time.Equal(oldPing) {
		t.Fatalf("failed resume was not rolled back: enabled=%d last_heartbeat_at=%v", enabled, lastAt)
	}
}

func TestSaveHeartbeatResultRevalidatesMonitorGeneration(t *testing.T) {
	for _, mode := range []string{"current", "rotated", "paused", "newer"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			st := openHeartbeatTestStore(t)
			id, err := st.CreateMonitor(ctx, heartbeatParams("generation-"+mode))
			if err != nil {
				t.Fatal(err)
			}
			token := heartbeatTokenOf(t, st, id)
			at := time.Now().UTC()
			outcome, err := st.RecordHeartbeatPing(ctx, HeartbeatPingParams{MonitorID: id, Token: token, At: at, OK: true})
			if err != nil || !outcome.Recorded {
				t.Fatalf("record ping = %+v, err=%v", outcome, err)
			}

			switch mode {
			case "rotated":
				if _, err := st.RegenerateHeartbeatToken(ctx, id); err != nil {
					t.Fatal(err)
				}
			case "paused":
				if err := st.SetMonitorEnabled(ctx, id, false); err != nil {
					t.Fatal(err)
				}
			case "newer":
				newer, err := st.RecordHeartbeatPing(ctx, HeartbeatPingParams{MonitorID: id, Token: token, At: at.Add(time.Second), OK: false})
				if err != nil || !newer.Recorded {
					t.Fatalf("record newer ping = %+v, err=%v", newer, err)
				}
			}

			saved, err := st.SaveHeartbeatResult(ctx, monitor.Result{MonitorID: id, CheckedAt: at, Status: monitor.StatusUp}, token)
			if err != nil {
				t.Fatal(err)
			}
			wantSaved := mode == "current"
			if saved != wantSaved {
				t.Fatalf("saved = %v, want %v", saved, wantSaved)
			}
			results, err := st.ListMonitorResults(ctx, id, 10)
			if err != nil {
				t.Fatal(err)
			}
			wantResults := 0
			if wantSaved {
				wantResults = 1
			}
			if len(results) != wantResults {
				t.Fatalf("result rows = %d, want %d", len(results), wantResults)
			}
		})
	}
}

func TestHeartbeatDispatchSkipsSideEffectsAfterGenerationChange(t *testing.T) {
	for _, mode := range []string{"rotated", "paused"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			st := openHeartbeatTestStore(t)
			id, err := st.CreateMonitor(ctx, heartbeatParams("dispatch-generation-"+mode))
			if err != nil {
				t.Fatal(err)
			}
			token := heartbeatTokenOf(t, st, id)
			at := time.Now().UTC()
			outcome, err := st.RecordHeartbeatPing(ctx, HeartbeatPingParams{MonitorID: id, Token: token, At: at, OK: false})
			if err != nil || !outcome.Recorded {
				t.Fatalf("record ping = %+v, err=%v", outcome, err)
			}
			snapshot, err := st.GetMonitorSnapshot(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "rotated" {
				if _, err := st.RegenerateHeartbeatToken(ctx, id); err != nil {
					t.Fatal(err)
				}
			} else if err := st.SetMonitorEnabled(ctx, id, false); err != nil {
				t.Fatal(err)
			}

			dispatcher := monitor.NewDispatcher(nil, st)
			result := monitor.Result{MonitorID: id, CheckedAt: at, Status: monitor.StatusDown, Message: "failed"}
			if !dispatcher.ProcessHeartbeatResult(ctx, snapshot, result, token) {
				t.Fatal("a superseded generation should be acknowledged without side effects")
			}
			results, err := st.ListMonitorResults(ctx, id, 10)
			if err != nil {
				t.Fatal(err)
			}
			open, err := st.CountOpenIncidents(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if len(results) != 0 || open != 0 {
				t.Fatalf("superseded result caused side effects: results=%d open_incidents=%d", len(results), open)
			}
		})
	}
}

// Reactivating a tenant must not flood "no heartbeat" alerts for the offline time:
// the rebase clears ping state that lies before the monitor's own deadline and keeps
// pings that are still inside their window.
func TestRebaseStaleHeartbeatsOnReactivation(t *testing.T) {
	ctx := context.Background()
	st := openHeartbeatTestStore(t)

	staleID, err := st.CreateMonitor(ctx, heartbeatParams("stale"))
	if err != nil {
		t.Fatalf("create stale: %v", err)
	}
	freshID, err := st.CreateMonitor(ctx, heartbeatParams("fresh"))
	if err != nil {
		t.Fatalf("create fresh: %v", err)
	}
	// Deadline for 24h interval + 5m timeout is far beyond a day; stale lies before it.
	staleAt := time.Now().UTC().Add(-48 * time.Hour)
	freshAt := time.Now().UTC()
	if _, err := st.db.ExecContext(ctx, `UPDATE monitors SET last_heartbeat_at = ?, last_heartbeat_ok = 0 WHERE id IN (?, ?)`, staleAt, staleID, freshID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `UPDATE monitors SET last_heartbeat_at = ? WHERE id = ?`, freshAt, freshID); err != nil {
		t.Fatal(err)
	}

	if err := st.RebaseStaleHeartbeats(ctx); err != nil {
		t.Fatalf("rebase: %v", err)
	}

	var staleNull bool
	if err := st.db.QueryRowContext(ctx, `SELECT last_heartbeat_at IS NULL FROM monitors WHERE id = ?`, staleID).Scan(&staleNull); err != nil {
		t.Fatal(err)
	}
	if !staleNull {
		t.Fatal("stale heartbeat state was not rebased")
	}
	var freshNull bool
	if err := st.db.QueryRowContext(ctx, `SELECT last_heartbeat_at IS NULL FROM monitors WHERE id = ?`, freshID).Scan(&freshNull); err != nil {
		t.Fatal(err)
	}
	if freshNull {
		t.Fatal("fresh ping must be kept")
	}
}
