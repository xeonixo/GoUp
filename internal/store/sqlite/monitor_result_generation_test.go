package sqlite

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"goup/internal/monitor"
)

type generationTestNotifier struct {
	mu          sync.Mutex
	endpointID  int64
	transitions []monitor.Transition
}

func (n *generationTestNotifier) Enabled() bool     { return true }
func (n *generationTestNotifier) EndpointID() int64 { return n.endpointID }
func (n *generationTestNotifier) EventType() string { return "generation_test" }
func (n *generationTestNotifier) Notify(_ context.Context, transition monitor.Transition) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.transitions = append(n.transitions, transition)
	return nil
}

func (n *generationTestNotifier) captured() []monitor.Transition {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]monitor.Transition(nil), n.transitions...)
}

func generationMonitorParams(name string) CreateMonitorParams {
	return CreateMonitorParams{
		Name: name, Kind: monitor.KindTCP, Target: "127.0.0.1:1",
		Interval: time.Minute, Timeout: time.Second, Enabled: true,
		TLSMode: monitor.TLSModeNone, NotifyOnRecovery: true,
		CertWarningDays: 7, ConfirmAfter: 1,
	}
}

func newGenerationFixture(t *testing.T) (context.Context, *Store, int64, CreateMonitorParams, monitor.Snapshot, time.Time, *generationTestNotifier) {
	t.Helper()
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	endpointID, err := st.EnsureSystemNotificationEndpoint(ctx, "generation-test", "generation-test", `{}`, true)
	if err != nil {
		t.Fatalf("create endpoint: %v", err)
	}
	params := generationMonitorParams("api")
	id, err := st.CreateMonitor(ctx, params)
	if err != nil {
		t.Fatalf("create monitor: %v", err)
	}
	baseline := monitor.Result{MonitorID: id, CheckedAt: time.Now().UTC().Add(-time.Minute), Status: monitor.StatusUp}
	if err := st.SaveMonitorResult(ctx, baseline); err != nil {
		t.Fatalf("save baseline: %v", err)
	}
	if err := st.SetMonitorAnnouncedStatus(ctx, id, monitor.StatusUp); err != nil {
		t.Fatalf("announce baseline: %v", err)
	}
	snapshot, err := st.GetMonitorSnapshot(ctx, id)
	if err != nil {
		t.Fatalf("load snapshot: %v", err)
	}
	started := time.Now().UTC()
	return ctx, st, id, params, snapshot, started, &generationTestNotifier{endpointID: endpointID}
}

func TestProcessResultDiscardsResultFromOldMonitorGeneration(t *testing.T) {
	for _, tc := range []struct {
		name        string
		edit        func(context.Context, *Store, int64) error
		wantResults int
	}{
		{name: "paused", edit: func(ctx context.Context, st *Store, id int64) error {
			return st.SetMonitorEnabled(ctx, id, false)
		}, wantResults: 1},
		{name: "target edited before local or buffered remote save", edit: func(ctx context.Context, st *Store, id int64) error {
			return st.UpdateMonitorTarget(ctx, id, "127.0.0.1:2")
		}, wantResults: 1},
		{name: "deleted", edit: func(ctx context.Context, st *Store, id int64) error {
			return st.DeleteMonitor(ctx, id)
		}, wantResults: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, st, id, _, snapshot, started, notifier := newGenerationFixture(t)
			if err := tc.edit(ctx, st, id); err != nil {
				t.Fatalf("edit monitor: %v", err)
			}
			dispatcher := monitor.NewDispatcher(nil, st, notifier)
			dispatcher.ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started, Status: monitor.StatusDown, Message: "old target failed"})

			var results int
			if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM monitor_results WHERE monitor_id = ?`, id).Scan(&results); err != nil {
				t.Fatalf("count results: %v", err)
			}
			if results != tc.wantResults {
				t.Errorf("stored results = %d, want %d; stale result was not discarded", results, tc.wantResults)
			}
			if captured := notifier.captured(); len(captured) != 0 {
				t.Errorf("stale result sent notifications: %+v", captured)
			}
			open, err := st.CountOpenIncidents(ctx)
			if err != nil {
				t.Fatalf("count incidents: %v", err)
			}
			if open != 0 {
				t.Errorf("stale result left %d open incidents", open)
			}
		})
	}
}

func TestProcessResultDiscardsRemoteResultWithOldCheckHash(t *testing.T) {
	ctx, st, id, _, snapshot, started, notifier := newGenerationFixture(t)
	oldHash := snapshot.Monitor.CheckSettingsHash()
	if err := st.UpdateMonitorTarget(ctx, id, "127.0.0.1:2"); err != nil {
		t.Fatalf("edit target: %v", err)
	}
	current, err := st.GetMonitorSnapshot(ctx, id)
	if err != nil {
		t.Fatalf("load current snapshot: %v", err)
	}
	monitor.NewDispatcher(nil, st, notifier).ProcessResult(ctx, current, monitor.Result{
		MonitorID: id, CheckedAt: started, Status: monitor.StatusDown, CheckHash: oldHash,
	})

	var results int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM monitor_results WHERE monitor_id = ?`, id).Scan(&results); err != nil {
		t.Fatalf("count results: %v", err)
	}
	if results != 1 {
		t.Errorf("stored results = %d, want only the baseline", results)
	}
	if captured := notifier.captured(); len(captured) != 0 {
		t.Errorf("stale remote result sent notifications: %+v", captured)
	}
}

func TestProcessResultKeepsResultAfterMetadataOnlyEdits(t *testing.T) {
	t.Run("name and group", func(t *testing.T) {
		ctx, st, id, params, snapshot, started, notifier := newGenerationFixture(t)
		params.Name = "renamed"
		params.Group = "new-group"
		if err := st.UpdateMonitor(ctx, UpdateMonitorParams{ID: id, CreateMonitorParams: params}); err != nil {
			t.Fatalf("rename monitor: %v", err)
		}
		monitor.NewDispatcher(nil, st, notifier).ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started, Status: monitor.StatusDown})
		assertGenerationResultStored(t, ctx, st, id)
		if captured := notifier.captured(); len(captured) != 1 {
			t.Errorf("notifications = %d, want one", len(captured))
		}
	})

	t.Run("sort order", func(t *testing.T) {
		ctx, st, id, _, snapshot, started, notifier := newGenerationFixture(t)
		otherID, err := st.CreateMonitor(ctx, generationMonitorParams("other"))
		if err != nil {
			t.Fatalf("create other monitor: %v", err)
		}
		if err := st.ReorderMonitors(ctx, []int64{otherID, id}); err != nil {
			t.Fatalf("reorder monitors: %v", err)
		}
		monitor.NewDispatcher(nil, st, notifier).ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started, Status: monitor.StatusDown})
		assertGenerationResultStored(t, ctx, st, id)
		if captured := notifier.captured(); len(captured) != 1 {
			t.Errorf("notifications = %d, want one", len(captured))
		}
	})

	t.Run("mute", func(t *testing.T) {
		ctx, st, id, _, snapshot, started, notifier := newGenerationFixture(t)
		until := time.Now().UTC().Add(time.Hour)
		if _, err := st.SetMonitorsMutedUntil(ctx, []int64{id}, &until); err != nil {
			t.Fatalf("mute monitor: %v", err)
		}
		monitor.NewDispatcher(nil, st, notifier).ProcessResult(ctx, snapshot, monitor.Result{MonitorID: id, CheckedAt: started, Status: monitor.StatusDown})
		assertGenerationResultStored(t, ctx, st, id)
	})
}

func assertGenerationResultStored(t *testing.T, ctx context.Context, st *Store, id int64) {
	t.Helper()
	var results int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM monitor_results WHERE monitor_id = ?`, id).Scan(&results); err != nil {
		t.Fatalf("count results: %v", err)
	}
	if results != 2 {
		t.Errorf("stored results = %d, want baseline and current result", results)
	}
}

func TestCheckSettingsHashAcrossMonitorLoadingPaths(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	newParams := func(kind monitor.Kind, target string, tlsMode monitor.TLSMode) CreateMonitorParams {
		params := CreateMonitorParams{
			Name: string(kind), ExecutorKind: "remote", ExecutorRef: "node-1",
			Kind: kind, Target: target, Interval: time.Minute, Timeout: 5 * time.Second,
			Enabled: true, TLSMode: tlsMode, NotifyOnRecovery: true,
			RetryCount: 2, RetryInterval: 3 * time.Second, CertWarningDays: 30,
			ConfirmAfter: 2, RemindEveryMinutes: 15,
		}
		if kind == monitor.KindHeartbeat {
			params.ExecutorKind, params.ExecutorRef = "local", ""
			params.Interval, params.Timeout = 24*time.Hour, 5*time.Minute
		}
		return params
	}
	var tests []CreateMonitorParams
	add := func(params CreateMonitorParams) { tests = append(tests, params) }

	params := newParams(monitor.KindHTTPS, "https://example.com/health", monitor.TLSModeTLS)
	status := 201
	params.ExpectedStatusCode = &status
	params.ExpectedText = "ok"
	params.HTTPMethod = "POST"
	params.RequestHeaders = "X-Test: value"
	params.RequestBody = `{"ping":true}`
	params.JSONPath = "$.status"
	params.JSONPathExpected = "ok"
	params.CheckMode = monitor.CheckModeHTTP
	add(params)
	params = newParams(monitor.KindTCP, "127.0.0.1:443", monitor.TLSModeTLS)
	add(params)
	params = newParams(monitor.KindICMP, "127.0.0.1", monitor.TLSModeNone)
	add(params)
	params = newParams(monitor.KindSMTP, "mail.example.com:587", monitor.TLSModeSTARTTLS)
	add(params)
	params = newParams(monitor.KindIMAP, "mail.example.com:993", monitor.TLSModeTLS)
	add(params)
	params = newParams(monitor.KindDNS, "example.com", monitor.TLSModeNone)
	params.ExpectedText = "192.0.2.1"
	add(params)
	params = newParams(monitor.KindSDNS, "example.com|a|https://dns.example/dns-query", monitor.TLSMode("doh"))
	params.ExpectedText = "192.0.2.1"
	add(params)
	params = newParams(monitor.KindUDP, "127.0.0.1:53", monitor.TLSMode("dns"))
	params.ExpectedText = "192.0.2.1"
	add(params)
	params = newParams(monitor.KindWhois, "example.com", monitor.TLSModeNone)
	add(params)
	params = newParams(monitor.KindHeartbeat, HeartbeatTarget, monitor.TLSModeNone)
	add(params)
	params = newParams(monitor.KindPrometheus, "https://prom.example.com", monitor.TLSModeTLS)
	params.PromQuery = `up{job="api"}`
	params.PromExpectedValue = "1"
	params.PromComparison = monitor.PromComparisonGTE
	add(params)
	params = newParams(monitor.KindGRPC, "127.0.0.1:50051", monitor.TLSModeTLS)
	params.GRPCService = "api.v1.Service"
	add(params)
	params = newParams(monitor.KindHTTPS, "https://example.com/health", monitor.TLSMode(" TLS "))
	params.Name = "https-whitespace"
	params.RequestHeaders = "X-Test: value"
	add(params)

	for _, populated := range tests {
		for _, empty := range []bool{false, true} {
			params := populated
			mode := "populated"
			if empty {
				mode = "empty"
				params.ExpectedStatusCode = nil
				params.ExpectedText = ""
				params.HTTPMethod = ""
				params.RequestHeaders = ""
				params.RequestBody = ""
				params.JSONPath = ""
				params.JSONPathExpected = ""
				params.CheckMode = ""
				params.PromExpectedValue = ""
				params.PromComparison = ""
				params.GRPCService = ""
				params.NotifyOnRecovery = false
				params.RetryCount = 0
				params.RetryInterval = 0
				params.CertWarningDays = 0
				params.ConfirmAfter = 0
				params.RemindEveryMinutes = 0
			}
			t.Run(params.Name+"/"+mode, func(t *testing.T) {
				params.Name = params.Name + "-" + mode
				id, err := st.CreateMonitor(ctx, params)
				if err != nil {
					t.Fatalf("create monitor: %v", err)
				}
				if strings.HasPrefix(params.Name, "https-whitespace") {
					// Older versions stored the kind as it was sent.
					if _, err := st.db.ExecContext(ctx, `UPDATE monitors SET kind = ' https ' WHERE id = ?`, id); err != nil {
						t.Fatal(err)
					}
				}
				assigned, err := st.ListMonitorsByExecutor(ctx, params.ExecutorKind, params.ExecutorRef)
				if err != nil {
					t.Fatalf("list assignments: %v", err)
				}
				var assignedMonitor *monitor.Monitor
				for i := range assigned {
					if assigned[i].ID == id {
						assignedMonitor = &assigned[i]
					}
				}
				if assignedMonitor == nil {
					t.Fatal("created monitor is missing from its executor assignment")
				}
				want := assignedMonitor.CheckSettingsHash()
				check := func(path string, item monitor.Monitor) {
					t.Helper()
					if got := item.CheckSettingsHash(); got != want {
						t.Errorf("%s hash = %s, assignment hash = %s\nassignment: %+v\nloaded: %+v", path, got, want, *assignedMonitor, item)
					}
				}

				snapshot, err := st.GetMonitorSnapshot(ctx, id)
				if err != nil {
					t.Fatalf("get snapshot: %v", err)
				}
				check("GetMonitorSnapshot", snapshot.Monitor)
				snapshots, err := st.ListMonitorSnapshots(ctx)
				if err != nil {
					t.Fatalf("list snapshots: %v", err)
				}
				for _, item := range snapshots {
					if item.Monitor.ID == id {
						check("ListMonitorSnapshots", item.Monitor)
					}
				}
				byIDs, err := st.ListMonitorSnapshotsByIDs(ctx, []int64{id})
				if err != nil || len(byIDs) != 1 {
					t.Fatalf("list snapshots by IDs = %d, %v", len(byIDs), err)
				}
				check("ListMonitorSnapshotsByIDs", byIDs[0].Monitor)
				rows, err := st.db.QueryContext(ctx, monitorSnapshotFallbackSelect+"WHERE id = ?", id)
				if err != nil {
					t.Fatalf("query fallback snapshot: %v", err)
				}
				fallback, err := scanMonitorSnapshotFallbackRows(rows)
				if err != nil || len(fallback) != 1 {
					t.Fatalf("scan fallback snapshot = %d, %v", len(fallback), err)
				}
				check("fallback snapshot", fallback[0].Monitor)

				saved, err := st.SaveMonitorResultIfCurrent(ctx, monitor.Result{MonitorID: id, CheckedAt: time.Now().UTC(), Status: monitor.StatusUp}, want)
				if err != nil || !saved {
					t.Fatalf("save with assignment hash = %v, %v", saved, err)
				}
			})
		}
	}
}
