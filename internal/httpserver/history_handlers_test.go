package httpserver

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"goup/internal/monitor"
	store "goup/internal/store/sqlite"
)

func TestAggregateDailyLatency(t *testing.T) {
	day1 := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	day2 := day1.Add(24 * time.Hour)
	rollups := []store.MonitorHourlyRollup{
		{HourBucket: day1.Add(1 * time.Hour), TotalChecks: 60, UpChecks: 60, LatencySumMS: 6000, LatencyMinMS: 50, LatencyMaxMS: 300},
		// One down check drags the stored minimum to 0 ms; it must not become the daily minimum.
		{HourBucket: day1.Add(2 * time.Hour), TotalChecks: 60, UpChecks: 59, DownChecks: 1, LatencySumMS: 5900, LatencyMinMS: 0, LatencyMaxMS: 120},
		{HourBucket: day2.Add(5 * time.Hour), TotalChecks: 60, DownChecks: 60},
	}

	points := aggregateDailyLatency(rollups, day2.Add(6*time.Hour))
	if len(points) != 2 {
		t.Fatalf("expected 2 daily points, got %d", len(points))
	}

	first := points[0]
	if first.CheckedAt != "2026-03-01T12:00:00Z" {
		t.Fatalf("unexpected day stamp %q", first.CheckedAt)
	}
	if first.TotalChecks != 120 || first.UpChecks != 119 || first.DownChecks != 1 || first.LatencyChecks != 119 {
		t.Fatalf("unexpected check counts: %+v", first)
	}
	if first.LatencyMS != 100 || first.LatencyMinMS != 50 || first.LatencyMaxMS != 300 {
		t.Fatalf("unexpected latency aggregate: %+v", first)
	}
	if first.Status != "degraded" {
		t.Fatalf("expected degraded day, got %q", first.Status)
	}

	second := points[1]
	if second.Status != "down" || second.LatencyChecks != 0 || second.LatencyMS != 0 {
		t.Fatalf("unexpected fully down day: %+v", second)
	}
}

func TestAggregateDailyLatencyExcludesFutureBuckets(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 30, 0, 0, time.UTC)
	currentHour := now.Truncate(time.Hour)
	rollups := []store.MonitorHourlyRollup{
		{HourBucket: currentHour.Add(-time.Hour), TotalChecks: 1, UpChecks: 1, LatencySumMS: 100, LatencyMinMS: 100, LatencyMaxMS: 100},
		{HourBucket: currentHour.Add(time.Hour), TotalChecks: 1, DownChecks: 1},
	}

	points := aggregateDailyLatency(rollups, now)
	if len(points) != 1 || points[0].TotalChecks != 1 || points[0].UpChecks != 1 || points[0].DownChecks != 0 {
		t.Fatalf("points = %+v, want only the current up check", points)
	}
}

func TestAppMuxRegistersMonitorDetailRoute(t *testing.T) {
	// Registering "/monitors/{id}" next to the literal /monitors/... routes must not panic.
	s := &Server{}
	if s.buildAppMux() == nil {
		t.Fatalf("expected app mux")
	}
}

func TestFormatIncidentDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{
		30 * time.Second:              "<1m",
		61 * time.Second:              "1m",
		2*time.Hour + 5*time.Minute:   "2h 5m",
		26*time.Hour + 10*time.Minute: "1d 2h",
	} {
		if got := formatIncidentDuration(d); got != want {
			t.Errorf("formatIncidentDuration(%s) = %q, want %q", d, got, want)
		}
	}
}

func openRollupSourceTestStore(t *testing.T) (*store.Store, int64, *sql.DB) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "tenant.db")
	appStore, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = appStore.Close() })
	monitorID, err := appStore.CreateMonitor(ctx, store.CreateMonitorParams{
		Name: "Web", Kind: monitor.KindTCP, Target: "127.0.0.1:9",
		Interval: time.Minute, Timeout: time.Second, Enabled: true, TLSMode: monitor.TLSModeNone,
	})
	if err != nil {
		t.Fatalf("create monitor: %v", err)
	}
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw store: %v", err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	return appStore, monitorID, raw
}

func TestWriteAggregatedLatencyHistoryUsesDailyRollups(t *testing.T) {
	ctx := context.Background()
	appStore, monitorID, raw := openRollupSourceTestStore(t)
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -200)
	for _, result := range []monitor.Result{
		{MonitorID: monitorID, CheckedAt: day.Add(time.Hour), Status: monitor.StatusUp, Latency: 100 * time.Millisecond},
		{MonitorID: monitorID, CheckedAt: day.Add(2 * time.Hour), Status: monitor.StatusUp, Latency: 300 * time.Millisecond},
		{MonitorID: monitorID, CheckedAt: day.Add(3 * time.Hour), Status: monitor.StatusDown},
	} {
		if err := appStore.SaveMonitorResult(ctx, result); err != nil {
			t.Fatalf("save result: %v", err)
		}
	}

	hourly, err := appStore.ListMonitorHourlyRollupsForMonitorSince(ctx, monitorID, day)
	if err != nil {
		t.Fatalf("list hourly rollups: %v", err)
	}
	wantPoints := aggregateDailyLatency(hourly, day.Add(4*time.Hour))
	if len(wantPoints) != 1 || wantPoints[0].LatencyMS != 200 || wantPoints[0].Status != "degraded" {
		t.Fatalf("unexpected hourly expectation: %+v", wantPoints)
	}
	if _, err := raw.ExecContext(ctx, `DELETE FROM monitor_hourly_rollups WHERE monitor_id = ?`, monitorID); err != nil {
		t.Fatalf("delete hourly rollups: %v", err)
	}
	daily, err := appStore.ListMonitorDailyRollupsForMonitorSince(ctx, monitorID, day)
	if err != nil || len(daily) != 1 {
		t.Fatalf("list daily rollups: %v (%d items)", err, len(daily))
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/monitors/latency-history?range=365d", nil)
	(&Server{}).writeAggregatedLatencyHistory(rec, req, appStore, monitorID, "365d", 365)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		OK         bool                     `json:"ok"`
		MonitorID  int64                    `json:"monitor_id"`
		Range      string                   `json:"range"`
		Aggregated bool                     `json:"aggregated"`
		AverageMS  int                      `json:"average_ms"`
		Points     []aggregatedLatencyPoint `json:"points"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !payload.OK || !payload.Aggregated || payload.MonitorID != monitorID || payload.Range != "365d" {
		t.Fatalf("unexpected metadata: %+v", payload)
	}
	if payload.AverageMS != 200 {
		t.Fatalf("average_ms = %d, want 200", payload.AverageMS)
	}
	if !reflect.DeepEqual(payload.Points, wantPoints) {
		t.Fatalf("daily points = %+v, want hourly-equivalent %+v", payload.Points, wantPoints)
	}
}
