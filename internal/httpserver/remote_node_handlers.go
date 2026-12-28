package httpserver

import (
	"time"
	"unicode/utf8"
)

const (
	remoteNodeAccessTokenTTL       = 5 * time.Minute
	remoteNodeDefaultPollIntervalS = 20
	remoteNodeBootstrapBodyLimit   = 4 * 1024
	remoteNodePollBodyLimit        = 4 * 1024
	remoteNodeReportBodyLimit      = 512 * 1024
	remoteNodeReportMaxResults     = 100
	remoteNodeReportMaxMessageLen  = 1000
	// The agent buffers pending results and flushes them, so legitimate delays are
	// small; the rest of the window only tolerates clock skew between agent and
	// server. It used to be 24h, which allowed nodes to poison the history with a
	// full day of back-dated results.
	remoteNodeReportMaxPastSkew   = 2 * time.Hour
	remoteNodeReportMaxFutureSkew = 10 * time.Minute
	// remoteNodeReportMaxLatencyMS bounds latency_ms independently of the past-skew
	// window so that shrinking the skew does not silently change latency validation.
	// It keeps the previous effective limit (24h in milliseconds).
	remoteNodeReportMaxLatencyMS = int64((24 * time.Hour) / time.Millisecond)
	// remoteNodeReportProcessTimeout bounds storing and dispatching one report
	// after the node may already have disconnected.
	remoteNodeReportProcessTimeout = 2 * time.Minute
)

type remoteNodeBootstrapRequest struct {
	NodeID       string `json:"node_id"`
	BootstrapKey string `json:"bootstrap_key"`
}

type remoteNodePollRequest struct {
	AgentVersion string `json:"agent_version,omitempty"`
	// Optional poll telemetry (only sent by agents that saw "poll_telemetry"
	// advertised). Absent fields = old agent; nil keeps them distinguishable
	// from an honest zero.
	PendingResults   *int64 `json:"pending_results,omitempty"`
	SchedulerLagMS   *int64 `json:"scheduler_lag_ms,omitempty"`
	ChecksLastMinute *int64 `json:"checks_last_minute,omitempty"`
}

// telemetryValues resolves the optional telemetry fields. present reports
// whether the agent sent any of them.
func (p remoteNodePollRequest) telemetryValues() (pending, lagMS, checksLastMinute int64, present bool) {
	if p.PendingResults != nil {
		pending = *p.PendingResults
		present = true
	}
	if p.SchedulerLagMS != nil {
		lagMS = *p.SchedulerLagMS
		present = true
	}
	if p.ChecksLastMinute != nil {
		checksLastMinute = *p.ChecksLastMinute
		present = true
	}
	return pending, lagMS, checksLastMinute, present
}

type remoteNodeMonitorPayload struct {
	ID                 int64  `json:"id"`
	Name               string `json:"name"`
	Kind               string `json:"kind"`
	Target             string `json:"target"`
	IntervalSeconds    int    `json:"interval_seconds"`
	TimeoutSeconds     int    `json:"timeout_seconds"`
	TLSMode            string `json:"tls_mode"`
	ExpectedStatusCode *int   `json:"expected_status_code,omitempty"`
	ExpectedText       string `json:"expected_text,omitempty"`
	HTTPMethod         string `json:"http_method,omitempty"`
	RequestHeaders     string `json:"request_headers,omitempty"`
	RequestBody        string `json:"request_body,omitempty"`
	JSONPath           string `json:"json_path,omitempty"`
	JSONPathExpected   string `json:"json_path_expected,omitempty"`
	CheckMode          string `json:"check_mode,omitempty"`
	PromQuery          string `json:"prom_query,omitempty"`
	PromExpectedValue  string `json:"prom_expected_value,omitempty"`
	PromComparison     string `json:"prom_comparison,omitempty"`
	GRPCService        string `json:"grpc_service,omitempty"`
	NotifyOnRecovery   bool   `json:"notify_on_recovery"`
	// Retry/cert fields are consumed by newer agents (snake_case, omitempty);
	// older agents ignore them because they decode leniently.
	RetryCount           int    `json:"retry_count,omitempty"`
	RetryIntervalSeconds int    `json:"retry_interval_seconds,omitempty"`
	CertWarningDays      int    `json:"cert_warning_days,omitempty"`
	CheckHash            string `json:"check_hash,omitempty"`
}

type remoteNodeReportRequest struct {
	Results []remoteNodeResultPayload `json:"results"`
}

type remoteNodeResultPayload struct {
	MonitorID        int64   `json:"monitor_id"`
	CheckedAt        string  `json:"checked_at"`
	Status           string  `json:"status"`
	LatencyMS        int64   `json:"latency_ms"`
	Message          string  `json:"message"`
	HTTPStatusCode   *int    `json:"http_status_code,omitempty"`
	TLSValid         *bool   `json:"tls_valid,omitempty"`
	TLSNotAfter      *string `json:"tls_not_after,omitempty"`
	TLSDaysRemaining *int    `json:"tls_days_remaining,omitempty"`
	CheckHash        string  `json:"check_hash,omitempty"`
}

// Stable, small rejection reasons for the report response; agents log them.
const (
	remoteNodeRejectUnknownMonitor    = "unknown_monitor"
	remoteNodeRejectNotAssigned       = "not_assigned"
	remoteNodeRejectOutsideTimeWindow = "outside_time_window"
	remoteNodeRejectStale             = "stale"
	remoteNodeRejectInvalid           = "invalid"
)

type remoteNodeReportRejection struct {
	MonitorID int64  `json:"monitor_id"`
	Reason    string `json:"reason"`
}

// truncateAtRune cuts s to at most limit bytes without splitting a UTF-8 rune
// in half: plain byte slicing can leave invalid UTF-8 that later breaks the UI
// and JSON encoding.
func truncateAtRune(s string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if len(s) <= limit {
		return s
	}
	s = s[:limit]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
