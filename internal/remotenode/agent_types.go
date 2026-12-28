package remotenode

import (
	"time"
)

type bootstrapRequest struct {
	NodeID       string `json:"node_id"`
	BootstrapKey string `json:"bootstrap_key"`
}

type bootstrapResponse struct {
	OK                  bool   `json:"ok"`
	AccessToken         string `json:"access_token"`
	AccessTokenExpires  string `json:"access_token_expires"`
	PollIntervalSeconds int    `json:"poll_interval_seconds"`
	// ServerTime is an optional RFC3339 timestamp used to detect clock skew;
	// older control planes do not send it.
	ServerTime string `json:"server_time,omitempty"`
	// Features is the optional capability list advertised by newer control
	// planes; older servers never send it (empty = no extra features).
	Features []string `json:"features,omitempty"`
}

type pollResponse struct {
	OK                  bool                  `json:"ok"`
	AccessToken         string                `json:"access_token"`
	AccessTokenExpires  string                `json:"access_token_expires"`
	PollIntervalSeconds int                   `json:"poll_interval_seconds"`
	AssignedMonitors    []assignedMonitorSpec `json:"assigned_monitors"`
	// ServerTime is an optional RFC3339 timestamp used to detect clock skew;
	// older control planes do not send it.
	ServerTime string `json:"server_time,omitempty"`
	// Features is the optional capability list advertised by newer control
	// planes; older servers never send it (empty = no extra features).
	Features []string `json:"features,omitempty"`
	// AssignmentHash is the SHA-256 hex hash of the full assignment list the
	// server computed this turn. The agent only echoes it back; it never
	// computes a hash itself. Absent on older servers.
	AssignmentHash string `json:"assignment_hash,omitempty"`
	// AssignmentsUnchanged is sent by newer servers when the request hash
	// matched: the agent then keeps its current assignment list. Absent on
	// older servers.
	AssignmentsUnchanged *bool `json:"assignments_unchanged,omitempty"`
}

type assignedMonitorSpec struct {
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
	// RetryCount, RetryIntervalSeconds and CertWarningDays are optional fields
	// added by newer control planes. When absent (older server), their zero
	// values preserve the previous behavior: no retries and the default
	// certificate warning threshold.
	RetryCount           int    `json:"retry_count,omitempty"`
	RetryIntervalSeconds int    `json:"retry_interval_seconds,omitempty"`
	CertWarningDays      int    `json:"cert_warning_days,omitempty"`
	CheckHash            string `json:"check_hash,omitempty"`
}

type reportRequest struct {
	Results []reportResult `json:"results"`
}

type reportResponse struct {
	OK bool `json:"ok"`
	// Accepted/Received are sent by newer control planes; older servers only
	// return ok (+accepted).
	Accepted int               `json:"accepted,omitempty"`
	Received int               `json:"received,omitempty"`
	Rejected []reportRejection `json:"rejected,omitempty"`
}

type reportRejection struct {
	MonitorID int64  `json:"monitor_id"`
	Reason    string `json:"reason"`
}

type reportResult struct {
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

type remoteScheduleState struct {
	interval time.Duration
	nextDue  time.Time
	inFlight bool
}
