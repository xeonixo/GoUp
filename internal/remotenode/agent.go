package remotenode

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"goup/internal/monitor"
	"goup/internal/version"
)

const (
	// reportBatchMaxResults matches the control-plane limit for results per
	// report request (httpserver.remoteNodeReportMaxResults).
	reportBatchMaxResults = 100
	// reportQueueCapacity bounds the in-memory pending buffer for unsent results.
	reportQueueCapacity = 100
	// defaultCheckTimeoutSeconds mirrors the local runner default when a monitor
	// has no timeout configured.
	defaultCheckTimeoutSeconds = 60
	// checkTimeoutGrace is added to the monitor timeout for the hang guard,
	// like the local runner.
	checkTimeoutGrace = 2 * time.Second
	// minServerPollSeconds clamps server-driven poll intervals.
	minServerPollSeconds = 5
	// maxPollBackoffFactor caps the exponential poll backoff after server errors.
	maxPollBackoffFactor = 5
	// reportFailureLogInterval rate-limits pending-buffer failure logs.
	reportFailureLogInterval = 30 * time.Second
	// capacityWarnInterval rate-limits worker-capacity warnings per monitor.
	capacityWarnInterval = 30 * time.Second
	// rejectedLogInterval rate-limits rejected-result reason logs.
	rejectedLogInterval = 10 * time.Minute
	// allRejectedErrorCycles is the number of consecutive fully-rejected report
	// cycles before the warning is escalated to an error log.
	allRejectedErrorCycles = 3
	// maxClockSkewWarn is the tolerated clock skew between agent and control plane.
	maxClockSkewWarn = 10 * time.Minute
	// bootstrapMaxAttempts bounds start/re-bootstrap attempts.
	bootstrapMaxAttempts = 5
	// maxBootstrapRetryDelay caps a single bootstrap retry backoff delay.
	maxBootstrapRetryDelay = 8 * time.Second
	// shutdownFlushTimeout bounds the final report flush during shutdown.
	shutdownFlushTimeout = 10 * time.Second
	// responseDecodeLimit bounds successful response bodies before decoding.
	responseDecodeLimit = 1 << 20
)

// bootstrapRetryBaseDelay and shutdownDrainTimeout are variables so tests can
// shorten them.
var (
	bootstrapRetryBaseDelay = time.Second
	shutdownDrainTimeout    = 5 * time.Second
)

// errTerminalAuth marks authentication failures that retrying cannot fix (the
// node was deleted or the bootstrap key is invalid). The agent process exits
// instead of looping forever.
var errTerminalAuth = errors.New("terminal authentication failure")

// httpStatusError is returned by postJSON for non-2xx responses so callers can
// branch on the status code via errors.As instead of matching error strings.
type httpStatusError struct {
	code       int
	body       string
	retryAfter time.Duration
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("http %d: %s", e.code, e.body)
}

func isAuthStatusError(err error) bool {
	var statusErr *httpStatusError
	return errors.As(err, &statusErr) &&
		(statusErr.code == http.StatusUnauthorized || statusErr.code == http.StatusForbidden)
}

// remoteCheckers is built once per process instead of once per check.
var remoteCheckers = map[monitor.Kind]monitor.Checker{
	monitor.KindHTTPS:      monitor.HTTPSChecker{},
	monitor.KindTCP:        monitor.TCPChecker{},
	monitor.KindICMP:       monitor.ICMPChecker{},
	monitor.KindSMTP:       monitor.SMTPChecker{},
	monitor.KindIMAP:       monitor.IMAPChecker{},
	monitor.KindDNS:        monitor.DNSChecker{},
	monitor.KindSDNS:       monitor.SDNSChecker{},
	monitor.KindUDP:        monitor.UDPChecker{},
	monitor.KindWhois:      monitor.WhoisChecker{},
	monitor.KindPrometheus: monitor.PrometheusChecker{},
	monitor.KindGRPC:       monitor.GRPCChecker{},
}

type Agent struct {
	cfg         Config
	logger      *slog.Logger
	httpClient  *http.Client
	tokenMu     sync.Mutex
	accessToken string
	pollSeconds int
	workerSem   chan struct{}
	workerWg    sync.WaitGroup
	scheduleMu  sync.Mutex
	schedule    map[int64]*remoteScheduleState
	assignments map[int64]assignedMonitorSpec
	// capacityWarn and unknownKinds are guarded by scheduleMu.
	capacityWarn map[int64]time.Time
	unknownKinds map[string]struct{}

	// results is the batch collector and pending buffer for report results.
	results reportQueue

	// The fields below are only touched from the Run goroutine (poll, bootstrap
	// and flush all run inside it).
	pollFailures      int
	pollNow           bool // a report was refused with 401/403: get a new token without waiting
	retryAfter        time.Duration
	allRejectedCycles int
	rejectedLog       map[string]time.Time
	lastReportFail    time.Time
	clockSkewWarned   bool
}

func New(cfg Config, logger *slog.Logger) (*Agent, error) {
	httpClient, err := newHTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	return &Agent{
		cfg:          cfg,
		logger:       logger,
		workerSem:    make(chan struct{}, 4),
		schedule:     make(map[int64]*remoteScheduleState),
		assignments:  make(map[int64]assignedMonitorSpec),
		capacityWarn: make(map[int64]time.Time),
		unknownKinds: make(map[string]struct{}),
		rejectedLog:  make(map[string]time.Time),
		results:      reportQueue{logger: logger},
		httpClient:   httpClient,
		pollSeconds:  cfg.InitialPollSeconds,
	}, nil
}

func (a *Agent) Run(ctx context.Context) error {
	if err := a.bootstrapWithRetry(ctx, bootstrapMaxAttempts); err != nil {
		return err
	}

	nextPoll := time.Now()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			a.drainAndFlush(ctx)
			return nil
		case now := <-ticker.C:
			if a.pollNow || !now.Before(nextPoll) {
				a.pollNow = false
				assigned, err := a.poll(ctx)
				if err != nil {
					if errors.Is(err, errTerminalAuth) {
						return err
					}
					a.pollFailures++
					a.logger.Error("poll failed", "error", err, "next_poll_in", a.currentPollInterval().String())
				} else {
					if a.pollFailures > 0 {
						a.logger.Info("poll recovered", "failed_polls", a.pollFailures)
					}
					a.pollFailures = 0
					a.updateAssignments(assigned, now.UTC())
				}
				nextPoll = now.Add(a.currentPollInterval())
			}
			a.dispatchDueChecks(ctx, now.UTC())
			a.flushReports(ctx)
		}
	}
}

// currentPollInterval applies exponential backoff (capped at maxPollBackoffFactor)
// after failed polls and honors a server-provided Retry-After header.
func (a *Agent) currentPollInterval() time.Duration {
	interval := time.Duration(a.pollSeconds) * time.Second
	if a.pollFailures > 0 {
		factor := 1 << min(a.pollFailures, 3)
		if factor > maxPollBackoffFactor {
			factor = maxPollBackoffFactor
		}
		interval *= time.Duration(factor)
	}
	if a.retryAfter > interval {
		interval = a.retryAfter
	}
	return interval
}

// drainAndFlush waits for in-flight checks (bounded) and flushes the pending
// report buffer one last time, even though the run context is already cancelled.
func (a *Agent) drainAndFlush(ctx context.Context) {
	drained := make(chan struct{})
	go func() {
		a.workerWg.Wait()
		close(drained)
	}()
	select {
	case <-drained:
	case <-time.After(shutdownDrainTimeout):
		a.logger.Warn("shutdown: timed out waiting for in-flight checks", "timeout", shutdownDrainTimeout.String())
	}
	flushCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownFlushTimeout)
	defer cancel()
	a.flushReports(flushCtx)
}

// bootstrapWithRetry retries transient bootstrap failures (network, 5xx, 429)
// with exponential backoff and jitter. A 401/403 answer is terminal: the node
// is deleted or the bootstrap key is invalid, so the error is returned wrapped
// in errTerminalAuth and the caller should exit instead of retrying forever.
func (a *Agent) bootstrapWithRetry(ctx context.Context, maxAttempts int) error {
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if attempt > 1 {
			if err := sleepContext(ctx, bootstrapRetryDelay(attempt-1)); err != nil {
				return err
			}
		}
		err := a.bootstrapOnce(ctx)
		if err == nil {
			return nil
		}
		lastErr = err
		if isAuthStatusError(err) {
			a.logger.Error("bootstrap rejected by control plane; node deleted or bootstrap key invalid", "error", err)
			return fmt.Errorf("%w: %w", errTerminalAuth, err)
		}
		a.logger.Warn("bootstrap attempt failed", "attempt", attempt, "max_attempts", maxAttempts, "error", err)
	}
	return fmt.Errorf("bootstrap failed after %d attempts: %w", maxAttempts, lastErr)
}

func bootstrapRetryDelay(attempt int) time.Duration {
	delay := bootstrapRetryBaseDelay << (attempt - 1)
	if delay > maxBootstrapRetryDelay {
		delay = maxBootstrapRetryDelay
	}
	jitter := time.Duration(rand.Int64N(int64(delay/2) + 1))
	return delay + jitter
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (a *Agent) bootstrapOnce(ctx context.Context) error {
	request := bootstrapRequest{NodeID: a.cfg.NodeID, BootstrapKey: a.cfg.BootstrapKey}
	var response bootstrapResponse
	if err := a.postJSON(ctx, a.nodeEndpointURL("/node/bootstrap"), "", request, &response); err != nil {
		return err
	}
	if !response.OK || strings.TrimSpace(response.AccessToken) == "" {
		return errors.New("bootstrap response without access token")
	}
	a.setToken(strings.TrimSpace(response.AccessToken))
	a.applyPollInterval(response.PollIntervalSeconds)
	a.checkClockSkew(response.ServerTime)
	a.logger.Info("bootstrap successful", "node_id", a.cfg.NodeID, "poll_seconds", a.pollSeconds)
	return nil
}

func (a *Agent) poll(ctx context.Context) ([]assignedMonitorSpec, error) {
	if a.token() == "" {
		if err := a.bootstrapWithRetry(ctx, bootstrapMaxAttempts); err != nil {
			return nil, err
		}
	}
	response, err := a.pollOnce(ctx)
	if err != nil {
		if isAuthStatusError(err) {
			// The token was rotated away or invalidated: re-bootstrap and retry
			// the missed poll once with the fresh token.
			if bootErr := a.bootstrapWithRetry(ctx, bootstrapMaxAttempts); bootErr != nil {
				return nil, bootErr
			}
			response, err = a.pollOnce(ctx)
		}
	}
	if err != nil {
		a.retryAfter = retryAfterFrom(err)
		return nil, err
	}
	a.retryAfter = 0
	if token := strings.TrimSpace(response.AccessToken); token != "" {
		a.setToken(token)
	}
	a.applyPollInterval(response.PollIntervalSeconds)
	a.checkClockSkew(response.ServerTime)
	return response.AssignedMonitors, nil
}

func (a *Agent) pollOnce(ctx context.Context) (pollResponse, error) {
	request := map[string]any{"agent_version": version.Version}
	var response pollResponse
	if err := a.postJSON(ctx, a.nodeEndpointURL("/node/poll"), a.token(), request, &response); err != nil {
		return pollResponse{}, err
	}
	return response, nil
}

func retryAfterFrom(err error) time.Duration {
	var statusErr *httpStatusError
	if errors.As(err, &statusErr) {
		return statusErr.retryAfter
	}
	return 0
}

// applyPollInterval adopts a server-driven poll interval, clamped to a minimum
// so a misconfigured control plane cannot hot-loop the agent.
func (a *Agent) applyPollInterval(seconds int) {
	if seconds <= 0 {
		return
	}
	if seconds < minServerPollSeconds {
		a.logger.Warn("server poll interval below minimum; clamping",
			"requested_seconds", seconds, "min_seconds", minServerPollSeconds)
		seconds = minServerPollSeconds
	}
	a.pollSeconds = seconds
}

// checkClockSkew warns once when the optional server_time response field shows
// a clock skew above the tolerated limit. Missing or unparseable values are
// ignored (older control planes do not send the field).
func (a *Agent) checkClockSkew(serverTime string) {
	if a.clockSkewWarned {
		return
	}
	raw := strings.TrimSpace(serverTime)
	if raw == "" {
		return
	}
	at, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return
	}
	skew := time.Since(at)
	if skew < 0 {
		skew = -skew
	}
	if skew > maxClockSkewWarn {
		a.clockSkewWarned = true
		a.logger.Warn("clock skew between agent and control plane exceeds limit",
			"skew", skew.Round(time.Second).String(), "limit", maxClockSkewWarn.String())
	}
}

func (a *Agent) token() string {
	a.tokenMu.Lock()
	defer a.tokenMu.Unlock()
	return a.accessToken
}

func (a *Agent) setToken(token string) {
	a.tokenMu.Lock()
	defer a.tokenMu.Unlock()
	a.accessToken = token
}

func (a *Agent) report(ctx context.Context, results []reportResult) error {
	if len(results) == 0 {
		return nil
	}
	request := reportRequest{Results: results}
	var response reportResponse
	if err := a.postJSON(ctx, a.nodeEndpointURL("/node/report"), a.token(), request, &response); err != nil {
		return err
	}
	a.evaluateReportResponse(response, len(results))
	return nil
}

// evaluateReportResponse tracks fully rejected report cycles: the first cycle
// logs a warning, repeated cycles escalate to an error log, success resets.
func (a *Agent) evaluateReportResponse(response reportResponse, sent int) {
	if response.Received > 0 && response.Accepted == 0 {
		a.allRejectedCycles++
		if a.allRejectedCycles >= allRejectedErrorCycles {
			a.logger.Error("control plane accepted no results across consecutive report cycles",
				"consecutive_cycles", a.allRejectedCycles, "sent", sent, "received", response.Received)
		} else {
			a.logger.Warn("control plane accepted no results",
				"consecutive_cycles", a.allRejectedCycles, "sent", sent, "received", response.Received)
		}
	} else {
		if a.allRejectedCycles > 0 {
			a.logger.Info("report acceptance recovered", "rejected_cycles", a.allRejectedCycles)
		}
		a.allRejectedCycles = 0
		if response.Accepted > 0 && len(response.Rejected) == 0 {
			a.rejectedLog = make(map[string]time.Time)
		}
	}
	a.logRejected(response.Rejected)
}

// logRejected logs rejection reasons rate-limited so a persistently rejecting
// control plane cannot spam the log.
func (a *Agent) logRejected(rejected []reportRejection) {
	if len(rejected) == 0 {
		return
	}
	now := time.Now()
	for _, item := range rejected {
		key := strconv.FormatInt(item.MonitorID, 10) + "|" + item.Reason
		if last, ok := a.rejectedLog[key]; ok && now.Sub(last) < rejectedLogInterval {
			continue
		}
		a.rejectedLog[key] = now
		a.logger.Warn("report result rejected by control plane",
			"monitor_id", item.MonitorID, "reason", item.Reason)
	}
}

// flushReports sends all queued results in batches of at most
// reportBatchMaxResults. On failure the batch is put back at the front of the
// queue and retried on the next tick.
func (a *Agent) flushReports(ctx context.Context) {
	if a.token() == "" {
		return // the next poll gets a new token
	}
	for {
		batch := a.results.take(reportBatchMaxResults)
		if len(batch) == 0 {
			return
		}
		if err := a.report(ctx, batch); err != nil {
			a.results.pushFront(batch...)
			if isAuthStatusError(err) {
				// The token expired while the control plane was away. Sending it
				// again would get this node locked out there for 15 minutes.
				a.setToken("")
				a.pollNow = true
			}
			if time.Since(a.lastReportFail) >= reportFailureLogInterval {
				a.lastReportFail = time.Now()
				a.logger.Error("report flush failed; results kept in pending buffer",
					"pending", a.results.len(), "error", err)
			}
			return
		}
	}
}

func (a *Agent) nodeEndpointURL(path string) string {
	return a.cfg.ControlPlaneURL + path
}

func (a *Agent) dispatchCheck(ctx context.Context, item assignedMonitorSpec) {
	a.scheduleMu.Lock()
	state := a.schedule[item.ID]
	if state == nil || state.inFlight {
		a.scheduleMu.Unlock()
		return
	}
	select {
	case a.workerSem <- struct{}{}:
	default:
		a.scheduleMu.Unlock()
		if now := time.Now(); now.Sub(a.capacityWarn[item.ID]) >= capacityWarnInterval {
			a.capacityWarn[item.ID] = now
			a.logger.Warn("remote monitor check delayed: worker capacity exhausted", "monitor_id", item.ID)
		}
		return
	}
	scheduledAt := state.nextDue
	state.inFlight = true
	state.nextDue = scheduledAt.Add(normalizedAssignedInterval(item))
	a.scheduleMu.Unlock()

	a.workerWg.Add(1)
	go func() {
		defer func() {
			<-a.workerSem
			a.scheduleMu.Lock()
			if state := a.schedule[item.ID]; state != nil {
				state.inFlight = false
			}
			a.scheduleMu.Unlock()
			a.workerWg.Done()
		}()
		result, ok := a.runCheck(ctx, item, scheduledAt)
		if !ok {
			return
		}
		a.results.push(result)
	}()
}

func (a *Agent) warnUnknownKindOnce(kind string, monitorID int64) {
	a.scheduleMu.Lock()
	defer a.scheduleMu.Unlock()
	if _, seen := a.unknownKinds[kind]; seen {
		return
	}
	a.unknownKinds[kind] = struct{}{}
	a.logger.Warn("no checker registered for monitor kind", "monitor_id", monitorID, "kind", kind)
}

func (a *Agent) runCheck(ctx context.Context, item assignedMonitorSpec, scheduledAt time.Time) (reportResult, bool) {
	kind := monitor.Kind(strings.TrimSpace(item.Kind))
	checker, ok := remoteCheckers[kind]
	if !ok {
		a.warnUnknownKindOnce(string(kind), item.ID)
		return reportResult{}, false
	}
	mon := buildMonitor(item, kind)
	timeout := mon.Timeout + checkTimeoutGrace

	result := a.runCheckerGuarded(ctx, checker, mon, timeout)
	result.CheckedAt = scheduledAt.UTC()

	if result.Status != monitor.StatusUp && item.RetryCount > 0 {
		for attempt := 0; attempt < item.RetryCount; attempt++ {
			if item.RetryIntervalSeconds > 0 {
				select {
				case <-time.After(time.Duration(item.RetryIntervalSeconds) * time.Second):
				case <-ctx.Done():
					return toReportResult(result), true
				}
			}
			retryResult := a.runCheckerGuarded(ctx, checker, mon, timeout)
			retryResult.CheckedAt = scheduledAt.UTC()
			result = retryResult
			if result.Status == monitor.StatusUp {
				break
			}
		}
	}
	return toReportResult(result), true
}

// runCheckerGuarded runs checker.Check with panic protection and a hang guard,
// mirroring the local runner (monitor.Runner.runChecker): a panicking or
// context-ignoring checker produces a synthetic down result instead of killing
// the worker slot (or the whole process).
func (a *Agent) runCheckerGuarded(ctx context.Context, checker monitor.Checker, mon monitor.Monitor, timeout time.Duration) monitor.Result {
	startedAt := time.Now()
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resultCh := make(chan monitor.Result, 1)

	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				resultCh <- monitor.Result{
					MonitorID: mon.ID,
					CheckedAt: time.Now().UTC(),
					Status:    monitor.StatusDown,
					Latency:   time.Since(startedAt),
					Message:   "monitor check failed unexpectedly",
				}
				a.logger.Error("remote monitor checker panicked", "monitor_id", mon.ID, "kind", mon.Kind, "panic", recovered)
			}
		}()
		resultCh <- checker.Check(runCtx, mon)
	}()

	select {
	case result := <-resultCh:
		return result
	case <-runCtx.Done():
		return monitor.Result{
			MonitorID: mon.ID,
			CheckedAt: time.Now().UTC(),
			Status:    monitor.StatusDown,
			Latency:   time.Since(startedAt),
			Message:   fmt.Sprintf("monitor check timed out after %s", timeout),
		}
	}
}

func buildMonitor(item assignedMonitorSpec, kind monitor.Kind) monitor.Monitor {
	timeout := item.TimeoutSeconds
	if timeout <= 0 {
		timeout = defaultCheckTimeoutSeconds
	}
	return monitor.Monitor{
		ID:                 item.ID,
		Name:               strings.TrimSpace(item.Name),
		Kind:               kind,
		Target:             strings.TrimSpace(item.Target),
		Timeout:            time.Duration(timeout) * time.Second,
		TLSMode:            monitor.TLSMode(strings.TrimSpace(item.TLSMode)),
		ExpectedStatusCode: item.ExpectedStatusCode,
		ExpectedText:       strings.TrimSpace(item.ExpectedText),
		HTTPMethod:         strings.TrimSpace(item.HTTPMethod),
		RequestHeaders:     strings.TrimSpace(item.RequestHeaders),
		RequestBody:        item.RequestBody,
		JSONPath:           strings.TrimSpace(item.JSONPath),
		JSONPathExpected:   strings.TrimSpace(item.JSONPathExpected),
		CheckMode:          strings.TrimSpace(item.CheckMode),
		PromQuery:          strings.TrimSpace(item.PromQuery),
		PromExpectedValue:  strings.TrimSpace(item.PromExpectedValue),
		PromComparison:     strings.TrimSpace(item.PromComparison),
		GRPCService:        strings.TrimSpace(item.GRPCService),
		RetryCount:         item.RetryCount,
		RetryInterval:      time.Duration(item.RetryIntervalSeconds) * time.Second,
		CertWarningDays:    item.CertWarningDays,
		Enabled:            true,
	}
}

func toReportResult(res monitor.Result) reportResult {
	payload := reportResult{
		MonitorID:        res.MonitorID,
		CheckedAt:        res.CheckedAt.UTC().Format(time.RFC3339),
		Status:           string(res.Status),
		LatencyMS:        res.Latency.Milliseconds(),
		Message:          strings.TrimSpace(res.Message),
		HTTPStatusCode:   res.HTTPStatusCode,
		TLSValid:         res.TLSValid,
		TLSDaysRemaining: res.TLSDaysRemaining,
	}
	if res.TLSNotAfter != nil {
		value := res.TLSNotAfter.UTC().Format(time.RFC3339)
		payload.TLSNotAfter = &value
	}
	return payload
}

func (a *Agent) postJSON(ctx context.Context, endpoint string, bearerToken string, requestBody any, responseBody any) error {
	payload, err := json.Marshal(requestBody)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	// A header, not a body field: servers up to v0.8 reject unknown body fields.
	req.Header.Set(version.NodeProtocolHeader, strconv.Itoa(version.NodeProtocol))
	if strings.TrimSpace(bearerToken) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(bearerToken))
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return &httpStatusError{
			code:       resp.StatusCode,
			body:       strings.TrimSpace(string(body)),
			retryAfter: parseRetryAfter(resp.Header.Get("Retry-After")),
		}
	}
	if responseBody == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, responseDecodeLimit)).Decode(responseBody)
}

func parseRetryAfter(raw string) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if seconds, err := strconv.Atoi(raw); err == nil && seconds >= 0 {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(raw); err == nil {
		if d := time.Until(at); d > 0 {
			return d
		}
	}
	return 0
}
