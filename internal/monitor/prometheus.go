package monitor

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxPrometheusBodyBytes = 1024 * 1024

// PromComparison values for prometheus threshold assertions.
const (
	PromComparisonEQ  = "eq"
	PromComparisonNE  = "ne"
	PromComparisonGT  = "gt"
	PromComparisonGTE = "gte"
	PromComparisonLT  = "lt"
	PromComparisonLTE = "lte"
)

// PrometheusChecker queries Prometheus' instant-query HTTP API and asserts the
// returned scalar/vector sample against a threshold from config_json.
type PrometheusChecker struct {
	lookupIP    httpLookupIPFunc
	dialContext httpDialContextFunc
}

type prometheusAPIResponse struct {
	Status    string `json:"status"`
	ErrorType string `json:"errorType"`
	Error     string `json:"error"`
	Data      struct {
		ResultType string          `json:"resultType"`
		Result     json.RawMessage `json:"result"`
	} `json:"data"`
}

type prometheusVectorSample struct {
	Value []any `json:"value"`
}

func (c PrometheusChecker) Check(ctx context.Context, item Monitor) (result Result) {
	startedAt := time.Now()
	checkedAt := startedAt.UTC()
	result = Result{
		MonitorID: item.ID,
		CheckedAt: checkedAt,
		Status:    StatusDown,
	}
	defer func() {
		result.Latency = time.Since(startedAt)
	}()

	checkCtx, cancel := withHTTPMonitorTimeout(ctx, item.Timeout)
	defer cancel()

	queryURL, err := buildPrometheusQueryURL(item.Target, item.PromQuery)
	if err != nil {
		result.Message = sanitizeMonitorText(err.Error(), 512)
		return result
	}
	queryURL = asciiURL(queryURL)
	comparison := NormalizePromComparison(item.PromComparison)
	if comparison == "" {
		result.Message = fmt.Sprintf("unsupported prometheus comparison %q", sanitizeMonitorText(strings.TrimSpace(item.PromComparison), 128))
		return result
	}

	var expected *float64
	expectedRaw := strings.TrimSpace(item.PromExpectedValue)
	if expectedRaw != "" {
		parsedExpected, parseErr := strconv.ParseFloat(expectedRaw, 64)
		if parseErr != nil {
			result.Message = fmt.Sprintf("invalid expected_value %q", sanitizeMonitorText(expectedRaw, 256))
			return result
		}
		if math.IsNaN(parsedExpected) || math.IsInf(parsedExpected, 0) {
			result.Message = fmt.Sprintf("invalid expected_value %q: value must be finite", sanitizeMonitorText(expectedRaw, 256))
			return result
		}
		expected = &parsedExpected
	}

	securityMode, verifyCertificate, family := ParseHTTPSTLSMode(item.TLSMode)
	if !IsValidHTTPSTLSMode(item.TLSMode) {
		result.Message = fmt.Sprintf("invalid prometheus TLS mode %q", sanitizeMonitorText(string(item.TLSMode), 128))
		return result
	}
	if schemeErr := validateHTTPSMonitorScheme(queryURL, securityMode); schemeErr != nil {
		result.Message = schemeErr.Error()
		return result
	}
	parsedQueryURL, err := url.Parse(queryURL)
	if err != nil || parsedQueryURL == nil {
		result.Message = "invalid prometheus query URL"
		return result
	}
	host := strings.TrimSpace(parsedQueryURL.Hostname())
	if host == "" {
		result.Message = "invalid prometheus query URL: missing host"
		return result
	}

	if family == TCPAddressFamilyDual && net.ParseIP(host) == nil {
		v4Attempt, v6Attempt, resolveErr := runHTTPDualStackAttempts(
			checkCtx, item.ID, checkedAt, host, c.lookupIP,
			func(network string) httpFamilyAttempt {
				attempt := c.checkTargetAttempt(checkCtx, item, queryURL, comparison, expected, checkedAt, securityMode, verifyCertificate, network)
				if attempt.contextCut && !callerContextCut(ctx, checkCtx) {
					attempt.contextCut = false
				}
				return attempt
			},
		)
		if resolveErr != nil {
			result.Message = "prometheus query failed: " + sanitizeMonitorText(resolveErr.Error(), 512)
			return result
		}
		return aggregateHTTPDualStack(item.ID, checkedAt, startedAt, "prometheus query", v4Attempt, v6Attempt)
	}

	network, networkErr := httpsDialNetwork(host, family)
	if networkErr != nil {
		result.Message = fmt.Sprintf("prometheus query failed: %v", networkErr)
		return result
	}
	return c.checkTargetAttempt(checkCtx, item, queryURL, comparison, expected, checkedAt, securityMode, verifyCertificate, network).result
}

func (c PrometheusChecker) checkTargetAttempt(
	ctx context.Context,
	item Monitor,
	queryURL string,
	comparison string,
	expected *float64,
	checkedAt time.Time,
	securityMode TLSMode,
	verifyCertificate bool,
	network string,
) (attempt httpFamilyAttempt) {
	startedAt := time.Now()
	attempt.result = Result{
		MonitorID: item.ID,
		CheckedAt: checkedAt,
		Status:    StatusDown,
	}
	defer func() {
		attempt.result.Latency = time.Since(startedAt)
	}()

	if !IsValidHTTPSTLSMode(item.TLSMode) {
		attempt.result.Message = fmt.Sprintf("invalid prometheus TLS mode %q", sanitizeMonitorText(string(item.TLSMode), 128))
		return attempt
	}
	if schemeErr := validateHTTPSMonitorScheme(queryURL, securityMode); schemeErr != nil {
		attempt.result.Message = schemeErr.Error()
		return attempt
	}
	timeout := remainingHTTPMonitorTimeout(ctx, item.Timeout)
	if timeout <= 0 {
		attempt.contextCut = true
		attempt.result.Message = "prometheus query failed: " + httpContextError(ctx).Error()
		return attempt
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, queryURL, nil)
	if err != nil {
		attempt.result.Message = "invalid prometheus query URL: " + formatMonitorError(err)
		return attempt
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Del("Referer")

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	transport.TLSClientConfig = &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: securityMode != TLSModeNone && !verifyCertificate,
	}
	dialer := newMonitorDialer(timeout)
	var dialContext httpDialContextFunc = dialer.DialContext
	if c.dialContext != nil {
		dialContext = c.dialContext
	}
	transport.DialContext = func(ctx context.Context, dialNetwork, addr string) (net.Conn, error) {
		if network != "" {
			dialNetwork = network
		}
		return dialContext(ctx, dialNetwork, addr)
	}
	lastStatusCode := 0
	client := &http.Client{
		Timeout:   timeout,
		Transport: recordHTTPRoundTripStatus(transport, &lastStatusCode, nil),
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := client.Do(req)
	if err != nil {
		if isHTTPLocationParseError(err) && lastStatusCode >= 300 && lastStatusCode < 400 {
			attempt.result.HTTPStatusCode = &lastStatusCode
			attempt.result.Message = "prometheus query redirected"
			return attempt
		}
		attempt.contextCut, attempt.noAddresses = classifyHTTPAttemptError(ctx, err)
		attempt.result.Message = "prometheus query failed: " + formatMonitorError(err)
		return attempt
	}
	defer resp.Body.Close()
	attempt.result.HTTPStatusCode = &resp.StatusCode
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		attempt.result.Message = "prometheus query redirected"
		return attempt
	}
	if resp.StatusCode != http.StatusOK {
		attempt.result.Message = fmt.Sprintf("prometheus HTTP %d", resp.StatusCode)
		return attempt
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPrometheusBodyBytes+1))
	if err != nil {
		attempt.contextCut, _ = classifyHTTPAttemptError(ctx, err)
		attempt.result.Message = "prometheus response read failed: " + formatMonitorError(err)
		return attempt
	}
	if len(body) > maxPrometheusBodyBytes {
		attempt.result.Message = "prometheus response body exceeds 1 MiB"
		return attempt
	}
	attempt.result.Latency = time.Since(startedAt)

	var apiResp prometheusAPIResponse
	if err := json.Unmarshal(body, &apiResp); err != nil {
		attempt.result.Message = fmt.Sprintf("prometheus response is not JSON: %s", sanitizeMonitorText(err.Error(), 256))
		return attempt
	}
	if !strings.EqualFold(strings.TrimSpace(apiResp.Status), "success") {
		message := strings.TrimSpace(apiResp.Error)
		if message == "" {
			message = "query failed"
		}
		if apiResp.ErrorType != "" {
			message = fmt.Sprintf("prometheus %s: %s", apiResp.ErrorType, message)
		} else {
			message = fmt.Sprintf("prometheus error: %s", message)
		}
		attempt.result.Message = sanitizeMonitorText(message, 256)
		return attempt
	}

	value, err := extractPrometheusSample(apiResp.Data.ResultType, apiResp.Data.Result)
	if err != nil {
		attempt.result.Message = sanitizeMonitorText(err.Error(), 512)
		return attempt
	}
	if expected == nil {
		attempt.result.Status = StatusUp
		attempt.result.Message = fmt.Sprintf("prometheus %s=%g in %s", apiResp.Data.ResultType, value, formatLatency(attempt.result.Latency))
		return attempt
	}
	if !comparePrometheusValue(value, *expected, comparison) {
		attempt.result.Message = fmt.Sprintf("prometheus value %g not %s %g", value, comparison, *expected)
		return attempt
	}

	attempt.result.Status = StatusUp
	attempt.result.Message = fmt.Sprintf("prometheus %g %s %g in %s", value, comparison, *expected, formatLatency(attempt.result.Latency))
	return attempt
}

// NormalizePromComparison returns a canonical comparison operator, or "" when unsupported.
func NormalizePromComparison(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", PromComparisonEQ, "==", "=":
		return PromComparisonEQ
	case PromComparisonNE, "!=", "<>":
		return PromComparisonNE
	case PromComparisonGT, ">":
		return PromComparisonGT
	case PromComparisonGTE, ">=":
		return PromComparisonGTE
	case PromComparisonLT, "<":
		return PromComparisonLT
	case PromComparisonLTE, "<=":
		return PromComparisonLTE
	default:
		return ""
	}
}

// IsValidPromComparison reports whether raw is a supported comparison operator.
func IsValidPromComparison(raw string) bool {
	return NormalizePromComparison(raw) != ""
}

func buildPrometheusQueryURL(rawTarget, query string) (string, error) {
	target := strings.TrimSpace(rawTarget)
	if target == "" {
		return "", fmt.Errorf("prometheus target is required")
	}
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	parsed, err := url.Parse(target)
	if err != nil || parsed == nil || parsed.Host == "" || strings.TrimSpace(parsed.Hostname()) == "" {
		return "", fmt.Errorf("prometheus target must be a valid http(s) URL")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("prometheus target must use http or https")
	}

	query = strings.TrimSpace(query)
	if query == "" {
		query = strings.TrimSpace(parsed.Query().Get("query"))
	}
	if query == "" {
		return "", fmt.Errorf("prometheus query is required")
	}

	path := strings.TrimSuffix(parsed.Path, "/")
	switch {
	case strings.HasSuffix(path, "/api/v1/query"):
		// keep as-is
	case path == "" || path == "/":
		parsed.Path = "/api/v1/query"
	default:
		parsed.Path = path + "/api/v1/query"
	}

	values := parsed.Query()
	values.Set("query", query)
	parsed.RawQuery = values.Encode()
	return parsed.String(), nil
}

func extractPrometheusSample(resultType string, raw json.RawMessage) (float64, error) {
	resultType = strings.ToLower(strings.TrimSpace(resultType))
	switch resultType {
	case "scalar":
		var pair []any
		if err := json.Unmarshal(raw, &pair); err != nil {
			return 0, fmt.Errorf("prometheus scalar decode failed: %v", err)
		}
		return prometheusPairValue(pair)
	case "string":
		return 0, fmt.Errorf("prometheus string results are not supported; use a numeric query")
	case "vector":
		var samples []prometheusVectorSample
		if err := json.Unmarshal(raw, &samples); err != nil {
			return 0, fmt.Errorf("prometheus vector decode failed: %v", err)
		}
		if len(samples) != 1 {
			return 0, fmt.Errorf("prometheus query returned %d samples, expected exactly one", len(samples))
		}
		return prometheusPairValue(samples[0].Value)
	case "matrix":
		return 0, fmt.Errorf("prometheus matrix results are not supported; use an instant query")
	default:
		return 0, fmt.Errorf("unsupported prometheus result type %q", sanitizeMonitorText(resultType, 256))
	}
}

func prometheusPairValue(pair []any) (float64, error) {
	if len(pair) < 2 {
		return 0, fmt.Errorf("prometheus sample missing value")
	}
	var value float64
	switch typed := pair[1].(type) {
	case string:
		parsed, err := strconv.ParseFloat(strings.TrimSpace(typed), 64)
		if err != nil {
			return 0, fmt.Errorf("prometheus sample is not numeric: %q", sanitizeMonitorText(typed, 256))
		}
		value = parsed
	case float64:
		value = typed
	case json.Number:
		parsed, err := typed.Float64()
		if err != nil {
			return 0, fmt.Errorf("prometheus sample is not numeric: %v", err)
		}
		value = parsed
	default:
		return 0, fmt.Errorf("prometheus sample has unexpected type %T", pair[1])
	}
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return 0, fmt.Errorf("prometheus sample must be finite")
	}
	return value, nil
}

func comparePrometheusValue(got, expected float64, comparison string) bool {
	if math.IsNaN(got) || math.IsInf(got, 0) || math.IsNaN(expected) || math.IsInf(expected, 0) {
		return false
	}
	switch NormalizePromComparison(comparison) {
	case PromComparisonEQ:
		return got == expected
	case PromComparisonNE:
		return got != expected
	case PromComparisonGT:
		return got > expected
	case PromComparisonGTE:
		return got >= expected
	case PromComparisonLT:
		return got < expected
	case PromComparisonLTE:
		return got <= expected
	default:
		return false
	}
}
