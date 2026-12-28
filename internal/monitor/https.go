package monitor

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
)

const (
	maxHTTPSBodyBytes         = 1024 * 1024
	defaultHTTPMonitorTimeout = 10 * time.Second
	maxHTTPSRedirectHops      = 5
)

var (
	errHTTPSRedirectDowngrade = errors.New("refusing HTTPS to HTTP redirect downgrade")
	errHTTPSRedirectHopCap    = errors.New("stopped after 5 redirect hops")
)

type httpLookupIPFunc func(ctx context.Context, network, host string) ([]net.IP, error)
type httpDialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)
type roundTripperFunc func(req *http.Request) (*http.Response, error)

func (fn roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

type HTTPSChecker struct {
	lookupIP    httpLookupIPFunc
	dialContext httpDialContextFunc
}

type httpFamilyAttempt struct {
	result      Result
	neutral     bool
	contextCut  bool
	noAddresses bool
}

func (c HTTPSChecker) Check(ctx context.Context, item Monitor) (result Result) {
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

	securityMode, verifyCertificate, family := ParseHTTPSTLSMode(item.TLSMode)
	if !IsValidHTTPSTLSMode(item.TLSMode) {
		result.Message = fmt.Sprintf("invalid HTTPS TLS mode %q", sanitizeMonitorText(string(item.TLSMode), 128))
		return result
	}
	item.Target = asciiURL(item.Target)
	parsedTarget, err := url.Parse(item.Target)
	if err != nil {
		result.Message = "invalid request target: " + formatMonitorError(err)
		return result
	}
	if parsedTarget == nil || parsedTarget.Host == "" {
		result.Message = "invalid request target: missing host"
		return result
	}
	host := strings.TrimSpace(parsedTarget.Hostname())
	if host == "" {
		result.Message = "invalid request target: missing host"
		return result
	}
	if schemeErr := validateHTTPSMonitorScheme(item.Target, securityMode); schemeErr != nil {
		result.Message = schemeErr.Error()
		return result
	}
	if validationErr := validateHTTPSMonitorRequest(item, securityMode); validationErr != nil {
		result.Message = validationErr.Error()
		return result
	}

	if family == TCPAddressFamilyDual && net.ParseIP(host) == nil {
		v4Attempt, v6Attempt, resolveErr := runHTTPDualStackAttempts(
			checkCtx, item.ID, checkedAt, host, c.lookupIP,
			func(network string) httpFamilyAttempt {
				attempt := c.checkTargetAttempt(checkCtx, item, checkedAt, securityMode, verifyCertificate, network)
				if attempt.contextCut && !callerContextCut(ctx, checkCtx) {
					attempt.contextCut = false
				}
				return attempt
			},
		)
		if resolveErr != nil {
			result.Message = "request failed: " + sanitizeMonitorText(resolveErr.Error(), 512)
			return result
		}
		return aggregateHTTPDualStack(item.ID, checkedAt, startedAt, "HTTP", v4Attempt, v6Attempt)
	}

	network, networkErr := httpsDialNetwork(host, family)
	if networkErr != nil {
		result.Message = fmt.Sprintf("request failed: %v", networkErr)
		return result
	}
	return c.checkTarget(checkCtx, item, checkedAt, securityMode, verifyCertificate, network)
}

func validateHTTPSMonitorRequest(item Monitor, securityMode TLSMode) error {
	if NormalizeHTTPSCheckMode(item.CheckMode) == CheckModeTLS && securityMode == TLSModeNone {
		return fmt.Errorf("TLS-only check requires an https:// target")
	}
	method := NormalizeHTTPSMethod(item.HTTPMethod)
	if method == "" {
		return fmt.Errorf("unsupported HTTP method %q", sanitizeMonitorText(strings.TrimSpace(item.HTTPMethod), 128))
	}
	if item.ExpectedStatusCode != nil && (*item.ExpectedStatusCode < 200 || *item.ExpectedStatusCode > 599) {
		return fmt.Errorf("expected HTTP status must be between 200 and 599")
	}
	if method == http.MethodHead && (len(parseExpectedKeywords(item.ExpectedText)) > 0 || strings.TrimSpace(item.JSONPath) != "") {
		return fmt.Errorf("HEAD requests cannot be combined with keyword or JSONPath assertions")
	}
	headers, err := ParseHTTPRequestHeaders(item.RequestHeaders)
	if err != nil {
		return err
	}
	for name := range headers {
		if strings.EqualFold(name, "Host") {
			return fmt.Errorf("Host header is not supported; configure the host in the target URL")
		}
	}
	return nil
}

func (c HTTPSChecker) checkTarget(ctx context.Context, item Monitor, checkedAt time.Time, securityMode TLSMode, verifyCertificate bool, network string) Result {
	return c.checkTargetAttempt(ctx, item, checkedAt, securityMode, verifyCertificate, network).result
}

func (c HTTPSChecker) checkTargetAttempt(ctx context.Context, item Monitor, checkedAt time.Time, securityMode TLSMode, verifyCertificate bool, network string) (attempt httpFamilyAttempt) {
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
		attempt.result.Message = fmt.Sprintf("invalid HTTPS TLS mode %q", sanitizeMonitorText(string(item.TLSMode), 128))
		return attempt
	}
	if schemeErr := validateHTTPSMonitorScheme(item.Target, securityMode); schemeErr != nil {
		attempt.result.Message = schemeErr.Error()
		return attempt
	}
	if validationErr := validateHTTPSMonitorRequest(item, securityMode); validationErr != nil {
		attempt.result.Message = validationErr.Error()
		return attempt
	}
	timeout := remainingHTTPMonitorTimeout(ctx, item.Timeout)
	if timeout <= 0 {
		attempt.contextCut = true
		attempt.result.Message = "request failed: " + httpContextError(ctx).Error()
		return attempt
	}
	attemptTimeout := timeout
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= effectiveHTTPMonitorTimeout(item.Timeout) {
		attemptTimeout = 0
	}

	tlsOnly := NormalizeHTTPSCheckMode(item.CheckMode) == CheckModeTLS
	method := NormalizeHTTPSMethod(item.HTTPMethod)
	var bodyReader io.Reader
	if item.RequestBody != "" && method != http.MethodGet && method != http.MethodHead {
		bodyReader = strings.NewReader(item.RequestBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, item.Target, bodyReader)
	if err != nil {
		attempt.result.Message = "invalid request target: " + formatMonitorError(err)
		return attempt
	}
	headers, headerErr := ParseHTTPRequestHeaders(item.RequestHeaders)
	if headerErr != nil {
		attempt.result.Message = headerErr.Error()
		return attempt
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	req.Header.Del("Referer")

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	transport.TLSClientConfig = &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: securityMode != TLSModeNone && !verifyCertificate,
	}
	dialer := newMonitorDialer(attemptTimeout)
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
	var earliestTLS *tls.ConnectionState
	client := &http.Client{
		Timeout: attemptTimeout,
		Transport: recordHTTPRoundTripStatus(transport, &lastStatusCode, func(resp *http.Response) {
			if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
				return
			}
			if earliestTLS == nil || resp.TLS.PeerCertificates[0].NotAfter.Before(earliestTLS.PeerCertificates[0].NotAfter) {
				state := *resp.TLS
				earliestTLS = &state
			}
		}),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if tlsOnly {
				return http.ErrUseLastResponse
			}
			if item.ExpectedStatusCode != nil && *item.ExpectedStatusCode >= 300 && *item.ExpectedStatusCode < 400 {
				return http.ErrUseLastResponse
			}
			return checkHTTPSRedirect(req, via)
		},
	}

	resp, err := client.Do(req)
	captureHTTPSTLSState(&attempt.result, earliestTLS, verifyCertificate)
	if err != nil {
		// CheckRedirect refuses a hop (HTTPS to HTTP downgrade, more than five hops), but Go
		// still returns the previous response together with the error. Keep its status and
		// certificate as real observations, so a refused redirect still carries the expiry the
		// dual aggregate needs.
		if resp != nil {
			attempt.result.HTTPStatusCode = &resp.StatusCode
			// Per the http.Client.Do contract the response body that accompanies a
			// CheckRedirect error is already closed; nothing to release here.
		}
		if isHTTPLocationParseError(err) && lastStatusCode >= 300 && lastStatusCode < 400 {
			attempt.result.HTTPStatusCode = &lastStatusCode
			if item.ExpectedStatusCode == nil || lastStatusCode != *item.ExpectedStatusCode {
				attempt.result.Message = fmt.Sprintf("unexpected redirect status %d", lastStatusCode)
			} else {
				attempt.result.Message = "request failed: invalid redirect Location"
			}
			return attempt
		}
		attempt.contextCut, attempt.noAddresses = classifyHTTPAttemptError(ctx, err)
		attempt.result.Message = "request failed: " + formatMonitorError(err)
		return attempt
	}
	defer resp.Body.Close()
	attempt.result.HTTPStatusCode = &resp.StatusCode

	if tlsOnly {
		// A TLS-only check ignores HTTP status and body semantics (see https_assert.go): a final
		// 3xx/304, an oversized body or a failing body read must report the certificate's health,
		// not a Down. This runs after the metadata capture above so the expiry still lands.
		attempt.result.Latency = time.Since(startedAt)
		if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
			attempt.result.Message = "TLS-only check failed: no certificate presented"
			return attempt
		}
		status, message := finalizeTLSResult(&attempt.result, fmt.Sprintf("TLS ok in %s", formatLatency(attempt.result.Latency)), item.EffectiveCertWarningDays())
		message = appendHTTPSInsecureNote(message, resp, verifyCertificate, status)
		attempt.result.Status = status
		attempt.result.Message = message
		return attempt
	}

	if resp.StatusCode >= 300 && resp.StatusCode < 400 && (item.ExpectedStatusCode == nil || resp.StatusCode != *item.ExpectedStatusCode) {
		attempt.result.Message = fmt.Sprintf("unexpected redirect status %d", resp.StatusCode)
		return attempt
	}

	needBody := len(parseExpectedKeywords(item.ExpectedText)) > 0 || strings.TrimSpace(item.JSONPath) != ""
	body, tooLarge, readErr := readHTTPSResponseBody(resp.Body, needBody)
	if readErr != nil {
		attempt.contextCut, _ = classifyHTTPAttemptError(ctx, readErr)
		attempt.result.Message = "response read failed: " + formatMonitorError(readErr)
		return attempt
	}
	if tooLarge {
		attempt.result.Message = "response body exceeds 1 MiB"
		return attempt
	}

	attempt.result.Latency = time.Since(startedAt)
	status := StatusUp
	message := fmt.Sprintf("HTTP %d in %s", resp.StatusCode, formatLatency(attempt.result.Latency))

	switch {
	case item.ExpectedStatusCode != nil && resp.StatusCode != *item.ExpectedStatusCode:
		status = StatusDown
		message = fmt.Sprintf("expected HTTP %d, got %d", *item.ExpectedStatusCode, resp.StatusCode)
	case item.ExpectedStatusCode == nil && (resp.StatusCode < 200 || resp.StatusCode >= 400):
		status = StatusDown
		message = fmt.Sprintf("unexpected HTTP status %d", resp.StatusCode)
	}

	if status == StatusUp {
		for _, keyword := range parseExpectedKeywords(item.ExpectedText) {
			if !strings.Contains(strings.ToLower(string(body)), strings.ToLower(keyword)) {
				status = StatusDown
				message = fmt.Sprintf("keyword not found: %q", sanitizeMonitorText(keyword, 256))
				break
			}
		}
	}

	if status == StatusUp {
		if path := strings.TrimSpace(item.JSONPath); path != "" {
			var decoded any
			if decoded, err = decodeSimpleJSON(body); err != nil {
				status = StatusDown
				message = fmt.Sprintf("JSONPath assertion failed: response is not JSON: %s", sanitizeMonitorText(err.Error(), 256))
			} else if got, pathErr := EvalSimpleJSONPath(decoded, path); pathErr != nil {
				status = StatusDown
				message = fmt.Sprintf("JSONPath assertion failed: %s", sanitizeMonitorText(pathErr.Error(), 256))
			} else if !matchJSONPathExpected(got, item.JSONPathExpected) {
				status = StatusDown
				expected := strings.TrimSpace(item.JSONPathExpected)
				safePath := sanitizeMonitorText(path, 256)
				if expected == "" {
					message = fmt.Sprintf("JSONPath %s not found", safePath)
				} else {
					message = fmt.Sprintf("JSONPath %s: expected %q, got %s", safePath, sanitizeMonitorText(expected, 256), formatJSONPathValue(got))
				}
			}
		}
	}

	if earliestTLS != nil && attempt.result.TLSDaysRemaining != nil {
		daysRemaining := *attempt.result.TLSDaysRemaining
		leaf := earliestTLS.PeerCertificates[0]
		isSelfSigned := leaf.CheckSignatureFrom(leaf) == nil
		switch {
		case daysRemaining < 0:
			status = StatusDown
			message = fmt.Sprintf("certificate expired %d days ago", -daysRemaining)
		case daysRemaining <= item.EffectiveCertWarningDays() && status == StatusUp:
			status = StatusDegraded
			message = fmt.Sprintf("certificate expires in %d days", daysRemaining)
		case isSelfSigned && status == StatusUp:
			message = fmt.Sprintf("HTTP %d in %s (self-signed cert, expires in %d days)", resp.StatusCode, formatLatency(attempt.result.Latency), daysRemaining)
		}
	}

	message = appendHTTPSInsecureNote(message, resp, verifyCertificate, status)
	attempt.result.Status = status
	attempt.result.Message = message
	return attempt
}

func readHTTPSResponseBody(reader io.Reader, retain bool) ([]byte, bool, error) {
	limited := io.LimitReader(reader, maxHTTPSBodyBytes+1)
	if retain {
		body, err := io.ReadAll(limited)
		if err != nil {
			return nil, false, err
		}
		return body, len(body) > maxHTTPSBodyBytes, nil
	}
	read, err := io.Copy(io.Discard, limited)
	if err != nil {
		return nil, false, err
	}
	return nil, read > maxHTTPSBodyBytes, nil
}

func checkHTTPSRedirect(req *http.Request, via []*http.Request) error {
	req.Header.Del("Referer")
	if len(via) > maxHTTPSRedirectHops {
		return errHTTPSRedirectHopCap
	}
	if len(via) > 0 {
		previous := via[len(via)-1].URL
		if previous != nil && strings.EqualFold(previous.Scheme, "https") && strings.EqualFold(req.URL.Scheme, "http") {
			return errHTTPSRedirectDowngrade
		}
	}
	return nil
}

func recordHTTPRoundTripStatus(next http.RoundTripper, statusCode *int, observe func(*http.Response)) http.RoundTripper {
	return roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		resp, err := next.RoundTrip(req)
		if resp != nil {
			*statusCode = resp.StatusCode
			if observe != nil {
				observe(resp)
			}
		}
		return resp, err
	})
}

func isHTTPLocationParseError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "failed to parse Location header")
}

func appendHTTPSInsecureNote(message string, resp *http.Response, verifyCertificate bool, status Status) string {
	const note = " (certificate not verified)"
	if verifyCertificate || resp == nil || resp.TLS == nil || (status != StatusUp && status != StatusDegraded) || strings.HasSuffix(message, note) {
		return message
	}
	return message + note
}

func setResultTLSValid(result *Result, valid bool) {
	result.TLSValid = &valid
}

// captureHTTPSTLSState keeps metadata from the earliest expiring TLS hop, including
// when a redirect policy or a later response assertion fails the check.
func captureHTTPSTLSState(result *Result, state *tls.ConnectionState, verifyCertificate bool) {
	if result == nil || state == nil || len(state.PeerCertificates) == 0 {
		return
	}
	applyTLSMetadata(result, *state)
	if !verifyCertificate {
		setResultTLSValid(result, false)
	}
}

func httpsDialNetwork(host string, family TCPAddressFamily) (string, error) {
	family = NormalizeTCPAddressFamily(string(family))
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip != nil {
		if ip.To4() != nil {
			if family == TCPAddressFamilyIPv6 {
				return "", fmt.Errorf("ip family is IPv6 but target is IPv4")
			}
			return "tcp4", nil
		}
		if family == TCPAddressFamilyIPv4 {
			return "", fmt.Errorf("ip family is IPv4 but target is IPv6")
		}
		return "tcp6", nil
	}

	switch family {
	case TCPAddressFamilyIPv4:
		return "tcp4", nil
	case TCPAddressFamilyIPv6:
		return "tcp6", nil
	default:
		return "tcp", nil
	}
}

func adoptHTTPAttemptMetadata(target *Result, from Result) {
	if target == nil {
		return
	}
	target.HTTPStatusCode = from.HTTPStatusCode
	target.TLSValid = from.TLSValid
	target.TLSNotAfter = from.TLSNotAfter
	target.TLSDaysRemaining = from.TLSDaysRemaining
}

func validateHTTPSMonitorScheme(rawTarget string, tlsMode TLSMode) error {
	parsed, err := url.Parse(rawTarget)
	if err != nil || parsed == nil || parsed.Host == "" || strings.TrimSpace(parsed.Hostname()) == "" {
		return fmt.Errorf("target must be a valid http(s) URL")
	}
	if tlsMode == TLSModeNone {
		if parsed.Scheme != "http" {
			return fmt.Errorf("HTTP mode requires an http:// target URL")
		}
		return nil
	}
	if parsed.Scheme != "https" {
		return fmt.Errorf("HTTPS mode requires an https:// target URL")
	}
	return nil
}

func parseExpectedKeywords(raw string) []string {
	keywords := make([]string, 0, 4)
	var current strings.Builder
	escaped := false
	flush := func() {
		keyword := strings.TrimSpace(current.String())
		if keyword != "" {
			keywords = append(keywords, keyword)
		}
		current.Reset()
	}
	for _, r := range raw {
		if escaped {
			if r != ',' && r != '\\' {
				current.WriteRune('\\')
			}
			current.WriteRune(r)
			escaped = false
			continue
		}
		switch r {
		case '\\':
			escaped = true
		case ',', '\n':
			flush()
		default:
			current.WriteRune(r)
		}
	}
	if escaped {
		current.WriteRune('\\')
	}
	flush()
	return keywords
}

func effectiveHTTPMonitorTimeout(configured time.Duration) time.Duration {
	if configured <= 0 {
		return defaultHTTPMonitorTimeout
	}
	return configured
}

func withHTTPMonitorTimeout(ctx context.Context, configured time.Duration) (context.Context, context.CancelFunc) {
	timeout := effectiveHTTPMonitorTimeout(configured)
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining < timeout {
			timeout = remaining
		}
	}
	if timeout < 0 {
		timeout = 0
	}
	return context.WithTimeout(ctx, timeout)
}

func remainingHTTPMonitorTimeout(ctx context.Context, configured time.Duration) time.Duration {
	timeout := effectiveHTTPMonitorTimeout(configured)
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining < timeout {
			timeout = remaining
		}
	}
	return timeout
}

func httpContextError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return context.DeadlineExceeded
}

// classifyHTTPAttemptError identifies cancellation of the supplied context and
// family absence. During lookup the supplied context is the check budget; after
// resolution dual-stack callers clear contextCut when only that own budget ended.
// Errors landing exactly at the deadline remain scheduling-dependent.
func classifyHTTPAttemptError(ctx context.Context, err error) (contextCut, noAddresses bool) {
	if err == nil {
		return false, false
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		contextCut = errors.Is(err, ctxErr) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
		var netErr net.Error
		if !contextCut && errors.As(err, &netErr) && netErr.Timeout() {
			contextCut = true
		}
	}
	noAddresses = httpFamilyLookupIsNeutral(err)
	return contextCut, noAddresses
}

func httpFamilyLookupIsNeutral(err error) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.IsNotFound && !dnsErr.IsTimeout && !dnsErr.IsTemporary
	}
	var addrErr *net.AddrError
	if errors.As(err, &addrErr) && addrErr.Err == "no suitable address found" {
		return true
	}
	var unknownNetwork net.UnknownNetworkError
	if errors.As(err, &unknownNetwork) {
		return true
	}
	return errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EPROTONOSUPPORT)
}

func runHTTPDualStackAttempts(
	ctx context.Context,
	monitorID int64,
	checkedAt time.Time,
	host string,
	lookupIP httpLookupIPFunc,
	run func(network string) httpFamilyAttempt,
) (httpFamilyAttempt, httpFamilyAttempt, error) {
	if lookupIP == nil {
		lookupIP = net.DefaultResolver.LookupIP
	}

	runFamily := func(network, lookupNetwork string) httpFamilyAttempt {
		addresses, lookupErr := lookupIP(ctx, lookupNetwork, host)
		resolved := false
		for _, ip := range addresses {
			if network == "tcp4" && ip.To4() != nil || network == "tcp6" && ip.To4() == nil && ip.To16() != nil {
				resolved = true
				break
			}
		}
		if lookupErr != nil {
			contextCut, noAddresses := classifyHTTPAttemptError(ctx, lookupErr)
			switch {
			case contextCut:
				return httpFamilyAttempt{
					result:      Result{MonitorID: monitorID, CheckedAt: checkedAt, Status: StatusUnknown, Message: "check budget exhausted"},
					neutral:     true,
					contextCut:  true,
					noAddresses: false,
				}
			case !resolved && noAddresses:
				return httpFamilyAttempt{
					result:      Result{MonitorID: monitorID, CheckedAt: checkedAt, Status: StatusUnknown, Message: "no resolved addresses for this family"},
					neutral:     true,
					noAddresses: true,
				}
			default:
				return httpFamilyAttempt{result: Result{
					MonitorID: monitorID, CheckedAt: checkedAt, Status: StatusDown,
					Message: "resolve failed: " + formatMonitorError(lookupErr),
				}}
			}
		}
		if !resolved {
			return httpFamilyAttempt{
				result:      Result{MonitorID: monitorID, CheckedAt: checkedAt, Status: StatusUnknown, Message: "no resolved addresses for this family"},
				neutral:     true,
				noAddresses: true,
			}
		}

		attempt := run(network)
		switch {
		case attempt.contextCut:
			attempt.neutral = true
			attempt.result.Status = StatusUnknown
			attempt.result.Message = "check budget exhausted"
		case attempt.noAddresses:
			attempt.neutral = true
			attempt.result.Status = StatusUnknown
			attempt.result.Message = "no resolved addresses for this family"
		}
		return attempt
	}

	var v4Attempt, v6Attempt httpFamilyAttempt
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		v4Attempt = runFamily("tcp4", "ip4")
	}()
	go func() {
		defer wg.Done()
		v6Attempt = runFamily("tcp6", "ip6")
	}()
	wg.Wait()
	return v4Attempt, v6Attempt, nil
}

func aggregateHTTPDualStack(monitorID int64, checkedAt, startedAt time.Time, phrase string, v4Attempt, v6Attempt httpFamilyAttempt) Result {
	attempts := [...]httpFamilyAttempt{v4Attempt, v6Attempt}
	labels := [...]string{
		formatHTTPFamilyAttemptLabel("IPv4", v4Attempt),
		formatHTTPFamilyAttemptLabel("IPv6", v6Attempt),
	}
	result := Result{
		MonitorID: monitorID,
		CheckedAt: checkedAt,
		Status:    StatusDown,
		Latency:   time.Since(startedAt),
	}
	upCount, failedCount := 0, 0
	degraded := false
	primary := -1
	for i := range attempts {
		attempt := &attempts[i]
		if attempt.neutral {
			continue
		}
		if attempt.result.Status == StatusUp || attempt.result.Status == StatusDegraded {
			upCount++
			if primary == -1 {
				primary = i
			}
			if attempt.result.Status == StatusDegraded {
				degraded = true
			}
		} else {
			failedCount++
		}
	}
	if primary >= 0 {
		adoptHTTPAttemptMetadata(&result, attempts[primary].result)
	} else {
		for _, attempt := range attempts {
			if attempt.result.HTTPStatusCode != nil || attempt.result.TLSValid != nil || attempt.result.TLSNotAfter != nil {
				adoptHTTPAttemptMetadata(&result, attempt.result)
				break
			}
		}
	}
	for _, attempt := range attempts {
		from := attempt.result
		if from.TLSNotAfter == nil {
			continue
		}
		if result.TLSNotAfter == nil || from.TLSNotAfter.Before(*result.TLSNotAfter) {
			result.TLSValid = from.TLSValid
			result.TLSNotAfter = from.TLSNotAfter
			result.TLSDaysRemaining = from.TLSDaysRemaining
		}
	}

	switch {
	case upCount > 0 && failedCount == 0:
		result.Status = StatusUp
		state := "ok"
		if degraded {
			result.Status = StatusDegraded
			state = "degraded"
		}
		result.Message = phrase + " dual stack " + state + " · " + labels[0] + " · " + labels[1]
	case upCount > 0:
		result.Status = StatusDegraded
		result.Message = phrase + " dual stack degraded · " + labels[0] + " · " + labels[1]
	default:
		state := "failed"
		if failedCount == 0 {
			state = httpAllNeutralState(v4Attempt, v6Attempt)
		}
		result.Message = phrase + " dual stack " + state + " · " + labels[0] + " · " + labels[1]
	}
	return result
}

// httpAllNeutralState describes a check in which neither family could be judged
// at all. Only a budget that cut an attempt may name the budget; a pure lack of
// addresses names the missing addresses instead. A failed family never reaches
// this helper: it reports "failed" on its own.
func httpAllNeutralState(attempts ...httpFamilyAttempt) string {
	for _, attempt := range attempts {
		if strings.TrimSpace(attempt.result.Message) == neutralReasonBudget {
			return neutralReasonBudget
		}
	}
	return "failed: no addresses found"
}

func formatHTTPFamilyAttemptLabel(label string, attempt httpFamilyAttempt) string {
	if attempt.neutral {
		if strings.TrimSpace(attempt.result.Message) == "" {
			return label + " n/a"
		}
		return fmt.Sprintf("%s n/a (%s)", label, attempt.result.Message)
	}
	return formatAttemptLabel(label, attempt.result)
}

var monitorHTTPURLPattern = regexp.MustCompile(`https?://[^\s<>"']+`)

func sanitizeMonitorText(raw string, limit int) string {
	cleaned := strings.TrimSpace(stripMonitorControlChars(raw))
	cleaned = monitorHTTPURLPattern.ReplaceAllStringFunc(cleaned, redactURLForMessage)
	return truncateMonitorText(cleaned, limit)
}

func stripMonitorControlChars(raw string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, raw)
}

func truncateMonitorText(raw string, limit int) string {
	if limit <= 0 {
		return ""
	}
	runes := []rune(raw)
	if len(runes) <= limit {
		return raw
	}
	if limit == 1 {
		return "…"
	}
	return string(runes[:limit-1]) + "…"
}

func redactURLForMessage(raw string) string {
	value := strings.TrimSpace(stripMonitorControlChars(raw))
	parsed, err := url.Parse(value)
	if err == nil && parsed != nil {
		parsed.User = nil
		parsed.RawQuery = ""
		parsed.ForceQuery = false
		parsed.Fragment = ""
		parsed.RawFragment = ""
		return truncateMonitorText(parsed.String(), 256)
	}

	if index := strings.IndexAny(value, "?#"); index >= 0 {
		value = value[:index]
	}
	if schemeEnd := strings.Index(value, "://"); schemeEnd >= 0 {
		authorityStart := schemeEnd + 3
		authorityEnd := len(value)
		if slash := strings.Index(value[authorityStart:], "/"); slash >= 0 {
			authorityEnd = authorityStart + slash
		}
		authority := value[authorityStart:authorityEnd]
		if at := strings.LastIndex(authority, "@"); at >= 0 {
			value = value[:authorityStart] + authority[at+1:] + value[authorityEnd:]
		}
	}
	return truncateMonitorText(value, 256)
}

func formatMonitorError(err error) string {
	if err == nil {
		return ""
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		text := urlErr.Op
		if urlErr.URL != "" {
			text += " " + redactURLForMessage(urlErr.URL)
		}
		if detail := formatMonitorError(urlErr.Err); detail != "" {
			text += ": " + detail
		}
		return sanitizeMonitorText(text, 512)
	}
	return sanitizeMonitorText(err.Error(), 512)
}
