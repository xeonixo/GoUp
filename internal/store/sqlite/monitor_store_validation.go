package sqlite

import (
	"errors"
	"fmt"
	"goup/internal/monitor"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const maxHeartbeatDuration = 30 * 24 * time.Hour

func normalizeCreateMonitorParams(params CreateMonitorParams) CreateMonitorParams {
	params.Kind = monitor.NormalizeKind(string(params.Kind))
	switch params.Kind {
	case monitor.KindTCP, monitor.KindSMTP, monitor.KindIMAP, monitor.KindUDP, monitor.KindGRPC:
		params.Target = strings.TrimSpace(params.Target)
	case monitor.KindWhois:
		params.Target = strings.TrimSuffix(strings.TrimSpace(params.Target), ".")
	case monitor.KindICMP:
		params.Target = strings.TrimSpace(params.Target)
		if params.TLSMode == "" {
			params.TLSMode = monitor.TLSModeNone
		}
	}
	return params
}

func normalizeHostPortTarget(target string) (string, error) {
	normalized := strings.TrimSpace(target)
	host, port, err := net.SplitHostPort(normalized)
	if err != nil || strings.TrimSpace(host) == "" {
		return normalized, errors.New("target must be a valid host:port")
	}
	if port == "" {
		return normalized, errors.New("port must be between 1 and 65535")
	}
	for _, r := range port {
		if r < '0' || r > '9' {
			return normalized, errors.New("port must be numeric")
		}
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return normalized, errors.New("port must be between 1 and 65535")
	}
	return normalized, nil
}

func validateCreateMonitorParams(params CreateMonitorParams) error {
	params.Kind = monitor.NormalizeKind(string(params.Kind))
	if params.Kind == monitor.KindWhois && strings.IndexFunc(params.Target, unicode.IsControl) >= 0 {
		return errors.New("WHOIS target must not contain control characters")
	}
	params = normalizeCreateMonitorParams(params)
	if strings.TrimSpace(params.Name) == "" {
		return errors.New("monitor name is required")
	}
	executorKind, executorRef := normalizeMonitorExecutor(params.ExecutorKind, params.ExecutorRef)
	if executorKind != "local" && executorKind != "remote" {
		return errors.New("monitor executor must be local or remote")
	}
	if executorKind == "remote" && executorRef == "" {
		return errors.New("remote executor requires a node id")
	}
	if len([]rune(strings.TrimSpace(params.Group))) > 80 {
		return errors.New("monitor group must not exceed 80 characters")
	}
	if params.Kind == monitor.KindHeartbeat {
		if executorKind != "local" {
			return errors.New("heartbeat monitors always run on the control plane")
		}
		if params.Interval < MinHeartbeatPeriod {
			return errors.New("heartbeat period must be at least 60 seconds")
		}
		if params.Timeout < 0 {
			return errors.New("heartbeat grace period must not be negative")
		}
		if params.Interval > maxHeartbeatDuration {
			return errors.New("heartbeat period must not exceed 30 days")
		}
		if params.Timeout > maxHeartbeatDuration {
			return errors.New("heartbeat grace period must not exceed 30 days")
		}
		if params.Timeout > 0 && params.Interval > time.Duration(1<<63-1)-params.Timeout {
			return errors.New("heartbeat period and grace period are too large")
		}
	} else {
		if params.Interval < 15*time.Second {
			return errors.New("interval must be at least 15 seconds")
		}
		if params.Timeout < 1*time.Second {
			return errors.New("timeout must be at least 1 second")
		}
		if params.Timeout > params.Interval {
			return errors.New("timeout must not exceed interval")
		}
	}
	if params.RetryCount < 0 || params.RetryCount > 10 {
		return errors.New("retry count must be between 0 and 10")
	}
	if params.RetryInterval < 0 {
		return errors.New("retry interval must not be negative")
	}
	if params.CertWarningDays < 0 || params.CertWarningDays > 365 {
		return errors.New("certificate warning days must be between 1 and 365")
	}
	if !monitor.ValidRemindEvery(params.RemindEveryMinutes) {
		return errors.New("reminder interval must be one of 0, 15, 30, 60, 120, 240, 720 or 1440 minutes")
	}
	expectedText := strings.TrimSpace(params.ExpectedText)
	if expectedText != "" && params.Kind != monitor.KindHTTPS && params.Kind != monitor.KindDNS && params.Kind != monitor.KindUDP && params.Kind != monitor.KindSDNS {
		return errors.New("expected value is only valid for HTTPS, DNS, secure DNS and UDP monitors")
	}
	if params.Kind != monitor.KindHTTPS {
		if strings.TrimSpace(params.HTTPMethod) != "" || strings.TrimSpace(params.RequestHeaders) != "" ||
			params.RequestBody != "" || strings.TrimSpace(params.JSONPath) != "" ||
			strings.TrimSpace(params.JSONPathExpected) != "" ||
			(strings.TrimSpace(params.CheckMode) != "" && monitor.NormalizeHTTPSCheckMode(params.CheckMode) != monitor.CheckModeHTTP) {
			return errors.New("HTTP method, headers, body, JSONPath and check mode are only valid for HTTPS monitors")
		}
	} else {
		if method := strings.TrimSpace(params.HTTPMethod); method != "" && monitor.NormalizeHTTPSMethod(method) == "" {
			return errors.New("unsupported HTTP method")
		}
		if _, err := monitor.ParseHTTPRequestHeaders(params.RequestHeaders); err != nil {
			return err
		}
		if path := strings.TrimSpace(params.JSONPath); path != "" {
			if err := monitor.ValidateSimpleJSONPath(path); err != nil {
				return fmt.Errorf("invalid JSONPath: %w", err)
			}
		}
		if monitor.NormalizeHTTPSCheckMode(params.CheckMode) == monitor.CheckModeTLS {
			httpsTLSMode, _, _ := monitor.ParseHTTPSTLSMode(params.TLSMode)
			if httpsTLSMode == monitor.TLSModeNone {
				return errors.New("TLS-only check requires HTTPS (not plain HTTP)")
			}
		}
	}
	if params.Kind != monitor.KindPrometheus {
		if strings.TrimSpace(params.PromQuery) != "" || strings.TrimSpace(params.PromExpectedValue) != "" ||
			strings.TrimSpace(params.PromComparison) != "" {
			return errors.New("prometheus query settings are only valid for prometheus monitors")
		}
	} else {
		if strings.TrimSpace(params.PromQuery) == "" && !strings.Contains(params.Target, "query=") {
			return errors.New("prometheus query is required")
		}
		if cmp := strings.TrimSpace(params.PromComparison); cmp != "" && !monitor.IsValidPromComparison(cmp) {
			return errors.New("prometheus comparison must be eq, ne, gt, gte, lt or lte")
		}
		if raw := strings.TrimSpace(params.PromExpectedValue); raw != "" {
			if _, err := strconv.ParseFloat(raw, 64); err != nil {
				return errors.New("prometheus expected_value must be a number")
			}
		}
	}
	if params.Kind != monitor.KindGRPC && strings.TrimSpace(params.GRPCService) != "" {
		return errors.New("grpc service is only valid for grpc monitors")
	}
	if params.Kind == monitor.KindGRPC && len([]rune(strings.TrimSpace(params.GRPCService))) > 256 {
		return errors.New("grpc service must not exceed 256 characters")
	}
	return validateMonitorKindSettings(params.Kind, params.Target, params.TLSMode, params.ExpectedStatusCode)
}

func normalizeMonitorExecutor(kind, ref string) (string, string) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	ref = strings.TrimSpace(ref)
	if kind == "" || kind == "local" {
		return "local", ""
	}
	if kind != "remote" {
		return kind, ref
	}
	return "remote", ref
}

func validateMonitorKindSettings(kind monitor.Kind, target string, tlsMode monitor.TLSMode, expectedStatusCode *int) error {
	if expectedStatusCode != nil && (*expectedStatusCode < 200 || *expectedStatusCode > 599) {
		return errors.New("expected HTTP status must be between 200 and 599")
	}
	switch kind {
	case monitor.KindHTTPS:
		parsedTarget, err := url.Parse(target)
		if err != nil || parsedTarget == nil || parsedTarget.Host == "" {
			return errors.New("target must be a valid http(s) URL")
		}
		if !monitor.IsValidHTTPSTLSMode(tlsMode) {
			return errors.New("invalid HTTP(S) tls mode")
		}
		httpsTLSMode, _, _ := monitor.ParseHTTPSTLSMode(tlsMode)
		switch httpsTLSMode {
		case "", monitor.TLSModeTLS:
			if parsedTarget.Scheme != "https" {
				return errors.New("https mode requires an https URL")
			}
		case monitor.TLSModeSTARTTLS:
			if parsedTarget.Scheme != "https" {
				return errors.New("https mode requires an https URL")
			}
		case monitor.TLSModeNone:
			if parsedTarget.Scheme != "http" {
				return errors.New("http mode requires an http URL")
			}
		}
	case monitor.KindTCP:
		if _, err := normalizeHostPortTarget(target); err != nil {
			return errors.New("target must be a valid host:port for TCP monitors")
		}
		if expectedStatusCode != nil {
			return errors.New("expected HTTP status is only valid for HTTPS monitors")
		}
		if !monitor.IsValidTCPTLSMode(tlsMode) {
			return errors.New("tcp monitors support tls, tls_insecure, starttls, starttls_insecure or none")
		}
	case monitor.KindICMP:
		if tlsMode == "" {
			tlsMode = monitor.TLSModeNone
		}
		icmpTarget := strings.TrimSpace(target)
		icmpTarget = strings.Trim(icmpTarget, "[]")
		if strings.Contains(icmpTarget, "://") {
			return errors.New("icmp target must be a plain host or IP address")
		}
		if _, _, err := net.SplitHostPort(icmpTarget); err == nil {
			return errors.New("icmp target must not include a port")
		}
		if parsed := net.ParseIP(icmpTarget); parsed != nil {
			if parsed.To4() != nil && tlsMode == monitor.TLSModeSTARTTLS {
				return errors.New("icmp family is IPv6 but target is IPv4")
			}
			if parsed.To4() == nil && tlsMode == monitor.TLSModeTLS {
				return errors.New("icmp family is IPv4 but target is IPv6")
			}
		}
		if parsed := net.ParseIP(icmpTarget); parsed == nil {
			if icmpTarget == "" || strings.ContainsAny(icmpTarget, " /\\@") {
				return errors.New("target must be a valid IPv4/IPv6 address or hostname for ICMP monitors")
			}
			if tlsMode != monitor.TLSModeNone && tlsMode != monitor.TLSModeTLS && tlsMode != monitor.TLSModeSTARTTLS {
				return errors.New("for ICMP hostnames please choose IPv4, IPv6 or Dual Stack")
			}
		}
		if expectedStatusCode != nil {
			return errors.New("expected HTTP status is only valid for HTTPS monitors")
		}
		if tlsMode != "" && tlsMode != monitor.TLSModeNone && tlsMode != monitor.TLSModeTLS && tlsMode != monitor.TLSModeSTARTTLS {
			return errors.New("icmp monitors support auto, IPv4 or IPv6 address family")
		}
	case monitor.KindSMTP, monitor.KindIMAP:
		if _, err := normalizeHostPortTarget(target); err != nil {
			return errors.New("target must be a valid host:port for mail monitors")
		}
		if expectedStatusCode != nil {
			return errors.New("expected HTTP status is only valid for HTTPS monitors")
		}
		tlsSecurityMode := monitor.NormalizeMailTLSSecurityMode(tlsMode)
		if tlsSecurityMode != monitor.TLSModeTLS && tlsSecurityMode != monitor.TLSModeSTARTTLS {
			return errors.New("mail monitors require tls or starttls mode")
		}
	case monitor.KindDNS:
		// Hostname-only contract: ports, IP literals, record types outside the
		// allowlist and invalid custom resolvers are rejected before the write.
		if _, err := monitor.ParseDNSTargetStrict(target); err != nil {
			return err
		}
		if expectedStatusCode != nil {
			return errors.New("expected HTTP status is only valid for HTTPS monitors")
		}
		if tlsMode != "" && tlsMode != monitor.TLSModeNone {
			return errors.New("DNS monitors do not support TLS mode")
		}
	case monitor.KindSDNS:
		if !monitor.IsValidSDNSMode(tlsMode) {
			return errors.New("secure DNS monitors support doh, dot, doq or doh3")
		}
		if _, err := monitor.NormalizeSDNSTarget(target, monitor.SDNSTransportOf(tlsMode)); err != nil {
			return err
		}
		if expectedStatusCode != nil {
			return errors.New("expected HTTP status is only valid for HTTPS monitors")
		}
	case monitor.KindUDP:
		if _, err := normalizeHostPortTarget(target); err != nil {
			return errors.New("target must be a valid host:port for UDP monitors")
		}
		if expectedStatusCode != nil {
			return errors.New("expected HTTP status is only valid for HTTPS monitors")
		}
		if !monitor.IsValidUDPMode(tlsMode) {
			return errors.New("UDP monitors support dns, ntp or wireguard check mode")
		}
	case monitor.KindWhois:
		if strings.IndexFunc(target, unicode.IsControl) >= 0 || strings.Contains(target, "*") {
			return errors.New("WHOIS target must not contain control characters or wildcards")
		}
		whoisTarget := strings.TrimSuffix(strings.TrimSpace(target), ".")
		if whoisTarget == "" {
			return errors.New("target must be a domain name for WHOIS monitors")
		}
		if net.ParseIP(whoisTarget) != nil {
			return errors.New("WHOIS target must be a domain name, not an IP address")
		}
		if strings.ContainsAny(whoisTarget, " /\\@:") {
			return errors.New("WHOIS target must be a bare domain name (e.g. example.com)")
		}
		if expectedStatusCode != nil {
			return errors.New("expected HTTP status is only valid for HTTPS monitors")
		}
		if tlsMode != "" && tlsMode != monitor.TLSModeNone {
			return errors.New("WHOIS monitors do not support TLS mode")
		}
	case monitor.KindHeartbeat:
		if strings.TrimSpace(target) != HeartbeatTarget {
			return errors.New("heartbeat monitors have no target")
		}
		if expectedStatusCode != nil {
			return errors.New("expected HTTP status is only valid for HTTPS monitors")
		}
	case monitor.KindPrometheus:
		rawTarget := strings.TrimSpace(target)
		parsedTarget, err := url.Parse(rawTarget)
		if (err != nil || parsedTarget == nil || parsedTarget.Host == "") && !strings.Contains(rawTarget, "://") {
			parsedTarget, err = url.Parse("http://" + rawTarget)
		}
		if err != nil || parsedTarget == nil || parsedTarget.Host == "" {
			return errors.New("target must be a valid http(s) URL for prometheus monitors")
		}
		if expectedStatusCode != nil {
			return errors.New("expected HTTP status is only valid for HTTPS monitors")
		}
		if !monitor.IsValidHTTPSTLSMode(tlsMode) {
			return errors.New("invalid prometheus tls mode")
		}
		httpsTLSMode, _, _ := monitor.ParseHTTPSTLSMode(tlsMode)
		scheme := strings.ToLower(parsedTarget.Scheme)
		if scheme == "" {
			scheme = "http"
		}
		switch httpsTLSMode {
		case "", monitor.TLSModeTLS, monitor.TLSModeSTARTTLS:
			if scheme != "https" {
				return errors.New("https mode requires an https URL for prometheus monitors")
			}
		case monitor.TLSModeNone:
			if scheme != "http" {
				return errors.New("http mode requires an http URL for prometheus monitors")
			}
		}
	case monitor.KindGRPC:
		if _, err := normalizeHostPortTarget(target); err != nil {
			return errors.New("target must be a valid host:port for grpc monitors")
		}
		if expectedStatusCode != nil {
			return errors.New("expected HTTP status is only valid for HTTPS monitors")
		}
		if !monitor.IsValidTCPTLSMode(tlsMode) {
			return errors.New("grpc monitors support tls, tls_insecure, starttls, starttls_insecure or none")
		}
	default:
		return fmt.Errorf("unsupported monitor kind %q", kind)
	}

	return nil
}

// PreviewMonitor validates params like CreateMonitor/UpdateMonitor do and returns the monitor
// they would be read back as, without storing anything.
func PreviewMonitor(params CreateMonitorParams) (monitor.Monitor, error) {
	params.Kind = monitor.NormalizeKind(string(params.Kind))
	params = normalizeHeartbeatParams(params)
	if err := validateCreateMonitorParams(params); err != nil {
		return monitor.Monitor{}, err
	}
	params = normalizeCreateMonitorParams(params)
	item := monitor.Monitor{
		Name:               params.Name,
		Group:              strings.TrimSpace(params.Group),
		Kind:               params.Kind,
		Target:             params.Target,
		Interval:           params.Interval.Truncate(time.Second),
		Timeout:            params.Timeout.Truncate(time.Second),
		Enabled:            params.Enabled,
		TLSMode:            params.TLSMode,
		ExpectedStatusCode: params.ExpectedStatusCode,
		ExpectedText:       strings.TrimSpace(params.ExpectedText),
		CertWarningDays:    normalizeCertWarningDays(params.CertWarningDays),
	}
	item.ExecutorKind, item.ExecutorRef = normalizeMonitorExecutor(params.ExecutorKind, params.ExecutorRef)
	applyMonitorConfigJSON(&item, encodeMonitorConfigJSON(params))
	return item, nil
}
