package httpserver

import (
	"database/sql"
	"errors"
	"goup/internal/monitor"
	store "goup/internal/store/sqlite"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func monitorCreatedNotice(kind monitor.Kind) string {
	label := strings.ToUpper(string(kind))
	if kind == monitor.KindSDNS {
		label = "Secure DNS"
	}
	return label + "-Monitor angelegt"
}

type monitorFormValues struct {
	id              int64
	params          store.CreateMonitorParams
	executorOffline bool
}

func composeTCPFormTLSMode(mode monitor.TLSMode, family monitor.TCPAddressFamily) monitor.TLSMode {
	securityMode, verifyCertificate, _, ok := monitor.ParseTCPTLSMode(mode)
	if !ok {
		return mode
	}
	return monitor.ComposeTCPTLSMode(securityMode, verifyCertificate, family)
}

// composeHTTPSFormTLSMode rebuilds an HTTPS/Prometheus TLS mode from the base the form
// submitted and the address family select. Unlike monitor.ComposeHTTPSTLSMode it keeps the
// certificate-verification bit, so a stored tls_insecure survives an unrelated form save.
// Unknown values are returned unchanged and rejected by the store.
func composeHTTPSFormTLSMode(mode monitor.TLSMode, family monitor.TCPAddressFamily) monitor.TLSMode {
	raw := strings.ToLower(strings.TrimSpace(string(mode)))
	if raw != "" && !monitor.IsValidHTTPSTLSMode(monitor.TLSMode(raw)) {
		return mode
	}
	base := raw
	for _, suffix := range []string{"_dual", "_ipv4", "_ipv6"} {
		base = strings.TrimSuffix(base, suffix)
	}
	if base == "" {
		// Empty means verified TLS, see monitor.ParseHTTPSTLSMode.
		base = string(monitor.TLSModeTLS)
	}
	return monitor.TLSMode(base + "_" + string(monitor.NormalizeTCPAddressFamily(string(family))))
}

// composeFormDNSTarget builds the stored DNS target from the form fields while keeping the
// record-type token verbatim: an unknown legacy value has to reach monitor.ParseDNSTargetStrict
// and be rejected instead of being rewritten to "mixed".
func composeFormDNSTarget(host, recordType, server string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	recordType = strings.ToLower(strings.TrimSpace(recordType))
	if recordType == "" {
		recordType = string(monitor.DNSRecordTypeMixed)
	}
	server = strings.TrimSpace(server)
	if recordType == string(monitor.DNSRecordTypeMixed) && server == "" {
		return host
	}
	return host + "|" + recordType + "|" + server
}

// composeFormSDNSTarget mirrors monitor.ComposeSDNSTarget but keeps the raw record-type token
// so monitor.NormalizeSDNSTarget can reject an unknown legacy value.
func composeFormSDNSTarget(name, recordType, endpoint, sni string) string {
	recordType = strings.ToLower(strings.TrimSpace(recordType))
	if recordType == "" {
		recordType = string(monitor.DNSRecordTypeMixed)
	}
	base := strings.TrimSpace(name) + "|" + recordType + "|" + strings.TrimSpace(endpoint)
	if sni = strings.TrimSpace(sni); sni != "" {
		return base + "|" + sni
	}
	return base
}

// invalidFormTLSMode rejects raw TLS mode text that the monitor kind cannot execute. The form
// used to rewrite unknown values to verified TLS; the API and the import path reject them, so
// the form has to as well.
func invalidFormTLSMode(kind monitor.Kind, mode monitor.TLSMode) bool {
	raw := strings.ToLower(strings.TrimSpace(string(mode)))
	switch kind {
	case monitor.KindHTTPS, monitor.KindPrometheus:
		return !monitor.IsValidHTTPSTLSMode(monitor.TLSMode(raw))
	case monitor.KindTCP, monitor.KindGRPC:
		return !monitor.IsValidTCPTLSMode(monitor.TLSMode(raw))
	case monitor.KindSMTP, monitor.KindIMAP:
		return !monitor.IsValidMailTLSMode(monitor.TLSMode(raw))
	default:
		return false
	}
}

// monitorCheckTimeoutGrace matches the runner's grace so a manual check and a scheduled check
// get the same budget.
const monitorCheckTimeoutGrace = 2 * time.Second

// effectiveMonitorCheckTimeout mirrors the runner's timeout normalisation: a non-positive
// stored timeout means one minute, not "no timeout" and not a two-second frame.
func effectiveMonitorCheckTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return time.Minute
	}
	return timeout
}

func carryHTTPMonitorUserinfo(submittedTarget, rebuiltTarget, httpHost string) string {
	submittedTarget = strings.TrimSpace(submittedTarget)
	submitted, err := url.Parse(submittedTarget)
	if err != nil || submitted == nil || submitted.User == nil || !strings.EqualFold(submitted.Hostname(), strings.Trim(strings.TrimSpace(httpHost), "[]")) {
		return rebuiltTarget
	}
	if scheme := strings.ToLower(submitted.Scheme); scheme != "http" && scheme != "https" {
		return rebuiltTarget
	}

	schemeEnd := strings.Index(submittedTarget, "://")
	if schemeEnd < 0 {
		return rebuiltTarget
	}
	authorityStart := schemeEnd + 3
	authorityEnd := len(submittedTarget)
	if end := strings.IndexAny(submittedTarget[authorityStart:], "/?#"); end >= 0 {
		authorityEnd = authorityStart + end
	}
	authority := submittedTarget[authorityStart:authorityEnd]
	at := strings.LastIndex(authority, "@")
	if at < 0 {
		return rebuiltTarget
	}
	rebuiltSchemeEnd := strings.Index(rebuiltTarget, "://")
	if rebuiltSchemeEnd < 0 {
		return rebuiltTarget
	}
	insertAt := rebuiltSchemeEnd + 3
	return rebuiltTarget[:insertAt] + authority[:at+1] + rebuiltTarget[insertAt:]
}

// parseMonitorForm turns the monitor form into what gets saved; save and test share it. The
// string is a user-facing error (a flash message), empty on success.
func (s *Server) parseMonitorForm(r *http.Request) (monitorFormValues, string) {
	var parsed monitorFormValues
	monitorIDRaw := strings.TrimSpace(r.FormValue("id"))
	var monitorID int64
	if monitorIDRaw != "" {
		parsedID, parseErr := strconv.ParseInt(monitorIDRaw, 10, 64)
		if parseErr != nil || parsedID <= 0 {
			return parsed, "Ungültige Monitor-ID"
		}
		monitorID = parsedID
	}

	intervalSeconds, err := strconv.Atoi(strings.TrimSpace(r.FormValue("interval_seconds")))
	if err != nil {
		return parsed, "Ungültiges Intervall"
	}
	// Heartbeat monitors use the timeout column as grace period, entered in its own field.
	timeoutFieldName := "timeout_seconds"
	if strings.EqualFold(strings.TrimSpace(r.FormValue("kind")), string(monitor.KindHeartbeat)) {
		timeoutFieldName = "heartbeat_grace_seconds"
	}
	timeoutSeconds, err := strconv.Atoi(strings.TrimSpace(r.FormValue(timeoutFieldName)))
	if err != nil {
		return parsed, "Ungültiges Timeout"
	}

	var expectedStatusCode *int
	expectedText := ""
	httpMethod := ""
	requestHeaders := ""
	requestBody := ""
	jsonPath := ""
	jsonPathExpected := ""
	checkMode := ""
	kind := monitor.NormalizeKind(r.FormValue("kind"))
	if kind == "" {
		kind = monitor.KindHTTPS
	}
	rawTLSMode := monitor.TLSMode(strings.ToLower(strings.TrimSpace(r.FormValue("tls_mode"))))
	if invalidFormTLSMode(kind, rawTLSMode) {
		return parsed, "Ungültige Eingaben"
	}
	tlsMode := rawTLSMode
	if kind != monitor.KindTCP && kind != monitor.KindGRPC {
		tlsMode = normalizeTLSMode(kind, rawTLSMode)
	}
	promQuery := ""
	promExpectedValue := ""
	promComparison := ""
	grpcService := ""
	if raw := strings.TrimSpace(r.FormValue("expected_status_code")); raw != "" && kind == monitor.KindHTTPS {
		value, err := strconv.Atoi(raw)
		if err != nil {
			return parsed, "Ungültiger erwarteter HTTP-Status"
		}
		expectedStatusCode = &value
	}
	if kind == monitor.KindHTTPS || kind == monitor.KindDNS || kind == monitor.KindUDP || kind == monitor.KindSDNS {
		expectedText = strings.TrimSpace(r.FormValue("expected_text"))
	}
	if kind == monitor.KindHTTPS {
		httpMethod = strings.TrimSpace(r.FormValue("http_method"))
		requestHeaders = strings.TrimSpace(r.FormValue("request_headers"))
		requestBody = r.FormValue("request_body")
		jsonPath = strings.TrimSpace(r.FormValue("json_path"))
		jsonPathExpected = strings.TrimSpace(r.FormValue("json_path_expected"))
		checkMode = monitor.NormalizeHTTPSCheckMode(r.FormValue("check_mode"))
	}
	if kind == monitor.KindPrometheus {
		promQuery = strings.TrimSpace(r.FormValue("prom_query"))
		promExpectedValue = strings.TrimSpace(r.FormValue("prom_expected_value"))
		promComparison = monitor.NormalizePromComparison(r.FormValue("prom_comparison"))
	}
	if kind == monitor.KindGRPC {
		grpcService = strings.TrimSpace(r.FormValue("grpc_service"))
	}

	target := strings.TrimSpace(r.FormValue("target"))
	if kind == monitor.KindDNS {
		dnsHost := strings.TrimSpace(r.FormValue("dns_host"))
		dnsRecordType := strings.ToLower(strings.TrimSpace(r.FormValue("dns_record_type")))
		dnsServer := strings.TrimSpace(r.FormValue("dns_server"))
		if dnsHost != "" || dnsServer != "" || (dnsRecordType != "" && dnsRecordType != string(monitor.DNSRecordTypeMixed)) {
			target = composeFormDNSTarget(dnsHost, dnsRecordType, dnsServer)
		}
		if normalizedTarget, normalizeErr := monitor.NormalizeDNSTarget(target); normalizeErr == nil {
			target = normalizedTarget
		}
	}
	if kind == monitor.KindHTTPS {
		httpHost := strings.TrimSpace(r.FormValue("http_host"))
		httpPort := strings.TrimSpace(r.FormValue("http_port"))
		httpPath := strings.TrimSpace(r.FormValue("http_path"))
		if httpHost != "" || httpPort != "" || httpPath != "" {
			target = carryHTTPMonitorUserinfo(target, buildHTTPMonitorTarget(httpHost, httpPort, httpPath, tlsMode), httpHost)
		} else {
			target = normalizeHTTPMonitorTarget(target, tlsMode)
		}

		if parsedTarget, parseErr := url.Parse(target); parseErr == nil {
			hostname := strings.TrimSpace(parsedTarget.Hostname())
			if hostname != "" {
				if isLiteralIPAddress(hostname) {
					tlsMode = composeHTTPSFormTLSMode(tlsMode, monitor.TCPAddressFamilyDual)
				} else {
					family := monitor.NormalizeTCPAddressFamily(strings.TrimSpace(r.FormValue("https_family")))
					tlsMode = composeHTTPSFormTLSMode(tlsMode, family)
				}
			}
		}
	}
	if kind == monitor.KindTCP {
		tcpHost := strings.TrimSpace(r.FormValue("tcp_host"))
		tcpPort := strings.TrimSpace(r.FormValue("tcp_port"))
		if tcpHost != "" || tcpPort != "" {
			target = strings.TrimSpace(net.JoinHostPort(strings.Trim(tcpHost, "[]"), tcpPort))
		}
		if host, _, splitErr := net.SplitHostPort(target); splitErr == nil {
			if isLiteralIPAddress(host) {
				tlsMode = composeTCPFormTLSMode(tlsMode, monitor.TCPAddressFamilyDual)
			} else {
				family := monitor.NormalizeTCPAddressFamily(strings.TrimSpace(r.FormValue("tcp_family")))
				tlsMode = composeTCPFormTLSMode(tlsMode, family)
			}
		}
	}
	if kind == monitor.KindSMTP || kind == monitor.KindIMAP {
		mailHost := strings.TrimSpace(r.FormValue("mail_host"))
		mailPort := strings.TrimSpace(r.FormValue("mail_port"))
		if mailHost != "" || mailPort != "" {
			target = strings.TrimSpace(net.JoinHostPort(strings.Trim(mailHost, "[]"), mailPort))
		}
		mailSecurityMode, mailVerifyCert, _ := monitor.ParseMailTLSMode(tlsMode)
		if rawSkip := strings.TrimSpace(r.FormValue("mail_skip_cert")); rawSkip != "" {
			mailSkipCert := strings.EqualFold(rawSkip, "on") || strings.EqualFold(rawSkip, "true") || rawSkip == "1"
			mailVerifyCert = !mailSkipCert
		} else if rawVerify := strings.TrimSpace(r.FormValue("mail_verify_cert")); rawVerify != "" {
			// Backward compatibility for older form payloads.
			mailVerifyCert = strings.EqualFold(rawVerify, "on") || strings.EqualFold(rawVerify, "true") || rawVerify == "1"
		}
		if mailSecurityMode == monitor.TLSModeNone {
			mailVerifyCert = false
		}
		mailFamily := monitor.TCPAddressFamilyDual
		if host, _, splitErr := net.SplitHostPort(target); splitErr == nil {
			if isLiteralIPAddress(host) {
				mailFamily = monitor.TCPAddressFamilyDual
			} else {
				mailFamily = monitor.NormalizeTCPAddressFamily(strings.TrimSpace(r.FormValue("mail_family")))
			}
		}
		tlsMode = monitor.ComposeMailTLSMode(mailSecurityMode, mailVerifyCert, mailFamily)
	}
	if kind == monitor.KindICMP {
		if !isLiteralIPAddress(target) && target != "" {
			switch strings.ToLower(strings.TrimSpace(r.FormValue("icmp_family"))) {
			case "ipv6":
				tlsMode = monitor.TLSModeSTARTTLS
			case "dual":
				tlsMode = monitor.TLSModeNone
			default:
				tlsMode = monitor.TLSModeTLS
			}
		} else {
			tlsMode = monitor.TLSModeNone
		}
	}
	if kind == monitor.KindSDNS {
		sdnsHost := strings.TrimSpace(r.FormValue("sdns_host"))
		sdnsRecordType := strings.ToLower(strings.TrimSpace(r.FormValue("sdns_record_type")))
		sdnsEndpoint := strings.TrimSpace(r.FormValue("sdns_endpoint"))
		sdnsSNI := strings.TrimSpace(r.FormValue("sdns_sni"))
		if sdnsHost != "" || sdnsEndpoint != "" || sdnsSNI != "" {
			target = composeFormSDNSTarget(sdnsHost, sdnsRecordType, sdnsEndpoint, sdnsSNI)
		}
		transport := monitor.NormalizeSDNSTransport(r.FormValue("sdns_transport"))
		method := monitor.NormalizeSDNSMethod(r.FormValue("sdns_method"))
		skipCert := strings.EqualFold(r.FormValue("sdns_skip_cert"), "on") || r.FormValue("sdns_skip_cert") == "1" || strings.EqualFold(r.FormValue("sdns_skip_cert"), "true")
		family := monitor.TCPAddressFamilyDual
		endpointHost := monitor.SDNSEndpointHost(transport, sdnsEndpoint)
		if endpointHost != "" && !isLiteralIPAddress(endpointHost) {
			family = monitor.NormalizeTCPAddressFamily(strings.TrimSpace(r.FormValue("sdns_family")))
		}
		if normalizedTarget, normalizeErr := monitor.NormalizeSDNSTarget(target, transport); normalizeErr == nil {
			target = normalizedTarget
		}
		tlsMode = monitor.ComposeSDNSMode(transport, method, !skipCert, family)
	}
	if kind == monitor.KindUDP {
		udpHost := strings.TrimSpace(r.FormValue("udp_host"))
		udpPort := strings.TrimSpace(r.FormValue("udp_port"))
		if udpHost != "" || udpPort != "" {
			target = strings.TrimSpace(net.JoinHostPort(strings.Trim(udpHost, "[]"), udpPort))
		}
		probeKind := monitor.NormalizeUDPProbeKind(strings.TrimSpace(r.FormValue("udp_check")))
		family := monitor.TCPAddressFamilyDual
		if host, _, splitErr := net.SplitHostPort(target); splitErr == nil {
			if !isLiteralIPAddress(host) {
				family = monitor.NormalizeTCPAddressFamily(strings.TrimSpace(r.FormValue("udp_family")))
			}
		}
		tlsMode = monitor.ComposeUDPMode(probeKind, family)
		if probeKind != monitor.UDPProbeKindWireGuard {
			expectedText = ""
		}
	}
	if kind == monitor.KindPrometheus {
		target = normalizeHTTPMonitorTarget(target, tlsMode)
		if parsedTarget, parseErr := url.Parse(target); parseErr == nil {
			hostname := strings.TrimSpace(parsedTarget.Hostname())
			if hostname != "" {
				if isLiteralIPAddress(hostname) {
					tlsMode = composeHTTPSFormTLSMode(tlsMode, monitor.TCPAddressFamilyDual)
				} else {
					family := monitor.NormalizeTCPAddressFamily(strings.TrimSpace(r.FormValue("https_family")))
					tlsMode = composeHTTPSFormTLSMode(tlsMode, family)
				}
			}
		}
	}
	if kind == monitor.KindGRPC {
		grpcHost := strings.TrimSpace(r.FormValue("tcp_host"))
		grpcPort := strings.TrimSpace(r.FormValue("tcp_port"))
		if grpcHost != "" || grpcPort != "" {
			target = strings.TrimSpace(net.JoinHostPort(strings.Trim(grpcHost, "[]"), grpcPort))
		}
		if host, _, splitErr := net.SplitHostPort(target); splitErr == nil {
			if isLiteralIPAddress(host) {
				tlsMode = composeTCPFormTLSMode(tlsMode, monitor.TCPAddressFamilyDual)
			} else {
				family := monitor.NormalizeTCPAddressFamily(strings.TrimSpace(r.FormValue("tcp_family")))
				tlsMode = composeTCPFormTLSMode(tlsMode, family)
			}
		}
	}

	executorKind, executorRef := parseMonitorExecutorSelection(strings.TrimSpace(r.FormValue("executor")))
	if kind == monitor.KindHeartbeat {
		executorKind, executorRef = "local", ""
	}
	executorOffline := false
	if executorKind == "remote" {
		tenantID := tenantIDFromRequest(r)
		if tenantID <= 0 {
			return parsed, "Tenant konnte nicht aufgelöst werden"
		}
		node, err := s.controlStore.GetRemoteNodeByTenantAndNodeID(r.Context(), tenantID, executorRef)
		if err != nil {
			return parsed, "Ausgewählte Remote-Node ist nicht verfügbar"
		}
		executorOffline = !node.IsOnline(time.Now().UTC())
	}

	parsed.id, parsed.executorOffline = monitorID, executorOffline
	parsed.params = store.CreateMonitorParams{
		Name:               strings.TrimSpace(r.FormValue("name")),
		Group:              strings.TrimSpace(r.FormValue("group")),
		ExecutorKind:       executorKind,
		ExecutorRef:        executorRef,
		Kind:               kind,
		Target:             target,
		Interval:           time.Duration(intervalSeconds) * time.Second,
		Timeout:            time.Duration(timeoutSeconds) * time.Second,
		Enabled:            r.FormValue("enabled") == "on",
		TLSMode:            tlsMode,
		ExpectedStatusCode: expectedStatusCode,
		ExpectedText:       expectedText,
		HTTPMethod:         httpMethod,
		RequestHeaders:     requestHeaders,
		RequestBody:        requestBody,
		JSONPath:           jsonPath,
		JSONPathExpected:   jsonPathExpected,
		CheckMode:          checkMode,
		PromQuery:          promQuery,
		PromExpectedValue:  promExpectedValue,
		PromComparison:     promComparison,
		GRPCService:        grpcService,
		NotifyOnRecovery:   r.FormValue("notify_on_recovery") == "on",
		RetryCount:         func() int { v, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("retry_count"))); return v }(),
		RetryInterval: func() time.Duration {
			v, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("retry_interval_seconds")))
			return time.Duration(v) * time.Second
		}(),
		CertWarningDays: func() int { v, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("cert_warning_days"))); return v }(),
		ConfirmAfter:    func() int { v, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("confirm_after"))); return v }(),
		// Invalid values are rejected by the store (only the offered intervals are valid).
		RemindEveryMinutes: func() int { v, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("remind_every"))); return v }(),
	}

	return parsed, ""
}

func (s *Server) handleSaveMonitor(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	appStore, err := s.appStore(r)
	if err != nil {
		s.dashboardActionRedirect(w, r, s.tenantAppBase(r)+"?error="+url.QueryEscape("Tenant konnte nicht aufgelöst werden"))
		return
	}

	if err := r.ParseForm(); err != nil {
		s.dashboardActionRedirect(w, r, s.tenantAppBase(r)+"?error="+url.QueryEscape("Formular konnte nicht gelesen werden"))
		return
	}

	form, errMsg := s.parseMonitorForm(r)
	if errMsg != "" {
		s.dashboardActionRedirect(w, r, s.tenantAppBase(r)+"?error="+url.QueryEscape(errMsg))
		return
	}
	monitorID, params, kind, executorOffline := form.id, form.params, form.params.Kind, form.executorOffline

	if monitorID > 0 {
		err = appStore.UpdateMonitor(r.Context(), store.UpdateMonitorParams{
			ID:                  monitorID,
			CreateMonitorParams: params,
			ExpectedUpdatedAt:   monitorUpdatedAtFromForm(r),
		})
		if err != nil {
			if errors.Is(err, store.ErrMonitorChanged) {
				s.dashboardActionRedirect(w, r, s.tenantAppBase(r)+"?error="+url.QueryEscape("Der Monitor wurde inzwischen von jemand anderem geändert. Lade die Seite neu und speichere deine Änderungen erneut."))
				return
			}
			if err == sql.ErrNoRows {
				s.dashboardActionRedirect(w, r, s.tenantAppBase(r)+"?error="+url.QueryEscape("Monitor wurde nicht gefunden"))
				return
			}
			s.dashboardActionRedirect(w, r, s.tenantAppBase(r)+"?error="+url.QueryEscape(err.Error()))
			return
		}

		notice := "Monitor aktualisiert"
		if executorOffline {
			notice = "Monitor aktualisiert. Die gewählte Remote-Node ist derzeit offline."
		}
		s.dashboardActionRedirect(w, r, s.tenantAppBase(r)+"?notice="+url.QueryEscape(notice))
		return
	}

	createdID, err := appStore.CreateMonitor(r.Context(), params)
	if err != nil {
		s.dashboardActionRedirect(w, r, s.tenantAppBase(r)+"?error="+url.QueryEscape(err.Error()))
		return
	}
	notice := monitorCreatedNotice(kind)
	if executorOffline {
		notice = notice + ". Die gewählte Remote-Node ist derzeit offline."
	}
	if kind == monitor.KindHeartbeat {
		// The ping URL only exists now: show it on the detail page right away.
		s.dashboardActionRedirect(w, r, s.tenantAppBase(r)+"monitors/"+strconv.FormatInt(createdID, 10)+"?notice="+url.QueryEscape(notice))
		return
	}

	s.dashboardActionRedirect(w, r, s.tenantAppBase(r)+"?notice="+url.QueryEscape(notice))
}

// monitorUpdatedAtFromForm returns the version the dialog was opened with; zero skips the check.
func monitorUpdatedAtFromForm(r *http.Request) time.Time {
	raw := strings.TrimSpace(r.FormValue("updated_at"))
	if raw == "" {
		return time.Time{}
	}
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}
	}
	return parsed
}
