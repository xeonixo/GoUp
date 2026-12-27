package httpserver

import (
	"database/sql"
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
	tlsMode := normalizeTLSMode(kind, monitor.TLSMode(strings.ToLower(strings.TrimSpace(r.FormValue("tls_mode")))))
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
		dnsRecordType := monitor.NormalizeDNSRecordType(strings.TrimSpace(r.FormValue("dns_record_type")))
		dnsServer := strings.TrimSpace(r.FormValue("dns_server"))
		if dnsHost != "" || dnsServer != "" || dnsRecordType != monitor.DNSRecordTypeMixed {
			target = monitor.ComposeDNSTarget(dnsHost, dnsRecordType, dnsServer)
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
			target = buildHTTPMonitorTarget(httpHost, httpPort, httpPath, tlsMode)
		} else {
			target = normalizeHTTPMonitorTarget(target, tlsMode)
		}

		if parsedTarget, parseErr := url.Parse(target); parseErr == nil {
			hostname := strings.TrimSpace(parsedTarget.Hostname())
			if hostname != "" {
				if isLiteralIPAddress(hostname) {
					tlsMode = monitor.ComposeHTTPSTLSMode(tlsMode, monitor.TCPAddressFamilyDual)
				} else {
					family := monitor.NormalizeTCPAddressFamily(strings.TrimSpace(r.FormValue("https_family")))
					tlsMode = monitor.ComposeHTTPSTLSMode(tlsMode, family)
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
				tlsMode = monitor.ComposeTCPTLSMode(tlsMode, true, monitor.TCPAddressFamilyDual)
			} else {
				family := monitor.NormalizeTCPAddressFamily(strings.TrimSpace(r.FormValue("tcp_family")))
				tlsMode = monitor.ComposeTCPTLSMode(tlsMode, true, family)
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
		sdnsRecordType := monitor.NormalizeDNSRecordType(strings.TrimSpace(r.FormValue("sdns_record_type")))
		sdnsEndpoint := strings.TrimSpace(r.FormValue("sdns_endpoint"))
		sdnsSNI := strings.TrimSpace(r.FormValue("sdns_sni"))
		if sdnsHost != "" || sdnsEndpoint != "" || sdnsSNI != "" {
			target = monitor.ComposeSDNSTarget(sdnsHost, sdnsRecordType, sdnsEndpoint, sdnsSNI)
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
					tlsMode = monitor.ComposeHTTPSTLSMode(tlsMode, monitor.TCPAddressFamilyDual)
				} else {
					family := monitor.NormalizeTCPAddressFamily(strings.TrimSpace(r.FormValue("https_family")))
					tlsMode = monitor.ComposeHTTPSTLSMode(tlsMode, family)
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
				tlsMode = monitor.ComposeTCPTLSMode(tlsMode, true, monitor.TCPAddressFamilyDual)
			} else {
				family := monitor.NormalizeTCPAddressFamily(strings.TrimSpace(r.FormValue("tcp_family")))
				tlsMode = monitor.ComposeTCPTLSMode(tlsMode, true, family)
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
		http.Redirect(w, r, s.tenantAppBase(r)+"?error="+url.QueryEscape("Tenant konnte nicht aufgelöst werden"), http.StatusSeeOther)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, s.tenantAppBase(r)+"?error="+url.QueryEscape("Formular konnte nicht gelesen werden"), http.StatusSeeOther)
		return
	}

	form, errMsg := s.parseMonitorForm(r)
	if errMsg != "" {
		http.Redirect(w, r, s.tenantAppBase(r)+"?error="+url.QueryEscape(errMsg), http.StatusSeeOther)
		return
	}
	monitorID, params, kind, executorOffline := form.id, form.params, form.params.Kind, form.executorOffline

	if monitorID > 0 {
		err = appStore.UpdateMonitor(r.Context(), store.UpdateMonitorParams{
			ID:                  monitorID,
			CreateMonitorParams: params,
		})
		if err != nil {
			if err == sql.ErrNoRows {
				http.Redirect(w, r, s.tenantAppBase(r)+"?error="+url.QueryEscape("Monitor wurde nicht gefunden"), http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, s.tenantAppBase(r)+"?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
			return
		}

		notice := "Monitor aktualisiert"
		if executorOffline {
			notice = "Monitor aktualisiert. Die gewählte Remote-Node ist derzeit offline."
		}
		http.Redirect(w, r, s.tenantAppBase(r)+"?notice="+url.QueryEscape(notice), http.StatusSeeOther)
		return
	}

	createdID, err := appStore.CreateMonitor(r.Context(), params)
	if err != nil {
		http.Redirect(w, r, s.tenantAppBase(r)+"?error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	notice := monitorCreatedNotice(kind)
	if executorOffline {
		notice = notice + ". Die gewählte Remote-Node ist derzeit offline."
	}
	if kind == monitor.KindHeartbeat {
		// The ping URL only exists now: show it on the detail page right away.
		http.Redirect(w, r, s.tenantAppBase(r)+"monitors/"+strconv.FormatInt(createdID, 10)+"?notice="+url.QueryEscape(notice), http.StatusSeeOther)
		return
	}

	http.Redirect(w, r, s.tenantAppBase(r)+"?notice="+url.QueryEscape(notice), http.StatusSeeOther)
}
