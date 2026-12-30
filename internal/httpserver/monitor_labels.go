package httpserver

import (
	"goup/internal/monitor"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func icmpDualStackLatencyLabel(message string) string {
	trimmed := strings.TrimSpace(message)
	if !strings.HasPrefix(trimmed, "ICMP dual stack") {
		return ""
	}
	parts := strings.Split(trimmed, " · ")
	if len(parts) < 3 {
		return ""
	}
	return strings.Join(parts[1:], " · ")
}

func formatLatencyLabel(duration time.Duration) string {
	if duration <= 0 {
		return "0ms"
	}
	if duration < time.Millisecond {
		return "<1ms"
	}
	if duration < time.Second {
		return strconv.FormatInt(duration.Milliseconds(), 10) + "ms"
	}
	seconds := duration.Seconds()
	formatted := strconv.FormatFloat(seconds, 'f', 2, 64)
	formatted = strings.TrimRight(strings.TrimRight(formatted, "0"), ".")
	return formatted + "s"
}

// normalizeHTTPSFormTLSMode returns the HTTPS/Prometheus TLS base without the address-family
// suffix while keeping the certificate-verification bit: a stored tls_insecure must not become
// verified tls through a form save. Unknown values are returned unchanged so the store rejects
// them instead of silently checking something else.
func normalizeHTTPSFormTLSMode(requested monitor.TLSMode) monitor.TLSMode {
	raw := strings.ToLower(strings.TrimSpace(string(requested)))
	if raw == "" {
		return monitor.TLSModeTLS
	}
	if !monitor.IsValidHTTPSTLSMode(monitor.TLSMode(raw)) {
		return monitor.TLSMode(raw)
	}
	base := raw
	for _, suffix := range []string{"_dual", "_ipv4", "_ipv6"} {
		base = strings.TrimSuffix(base, suffix)
	}
	switch monitor.TLSMode(base) {
	case monitor.TLSModeNone:
		return monitor.TLSModeNone
	case monitor.TLSModeSTARTTLS, monitor.TLSModeSTARTTLSInsecure:
		// Both are unverified; keep the spelling the user or the stored monitor used.
		return monitor.TLSMode(base)
	default:
		_, verifyCertificate, _ := monitor.ParseHTTPSTLSMode(monitor.TLSMode(raw))
		if verifyCertificate {
			return monitor.TLSModeTLS
		}
		return monitor.TLSModeTLSInsecure
	}
}

func normalizeTLSMode(kind monitor.Kind, requested monitor.TLSMode) monitor.TLSMode {
	switch kind {
	case monitor.KindHTTPS:
		return normalizeHTTPSFormTLSMode(requested)
	case monitor.KindTCP:
		return monitor.NormalizeTCPTLSSecurityMode(requested)
	case monitor.KindICMP:
		if requested == monitor.TLSModeNone || requested == monitor.TLSModeTLS || requested == monitor.TLSModeSTARTTLS {
			return requested
		}
		return monitor.TLSModeNone
	case monitor.KindSMTP:
		if monitor.IsValidMailTLSMode(requested) {
			return requested
		}
		return monitor.TLSModeSTARTTLS
	case monitor.KindIMAP:
		if monitor.IsValidMailTLSMode(requested) {
			return requested
		}
		return monitor.TLSModeTLS
	case monitor.KindUDP:
		if monitor.IsValidUDPMode(requested) {
			return requested
		}
		return monitor.TLSModeNone
	case monitor.KindSDNS:
		if monitor.IsValidSDNSMode(requested) {
			return requested
		}
		return monitor.ComposeSDNSMode(monitor.SDNSTransportDoH, monitor.SDNSMethodPOST, true, monitor.TCPAddressFamilyDual)
	case monitor.KindDNS, monitor.KindWhois, monitor.KindHeartbeat:
		return monitor.TLSModeNone
	case monitor.KindPrometheus:
		return normalizeHTTPSFormTLSMode(requested)
	case monitor.KindGRPC:
		return monitor.NormalizeTCPTLSSecurityMode(requested)
	default:
		return requested
	}
}

func parseMonitorExecutorSelection(raw string) (executorKind string, executorRef string) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "local") {
		return "local", ""
	}
	if strings.HasPrefix(strings.ToLower(raw), "remote:") {
		ref := strings.TrimSpace(raw[len("remote:"):])
		if ref == "" {
			return "local", ""
		}
		return "remote", ref
	}
	return "local", ""
}

func redactMonitorTargetUserinfo(raw string) string {
	value := strings.TrimSpace(raw)
	authorityStart := 0
	if schemeEnd := strings.Index(value, "://"); schemeEnd >= 0 {
		authorityStart = schemeEnd + 3
	} else if strings.HasPrefix(value, "//") {
		authorityStart = 2
	}
	authorityEnd := len(value)
	if end := strings.IndexAny(value[authorityStart:], "/?#"); end >= 0 {
		authorityEnd = authorityStart + end
	}
	authority := value[authorityStart:authorityEnd]
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		return value[:authorityStart] + authority[at+1:] + value[authorityEnd:]
	}
	return value
}

func monitorTargetLabel(item monitor.Monitor) string {
	if item.Kind == monitor.KindHeartbeat {
		return heartbeatSubtitle(nil, item)
	}
	if item.Kind == monitor.KindHTTPS || item.Kind == monitor.KindPrometheus {
		return redactMonitorTargetUserinfo(item.Target)
	}
	if item.Kind == monitor.KindDNS {
		parsed := monitor.ParseDNSTarget(item.Target)
		parts := make([]string, 0, 3)
		if parsed.Host != "" {
			parts = append(parts, parsed.Host)
		}
		switch monitor.NormalizeDNSRecordType(string(parsed.RecordType)) {
		case monitor.DNSRecordTypeA:
			parts = append(parts, "A")
		case monitor.DNSRecordTypeAAAA:
			parts = append(parts, "AAAA")
		case monitor.DNSRecordTypeCNAME:
			parts = append(parts, "CNAME")
		case monitor.DNSRecordTypeMX:
			parts = append(parts, "MX")
		case monitor.DNSRecordTypeTXT:
			parts = append(parts, "TXT")
		case monitor.DNSRecordTypeNS:
			parts = append(parts, "NS")
		case monitor.DNSRecordTypeSRV:
			parts = append(parts, "SRV")
		case monitor.DNSRecordTypeCAA:
			parts = append(parts, "CAA")
		case monitor.DNSRecordTypeSOA:
			parts = append(parts, "SOA")
		default:
			parts = append(parts, "A+AAAA")
		}
		if parsed.Server != "" {
			parts = append(parts, "via "+parsed.Server)
		}
		if len(parts) > 0 {
			return strings.Join(parts, " · ")
		}
		return item.Target
	}
	if item.Kind == monitor.KindSDNS {
		parsed := monitor.ParseSDNSTarget(item.Target)
		parts := make([]string, 0, 4)
		if parsed.Name != "" {
			parts = append(parts, parsed.Name)
		}
		parts = append(parts, sdnsRecordLabel(parsed.RecordType))
		if parsed.Endpoint != "" {
			parts = append(parts, "via "+parsed.Endpoint)
		}
		if parsed.SNI != "" {
			parts = append(parts, "SNI "+parsed.SNI)
		}
		if len(parts) > 0 {
			return strings.Join(parts, " · ")
		}
		return item.Target
	}
	if item.Kind != monitor.KindTCP {
		return item.Target
	}
	host, port, err := net.SplitHostPort(item.Target)
	if err != nil {
		return item.Target
	}
	if host == "" {
		host = "localhost"
	}
	return net.JoinHostPort(host, port)
}

func monitorTLSModeLabel(item monitor.Monitor) string {
	switch item.Kind {
	case monitor.KindHTTPS:
		return ""
	case monitor.KindSMTP, monitor.KindIMAP:
		if !monitor.IsValidMailTLSMode(item.TLSMode) {
			// The checker rejects unknown modes; labeling them "TLS (selfsigned)" would claim
			// a security mode the monitor never runs.
			return "Invalid TLS mode"
		}
		securityMode, verifyCertificate, family := monitor.ParseMailTLSMode(item.TLSMode)
		parts := make([]string, 0, 2)
		switch securityMode {
		case monitor.TLSModeNone:
			parts = append(parts, "Plaintext")
		case monitor.TLSModeSTARTTLS:
			if verifyCertificate {
				parts = append(parts, "STARTTLS")
			} else {
				parts = append(parts, "STARTTLS (selfsigned)")
			}
		default:
			if verifyCertificate {
				parts = append(parts, "TLS")
			} else {
				parts = append(parts, "TLS (selfsigned)")
			}
		}
		host := ""
		if parsedHost, _, err := net.SplitHostPort(strings.TrimSpace(item.Target)); err == nil {
			host = strings.TrimSpace(strings.Trim(parsedHost, "[]"))
		}
		if host != "" && !isLiteralIPAddress(host) {
			switch family {
			case monitor.TCPAddressFamilyIPv4:
				parts = append(parts, "IPv4")
			case monitor.TCPAddressFamilyIPv6:
				parts = append(parts, "IPv6")
			default:
				parts = append(parts, "Dual Stack")
			}
		}
		return strings.Join(parts, " · ")
	case monitor.KindTCP, monitor.KindGRPC:
		securityMode, verifyCertificate, family, _ := monitor.ParseTCPTLSMode(item.TLSMode)
		parts := make([]string, 0, 2)
		switch securityMode {
		case monitor.TLSModeTLS, monitor.TLSModeTLSInsecure:
			if verifyCertificate {
				parts = append(parts, "TLS")
			} else {
				parts = append(parts, "TLS (selfsigned)")
			}
		case monitor.TLSModeSTARTTLS, monitor.TLSModeSTARTTLSInsecure:
			parts = append(parts, "TLS (selfsigned)")
		}
		switch family {
		case monitor.TCPAddressFamilyIPv4:
			parts = append(parts, "IPv4")
		case monitor.TCPAddressFamilyIPv6:
			parts = append(parts, "IPv6")
		}
		return strings.Join(parts, " · ")
	case monitor.KindICMP:
		switch item.TLSMode {
		case monitor.TLSModeTLS:
			return "IPv4"
		case monitor.TLSModeSTARTTLS:
			return "IPv6"
		case monitor.TLSModeNone:
			if !isLiteralIPAddress(item.Target) {
				return "Dual Stack"
			}
			return ""
		default:
			return ""
		}
	case monitor.KindUDP:
		probeKind, family := monitor.ParseUDPMode(item.TLSMode)
		kindLabel := "WireGuard"
		switch probeKind {
		case monitor.UDPProbeKindDNS:
			kindLabel = "DNS"
		case monitor.UDPProbeKindNTP:
			kindLabel = "NTP"
		}
		if monitor.IsExplicitUDPFamilyMode(item.TLSMode) {
			switch family {
			case monitor.TCPAddressFamilyIPv4:
				return kindLabel + " · IPv4"
			case monitor.TCPAddressFamilyIPv6:
				return kindLabel + " · IPv6"
			default:
				return kindLabel + " · Dual Stack"
			}
		}
		return kindLabel
	case monitor.KindSDNS:
		parsed := monitor.ParseSDNSTarget(item.Target)
		host := monitor.SDNSEndpointHost(monitor.SDNSTransportOf(item.TLSMode), parsed.Endpoint)
		return sdnsModeLabel(item.TLSMode, host)
	default:
		return ""
	}
}

func sdnsRecordLabel(recordType monitor.DNSRecordType) string {
	switch monitor.NormalizeDNSRecordType(string(recordType)) {
	case monitor.DNSRecordTypeA:
		return "A"
	case monitor.DNSRecordTypeAAAA:
		return "AAAA"
	case monitor.DNSRecordTypeCNAME:
		return "CNAME"
	case monitor.DNSRecordTypeMX:
		return "MX"
	case monitor.DNSRecordTypeTXT:
		return "TXT"
	case monitor.DNSRecordTypeNS:
		return "NS"
	case monitor.DNSRecordTypeSRV:
		return "SRV"
	case monitor.DNSRecordTypeCAA:
		return "CAA"
	case monitor.DNSRecordTypeSOA:
		return "SOA"
	default:
		return "A+AAAA"
	}
}

func sdnsModeLabel(mode monitor.TLSMode, endpointHost string) string {
	settings, err := monitor.ParseSDNSMode(mode)
	if err != nil {
		// The checker rejects unknown modes; do not claim a transport it never runs.
		return ""
	}
	label := settings.Transport.Label()
	if settings.Transport.UsesHTTP() {
		if settings.Method == monitor.SDNSMethodGET {
			label += " GET"
		} else {
			label += " POST"
		}
	}
	if !settings.Verify {
		label += " (selfsigned)"
	}
	host := strings.Trim(strings.TrimSpace(endpointHost), "[]")
	if host == "" || isLiteralIPAddress(host) {
		return label
	}
	switch settings.Family {
	case monitor.TCPAddressFamilyIPv4:
		return label + " · IPv4"
	case monitor.TCPAddressFamilyIPv6:
		return label + " · IPv6"
	default:
		return label + " · Dual Stack"
	}
}

func isTimeoutMessage(message string) bool {
	text := strings.ToLower(strings.TrimSpace(message))
	if text == "" {
		return false
	}
	return strings.Contains(text, "timeout") ||
		strings.Contains(text, "timed out") ||
		strings.Contains(text, "deadline exceeded") ||
		strings.Contains(text, "i/o timeout") ||
		// Aggregated checks report a spent per-check budget instead of a socket timeout, and a
		// canceled or address-less attempt has no measured latency either. "no address" also
		// matches "no addresses" (the single-family and aggregated absence wordings).
		strings.Contains(text, "check budget exhausted") ||
		strings.Contains(text, "no address") ||
		strings.Contains(text, "canceled")
}

func normalizeHTTPMonitorTarget(raw string, mode monitor.TLSMode) string {
	target := strings.TrimSpace(raw)
	if target == "" {
		return target
	}
	if strings.Contains(target, "://") {
		return target
	}
	target = strings.TrimPrefix(target, "//")
	if mode == monitor.TLSModeNone {
		return "http://" + target
	}
	return "https://" + target
}

func isLiteralIPAddress(raw string) bool {
	target := strings.TrimSpace(raw)
	target = strings.Trim(target, "[]")
	if target == "" {
		return false
	}
	_, err := netip.ParseAddr(target)
	return err == nil
}

func monitorHTTPKindLabel(target string, mode monitor.TLSMode) string {
	securityMode, verifyCertificate, family := monitor.ParseHTTPSTLSMode(mode)
	base := "HTTPS"
	switch {
	case securityMode == monitor.TLSModeNone:
		base = "HTTP"
	case !verifyCertificate:
		// tls_insecure and the legacy starttls alias check without verification.
		base = "HTTPS (selfsigned)"
	}

	parsed, err := url.Parse(strings.TrimSpace(target))
	hasLiteralIPHost := false
	if err == nil && parsed != nil {
		hostname := strings.TrimSpace(parsed.Hostname())
		hasLiteralIPHost = isLiteralIPAddress(hostname)
	}

	switch family {
	case monitor.TCPAddressFamilyIPv4:
		return base + " · IPv4"
	case monitor.TCPAddressFamilyIPv6:
		return base + " · IPv6"
	case monitor.TCPAddressFamilyDual:
		if !hasLiteralIPHost {
			return base + " · Dual Stack"
		}
		return base
	default:
		return base
	}
}

func buildHTTPMonitorTarget(host string, port string, path string, mode monitor.TLSMode) string {
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if host == "" {
		return normalizeHTTPMonitorTarget(path, mode)
	}
	port = strings.TrimSpace(port)
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if address, err := netip.ParseAddr(host); err == nil && address.Is6() {
		host = "[" + host + "]"
	}
	path = strings.TrimSpace(path)
	if path != "" && !strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "?") {
		path = "/" + path
	}

	scheme := "https://"
	if mode == monitor.TLSModeNone {
		scheme = "http://"
	}
	return scheme + host + path
}

// ========== Tenant-Specific Login Handlers (Multi-Tenant SSO) ==========
