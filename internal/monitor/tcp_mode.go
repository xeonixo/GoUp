package monitor

import "strings"

type TCPAddressFamily string

const (
	TCPAddressFamilyDual TCPAddressFamily = "dual"
	TCPAddressFamilyIPv4 TCPAddressFamily = "ipv4"
	TCPAddressFamilyIPv6 TCPAddressFamily = "ipv6"
)

func NormalizeTCPAddressFamily(raw string) TCPAddressFamily {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(TCPAddressFamilyIPv4):
		return TCPAddressFamilyIPv4
	case string(TCPAddressFamilyIPv6):
		return TCPAddressFamilyIPv6
	default:
		return TCPAddressFamilyDual
	}
}

func NormalizeTCPTLSSecurityMode(mode TLSMode) TLSMode {
	securityMode, _, _, ok := ParseTCPTLSMode(mode)
	if !ok {
		return mode
	}
	return securityMode
}

// ParseTCPTLSMode parses a TCP monitor TLS mode string and returns the
// canonical security mode, whether certificate verification is enabled, the
// address family to use, and whether the raw mode is supported.
//
// Supported modes:
//   - "none" (default): plain TCP, no TLS
//   - "tls": TLS with full certificate verification
//   - "tls_insecure": TLS without certificate verification (explicit)
//   - "starttls": immediate TLS without verification (legacy alias, not STARTTLS negotiation)
//   - "starttls_insecure": immediate TLS without verification (legacy explicit alias)
//
// The _ipv4 / _ipv6 suffixes control address-family selection.
func ParseTCPTLSMode(mode TLSMode) (TLSMode, bool, TCPAddressFamily, bool) {
	base, family, ok := parseTCPTLSModeParts(mode)
	if !ok {
		return TLSModeNone, false, TCPAddressFamilyDual, false
	}

	switch TLSMode(base) {
	case TLSModeNone:
		return TLSModeNone, false, family, true
	case TLSModeTLS:
		return TLSModeTLS, true, family, true
	case TLSModeSTARTTLS:
		// Legacy TCP alias: immediate TLS without certificate verification.
		return TLSModeSTARTTLS, false, family, true
	case TLSModeTLSInsecure:
		return TLSModeTLSInsecure, false, family, true
	case TLSModeSTARTTLSInsecure:
		return TLSModeSTARTTLSInsecure, false, family, true
	default:
		return TLSModeNone, false, TCPAddressFamilyDual, false
	}
}

func parseTCPTLSModeParts(mode TLSMode) (string, TCPAddressFamily, bool) {
	raw := strings.ToLower(strings.TrimSpace(string(mode)))
	if raw == "" {
		return string(TLSModeNone), TCPAddressFamilyDual, true
	}

	family := TCPAddressFamilyDual
	base := raw
	switch {
	case strings.HasSuffix(raw, "_ipv4"):
		family = TCPAddressFamilyIPv4
		base = strings.TrimSuffix(raw, "_ipv4")
	case strings.HasSuffix(raw, "_ipv6"):
		family = TCPAddressFamilyIPv6
		base = strings.TrimSuffix(raw, "_ipv6")
	}

	switch TLSMode(base) {
	case TLSModeNone, TLSModeTLS, TLSModeTLSInsecure, TLSModeSTARTTLS, TLSModeSTARTTLSInsecure:
		return base, family, true
	default:
		return "", TCPAddressFamilyDual, false
	}
}

func ComposeTCPTLSMode(securityMode TLSMode, verifyCertificate bool, family TCPAddressFamily) TLSMode {
	normalized := NormalizeTCPTLSSecurityMode(securityMode)
	base := normalized
	switch normalized {
	case TLSModeNone:
		base = TLSModeNone
	case TLSModeTLS:
		if verifyCertificate {
			base = TLSModeTLS
		} else {
			base = TLSModeTLSInsecure
		}
	case TLSModeTLSInsecure:
		base = TLSModeTLSInsecure
	case TLSModeSTARTTLS:
		// Preserve the legacy immediate-TLS alias and its insecure behavior.
		base = TLSModeSTARTTLS
	case TLSModeSTARTTLSInsecure:
		base = TLSModeSTARTTLSInsecure
	default:
		return normalized
	}
	family = NormalizeTCPAddressFamily(string(family))
	if family == TCPAddressFamilyDual {
		return base
	}
	return TLSMode(string(base) + "_" + string(family))
}

func IsValidTCPTLSMode(mode TLSMode) bool {
	_, _, ok := parseTCPTLSModeParts(mode)
	return ok
}
