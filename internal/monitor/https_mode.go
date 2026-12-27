package monitor

import "strings"

func NormalizeHTTPSTLSSecurityMode(mode TLSMode) TLSMode {
	securityMode, _, _ := ParseHTTPSTLSMode(mode)
	return securityMode
}

// ParseHTTPSTLSMode parses an HTTPS monitor TLS mode string and returns the
// canonical security mode, whether certificate verification is enabled, and
// the address family to use.
//
// Supported modes:
//   - "tls" (default): TLS with full certificate verification
//   - "tls_insecure": TLS without certificate verification (explicit)
//   - "starttls": TLS without certificate verification (backward-compatible alias for tls_insecure)
//   - "starttls_insecure": TLS without certificate verification (explicit)
//   - "none": plain HTTP, no TLS
//
// The _ipv4 / _ipv6 / _dual suffixes control address-family selection.
func ParseHTTPSTLSMode(mode TLSMode) (TLSMode, bool, TCPAddressFamily) {
	raw := strings.ToLower(strings.TrimSpace(string(mode)))
	if raw == "" {
		return TLSModeTLS, true, TCPAddressFamilyDual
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
	case strings.HasSuffix(raw, "_dual"):
		family = TCPAddressFamilyDual
		base = strings.TrimSuffix(raw, "_dual")
	}

	switch TLSMode(base) {
	case TLSModeNone:
		return TLSModeNone, false, family
	case TLSModeTLS:
		return TLSModeTLS, true, family
	case TLSModeSTARTTLS:
		// Backward-compatible: "starttls" for HTTPS monitors means TLS without
		// certificate verification (e.g. self-signed certs). Prefer tls_insecure
		// for new monitors.
		return TLSModeSTARTTLS, false, family
	case TLSModeTLSInsecure:
		// Explicit insecure mode: TLS without certificate verification.
		return TLSModeTLS, false, family
	case TLSModeSTARTTLSInsecure:
		// Explicit insecure STARTTLS mode.
		return TLSModeSTARTTLS, false, family
	default:
		return TLSModeTLS, true, family
	}
}

func ComposeHTTPSTLSMode(securityMode TLSMode, family TCPAddressFamily) TLSMode {
	securityMode = NormalizeHTTPSTLSSecurityMode(securityMode)
	family = NormalizeTCPAddressFamily(string(family))
	if family == TCPAddressFamilyDual {
		return TLSMode(string(securityMode) + "_dual")
	}
	return TLSMode(string(securityMode) + "_" + string(family))
}

func IsValidHTTPSTLSMode(mode TLSMode) bool {
	// Normalized like the TCP and mail validators: API and import clients must not have to
	// match the exact case and spacing of the canonical values.
	raw := strings.ToLower(strings.TrimSpace(string(mode)))
	if raw == "" {
		return true
	}
	bases := [...]string{"none", "tls", "tls_insecure", "starttls", "starttls_insecure"}
	suffixes := [...]string{"", "_ipv4", "_ipv6", "_dual"}
	for _, base := range bases {
		for _, suffix := range suffixes {
			if raw == base+suffix {
				return true
			}
		}
	}
	return false
}
