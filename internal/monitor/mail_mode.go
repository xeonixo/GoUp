package monitor

import "strings"

// NormalizeMailTLSSecurityMode returns the canonical security mode of a mail
// TLS mode string. Unknown values are reported unchanged (see
// ParseMailTLSMode); callers that need a safe fallback use IsValidMailTLSMode.
func NormalizeMailTLSSecurityMode(mode TLSMode) TLSMode {
	securityMode, _, _ := ParseMailTLSMode(mode)
	return securityMode
}

// ParseMailTLSMode parses a mail (SMTP/IMAP) TLS mode string and returns the
// security mode, whether the certificate must be verified, and the address
// family to use.
//
// Supported modes:
//   - "" (empty): TLS with full verification; a missing value must fail toward
//     the secure side, never toward plaintext
//   - "none": plaintext
//   - "tls": TLS with full certificate verification
//   - "tls_insecure": TLS without certificate verification (explicit)
//   - "starttls": STARTTLS with full certificate verification
//   - "starttls_insecure": STARTTLS without certificate verification
//
// The _ipv4 / _ipv6 suffixes control address-family selection.
//
// Unknown values are returned verbatim as the security mode instead of being
// silently downgraded to plaintext, so the checkers can reject them
// (fail-closed). Use IsValidMailTLSMode to validate raw configuration values.
func ParseMailTLSMode(mode TLSMode) (TLSMode, bool, TCPAddressFamily) {
	raw := strings.ToLower(strings.TrimSpace(string(mode)))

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
	case "":
		return TLSModeTLS, true, family
	case TLSModeNone:
		return TLSModeNone, false, family
	case TLSModeTLS:
		return TLSModeTLS, true, family
	case TLSModeSTARTTLS:
		return TLSModeSTARTTLS, true, family
	case TLSModeTLSInsecure:
		return TLSModeTLS, false, family
	case TLSModeSTARTTLSInsecure:
		return TLSModeSTARTTLS, false, family
	default:
		return TLSMode(base), false, family
	}
}

func ComposeMailTLSMode(securityMode TLSMode, verifyCertificate bool, family TCPAddressFamily) TLSMode {
	securityMode = NormalizeMailTLSSecurityMode(securityMode)
	family = NormalizeTCPAddressFamily(string(family))

	base := TLSModeNone
	switch securityMode {
	case TLSModeTLS:
		if verifyCertificate {
			base = TLSModeTLS
		} else {
			base = TLSModeTLSInsecure
		}
	case TLSModeSTARTTLS:
		if verifyCertificate {
			base = TLSModeSTARTTLS
		} else {
			base = TLSModeSTARTTLSInsecure
		}
	default:
		base = TLSModeNone
	}

	if family == TCPAddressFamilyDual {
		return base
	}
	return TLSMode(string(base) + "_" + string(family))
}

// mailTLSModeBaseWhitelist is the exact set of accepted mail TLS mode bases.
// Validation runs on the raw configured value: validating a normalised value
// would accept every typo.
var mailTLSModeBaseWhitelist = map[string]struct{}{
	"":                              {}, // empty means TLS, see ParseMailTLSMode
	string(TLSModeNone):             {},
	string(TLSModeTLS):              {},
	string(TLSModeSTARTTLS):         {},
	string(TLSModeTLSInsecure):      {},
	string(TLSModeSTARTTLSInsecure): {},
}

// IsValidMailTLSMode reports whether the RAW mode value is a supported mail TLS
// mode (optionally with an _ipv4/_ipv6 family suffix).
func IsValidMailTLSMode(mode TLSMode) bool {
	raw := strings.ToLower(strings.TrimSpace(string(mode)))
	switch {
	case strings.HasSuffix(raw, "_ipv4"):
		raw = strings.TrimSuffix(raw, "_ipv4")
	case strings.HasSuffix(raw, "_ipv6"):
		raw = strings.TrimSuffix(raw, "_ipv6")
	}
	_, ok := mailTLSModeBaseWhitelist[raw]
	return ok
}

// mailSecurityModeSupported reports whether mode is one the mail checkers can
// execute. Anything else must be rejected instead of falling back to a
// different protocol mode.
func mailSecurityModeSupported(mode TLSMode) bool {
	return mode == TLSModeNone || mode == TLSModeTLS || mode == TLSModeSTARTTLS
}
