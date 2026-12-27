package monitor

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

// errInvalidDNSRecordType marks a record-type token that is not in the
// allowlist. It is checked with errors.Is so callers can report the audit
// contract message instead of echoing user input.
var errInvalidDNSRecordType = errors.New("invalid dns record type")

type DNSRecordType string

const (
	DNSRecordTypeMixed DNSRecordType = "mixed"
	DNSRecordTypeA     DNSRecordType = "a"
	DNSRecordTypeAAAA  DNSRecordType = "aaaa"
	DNSRecordTypeCNAME DNSRecordType = "cname"
	DNSRecordTypeMX    DNSRecordType = "mx"
	DNSRecordTypeTXT   DNSRecordType = "txt"
	DNSRecordTypeNS    DNSRecordType = "ns"
	DNSRecordTypeSRV   DNSRecordType = "srv"
	DNSRecordTypeCAA   DNSRecordType = "caa"
	DNSRecordTypeSOA   DNSRecordType = "soa"
)

type DNSTarget struct {
	Host       string
	RecordType DNSRecordType
	Server     string
}

// IsValidDNSRecordType reports whether raw (the stored record-type token itself,
// not a normalized value) is a supported DNS record type. Validating the raw
// token stops an unknown value from silently becoming "mixed" (A+AAAA).
func IsValidDNSRecordType(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(DNSRecordTypeMixed),
		string(DNSRecordTypeA),
		string(DNSRecordTypeAAAA),
		string(DNSRecordTypeCNAME),
		string(DNSRecordTypeMX),
		string(DNSRecordTypeTXT),
		string(DNSRecordTypeNS),
		string(DNSRecordTypeSRV),
		string(DNSRecordTypeCAA),
		string(DNSRecordTypeSOA):
		return true
	default:
		return false
	}
}
func NormalizeDNSRecordType(value string) DNSRecordType {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case string(DNSRecordTypeA):
		return DNSRecordTypeA
	case string(DNSRecordTypeAAAA):
		return DNSRecordTypeAAAA
	case string(DNSRecordTypeCNAME):
		return DNSRecordTypeCNAME
	case string(DNSRecordTypeMX):
		return DNSRecordTypeMX
	case string(DNSRecordTypeTXT):
		return DNSRecordTypeTXT
	case string(DNSRecordTypeNS):
		return DNSRecordTypeNS
	case string(DNSRecordTypeSRV):
		return DNSRecordTypeSRV
	case string(DNSRecordTypeCAA):
		return DNSRecordTypeCAA
	case string(DNSRecordTypeSOA):
		return DNSRecordTypeSOA
	default:
		return DNSRecordTypeMixed
	}
}

// ParseDNSTargetStrict parses a stored DNS target and validates it: the
// record-type token must be on the allowlist, the host must be a hostname
// (no port, no IP literal), and a configured resolver must be a valid address.
func ParseDNSTargetStrict(raw string) (DNSTarget, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DNSTarget{}, fmt.Errorf("DNS target must be a hostname (e.g. example.com)")
	}
	parts := strings.SplitN(trimmed, "|", 3)
	target := DNSTarget{
		Host:       strings.TrimSpace(parts[0]),
		RecordType: DNSRecordTypeMixed,
	}
	if len(parts) >= 2 {
		token := strings.TrimSpace(parts[1])
		if !IsValidDNSRecordType(token) {
			return DNSTarget{}, fmt.Errorf("%w %q", errInvalidDNSRecordType, token)
		}
		target.RecordType = NormalizeDNSRecordType(token)
	}
	if len(parts) >= 3 {
		target.Server = strings.TrimSpace(parts[2])
	}
	if err := validateDNSHostname(target.Host); err != nil {
		return DNSTarget{}, err
	}
	server, err := NormalizeDNSServer(target.Server)
	if err != nil {
		return DNSTarget{}, err
	}
	target.Server = server
	return target, nil
}

// validateDNSHostname enforces the hostname-only DNS target contract:
// no port, no IP literal, valid labels only.
func validateDNSHostname(host string) error {
	const hostnameErr = "DNS target must be a hostname (e.g. example.com)"
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return fmt.Errorf("%s", hostnameErr)
	}
	if strings.ContainsAny(trimmed, " /\\@|") {
		return fmt.Errorf("%s", hostnameErr)
	}
	if strings.Contains(trimmed, ":") {
		return fmt.Errorf("DNS target must be a hostname without a port (e.g. example.com)")
	}
	if _, ok := parseIPLiteral(trimmed); ok {
		return fmt.Errorf("DNS target must be a hostname, not an IP address")
	}
	name := strings.TrimSuffix(trimmed, ".")
	if name == "" || len(name) > 253 {
		return fmt.Errorf("%s", hostnameErr)
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("%s", hostnameErr)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("%s", hostnameErr)
		}
		for _, r := range label {
			if !dnsLabelRune(r) {
				return fmt.Errorf("%s", hostnameErr)
			}
		}
	}
	return nil
}

// dnsLabelRune allows letters, digits, hyphens and the underscores used by
// SRV-style names (_service._proto.example.com).
func dnsLabelRune(r rune) bool {
	return r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

// parseIPLiteral parses an IP address literal, keeping IPv6 zones
// (fe80::1%eth0) usable for scoped nameservers.
func parseIPLiteral(raw string) (netip.Addr, bool) {
	trimmed := strings.Trim(strings.TrimSpace(raw), "[]")
	if trimmed == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr, true
}

func ParseDNSTarget(raw string) DNSTarget {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DNSTarget{RecordType: DNSRecordTypeMixed}
	}
	parts := strings.SplitN(trimmed, "|", 3)
	if len(parts) == 1 {
		return DNSTarget{Host: trimmed, RecordType: DNSRecordTypeMixed}
	}
	result := DNSTarget{
		Host:       strings.TrimSpace(parts[0]),
		RecordType: NormalizeDNSRecordType(parts[1]),
	}
	if len(parts) >= 3 {
		result.Server = strings.TrimSpace(parts[2])
	}
	if result.Host == "" {
		result.Host = trimmed
		result.RecordType = DNSRecordTypeMixed
		result.Server = ""
	}
	return result
}

func ComposeDNSTarget(host string, recordType DNSRecordType, server string) string {
	normalizedHost := strings.TrimSpace(host)
	if normalizedHost == "" {
		return ""
	}
	normalizedRecordType := NormalizeDNSRecordType(string(recordType))
	normalizedServer, err := NormalizeDNSServer(server)
	if err != nil {
		normalizedServer = strings.TrimSpace(server)
	}
	if normalizedRecordType == DNSRecordTypeMixed && normalizedServer == "" {
		return normalizedHost
	}
	return normalizedHost + "|" + string(normalizedRecordType) + "|" + normalizedServer
}

// NormalizeDNSTarget validates and canonicalizes a stored DNS target.
func NormalizeDNSTarget(raw string) (string, error) {
	target, err := ParseDNSTargetStrict(raw)
	if err != nil {
		return "", err
	}
	return ComposeDNSTarget(target.Host, target.RecordType, target.Server), nil
}

func NormalizeDNSServer(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	host, port, err := splitOptionalHostPort(trimmed, "53")
	if err != nil {
		return "", fmt.Errorf("invalid DNS server: %w", err)
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return "", fmt.Errorf("invalid DNS server: missing host")
	}
	if _, ok := parseIPLiteral(host); !ok {
		if strings.ContainsAny(host, " /\\@|") || strings.Contains(host, ":") {
			return "", fmt.Errorf("invalid DNS server: %q is not a hostname or IP address", host)
		}
		if err := validateDNSHostname(host); err != nil {
			return "", fmt.Errorf("invalid DNS server: invalid host")
		}
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber <= 0 || portNumber > 65535 {
		return "", fmt.Errorf("invalid DNS server: invalid port")
	}
	return net.JoinHostPort(host, port), nil
}

func splitOptionalHostPort(raw string, defaultPort string) (string, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", defaultPort, nil
	}
	if strings.HasPrefix(trimmed, "[") {
		if strings.HasSuffix(trimmed, "]") {
			return strings.Trim(strings.TrimSpace(trimmed), "[]"), defaultPort, nil
		}
		host, port, err := net.SplitHostPort(trimmed)
		if err != nil {
			return "", "", err
		}
		return strings.Trim(host, "[]"), strings.TrimSpace(port), nil
	}
	if ip := net.ParseIP(trimmed); ip != nil {
		return trimmed, defaultPort, nil
	}
	if strings.Count(trimmed, ":") == 1 {
		host, port, err := net.SplitHostPort(trimmed)
		if err != nil {
			return "", "", err
		}
		return strings.TrimSpace(host), strings.TrimSpace(port), nil
	}
	return trimmed, defaultPort, nil
}
