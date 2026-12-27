package monitor

import (
	"fmt"
	"strings"
)

type UDPProbeKind string

const (
	UDPProbeKindDNS       UDPProbeKind = "dns"
	UDPProbeKindNTP       UDPProbeKind = "ntp"
	UDPProbeKindWireGuard UDPProbeKind = "wireguard"
)

func NormalizeUDPProbeKind(raw string) UDPProbeKind {
	normalized := strings.ToLower(strings.TrimSpace(raw))
	switch normalized {
	case string(UDPProbeKindDNS):
		return UDPProbeKindDNS
	case string(UDPProbeKindNTP):
		return UDPProbeKindNTP
	case string(UDPProbeKindWireGuard):
		return UDPProbeKindWireGuard
	default:
		return UDPProbeKind(normalized)
	}
}

func ParseUDPMode(mode TLSMode) (UDPProbeKind, TCPAddressFamily) {
	kind, family, _ := ParseUDPModeStrict(mode)
	return kind, family
}

func ParseUDPModeStrict(mode TLSMode) (UDPProbeKind, TCPAddressFamily, error) {
	kind, family, err := parseUDPMode(mode)
	if err != nil {
		return UDPProbeKind(string(mode)), family, err
	}
	if !IsValidUDPMode(mode) {
		return UDPProbeKind(string(mode)), family, fmt.Errorf("unknown udp mode %q", string(mode))
	}
	return kind, family, nil
}

func parseUDPMode(mode TLSMode) (UDPProbeKind, TCPAddressFamily, error) {
	raw := strings.ToLower(strings.TrimSpace(string(mode)))
	if raw == "" || raw == string(TLSModeNone) {
		return UDPProbeKindWireGuard, TCPAddressFamilyDual, nil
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

	switch base {
	case string(UDPProbeKindDNS):
		return UDPProbeKindDNS, family, nil
	case string(UDPProbeKindNTP):
		return UDPProbeKindNTP, family, nil
	case string(UDPProbeKindWireGuard):
		return UDPProbeKindWireGuard, family, nil
	default:
		return UDPProbeKind(base), family, fmt.Errorf("unknown udp probe kind %q", base)
	}
}

func ComposeUDPMode(kind UDPProbeKind, family TCPAddressFamily) TLSMode {
	kind = NormalizeUDPProbeKind(string(kind))
	family = TCPAddressFamily(strings.ToLower(strings.TrimSpace(string(family))))
	return TLSMode(string(kind) + "_" + string(family))
}

func IsValidUDPMode(mode TLSMode) bool {
	switch string(mode) {
	case "", string(TLSModeNone),
		"dns", "dns_ipv4", "dns_ipv6", "dns_dual",
		"ntp", "ntp_ipv4", "ntp_ipv6", "ntp_dual",
		"wireguard", "wireguard_ipv4", "wireguard_ipv6", "wireguard_dual":
		return true
	default:
		return false
	}
}

func IsExplicitUDPFamilyMode(mode TLSMode) bool {
	raw := strings.ToLower(strings.TrimSpace(string(mode)))
	return strings.HasSuffix(raw, "_ipv4") || strings.HasSuffix(raw, "_ipv6") || strings.HasSuffix(raw, "_dual")
}
