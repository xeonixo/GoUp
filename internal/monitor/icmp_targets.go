package monitor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"syscall"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// errICMPFamilyUnavailable marks a resolution result where the requested
// address family has no (usable) addresses. Dual-stack checks treat such a
// family as neutral ("n/a") instead of down: a host with only A records is not
// unhealthy.
var errICMPFamilyUnavailable = errors.New("icmp address family has no addresses")

// errICMPTargetBlocked is returned when the monitor network policy refuses the
// target (cloud metadata endpoints, or private/link-local addresses when
// GOUP_MONITOR_ALLOW_PRIVATE=false).
var errICMPTargetBlocked = errors.New("target address is blocked")

// icmpLookupIPAddr resolves a hostname. It is a variable so tests can stub DNS.
var icmpLookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

type resolvedICMPTarget struct {
	ip            net.IP
	zone          string
	network       string
	protocol      icmpProtocol
	replyProtocol int
}

func (t resolvedICMPTarget) address() string {
	if t.zone != "" {
		return t.ip.String() + "%" + t.zone
	}
	return t.ip.String()
}

// resolveICMPTargets normalises the target and returns the addresses to probe.
//
// Literal addresses define their own family: a configured IPv4/IPv6 preference
// is ignored for them (the UI already forces "auto" for literals; API/import
// rows can still carry a mismatching family, see the store-validation leftover).
//
// Addresses rejected by the monitor network policy are dropped. When nothing
// usable remains the returned error wraps errICMPTargetBlocked. When a
// hostname resolves but the requested family has no addresses the error wraps
// errICMPFamilyUnavailable.
func resolveICMPTargets(ctx context.Context, target string, family icmpAddressFamily) ([]resolvedICMPTarget, error) {
	host, err := normalizeICMPTarget(target)
	if err != nil {
		return nil, err
	}

	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		resolved, err := icmpTargetForIPWithZone(net.IP(addr.AsSlice()), addr.Zone())
		if err != nil {
			return nil, err
		}
		return []resolvedICMPTarget{resolved}, nil
	}

	ips, err := icmpLookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses for %s: %w", host, errICMPFamilyUnavailable)
	}

	v4, v6, blocked, splitErr := splitICMPTargets(ips)
	if splitErr != nil {
		return nil, splitErr
	}
	if len(v4)+len(v6) == 0 {
		if blocked > 0 {
			return nil, fmt.Errorf("%w: every address of %s is refused by the monitor network policy", errICMPTargetBlocked, host)
		}
		return nil, fmt.Errorf("no usable IP addresses for %s: %w", host, errICMPFamilyUnavailable)
	}

	switch family {
	case icmpAddressFamilyIPv4:
		if len(v4) == 0 {
			return nil, fmt.Errorf("no IPv4 addresses for %s: %w", host, errICMPFamilyUnavailable)
		}
		return v4, nil
	case icmpAddressFamilyIPv6:
		if len(v6) == 0 {
			return nil, fmt.Errorf("no IPv6 addresses for %s: %w", host, errICMPFamilyUnavailable)
		}
		return v6, nil
	}

	targets := make([]resolvedICMPTarget, 0, len(v4)+len(v6))
	targets = append(targets, v4...)
	targets = append(targets, v6...)
	return targets, nil
}

// icmpTargetForIP builds the probe descriptor for an address, applying the
// monitor network policy. The error wraps errICMPTargetBlocked when the address
// may not be contacted.
func icmpTargetForIP(ip net.IP) (resolvedICMPTarget, error) {
	if !monitorAllowsIP(ip) {
		return resolvedICMPTarget{}, fmt.Errorf("%w: %s is refused by the monitor network policy", errICMPTargetBlocked, ip)
	}
	if ip4 := ip.To4(); ip4 != nil {
		return resolvedICMPTarget{
			ip:            ip4,
			network:       "ip4:icmp",
			protocol:      icmpProtocol{requestType: ipv4.ICMPTypeEcho, replyType: ipv4.ICMPTypeEchoReply},
			replyProtocol: 1,
		}, nil
	}
	return resolvedICMPTarget{
		ip:            ip,
		network:       "ip6:ipv6-icmp",
		protocol:      icmpProtocol{requestType: ipv6.ICMPTypeEchoRequest, replyType: ipv6.ICMPTypeEchoReply},
		replyProtocol: 58,
	}, nil
}

func icmpTargetForIPWithZone(ip net.IP, zone string) (resolvedICMPTarget, error) {
	target, err := icmpTargetForIP(ip)
	if err != nil {
		return resolvedICMPTarget{}, err
	}
	if zone != "" {
		if target.ip.To4() != nil {
			return resolvedICMPTarget{}, fmt.Errorf("icmp target zone %q cannot be used with an IPv4 address", zone)
		}
		target.zone = zone
	}
	return target, nil
}

func splitICMPTargets(ips []net.IPAddr) (v4 []resolvedICMPTarget, v6 []resolvedICMPTarget, blocked int, err error) {
	v4 = make([]resolvedICMPTarget, 0, len(ips))
	v6 = make([]resolvedICMPTarget, 0, len(ips))
	for _, candidate := range ips {
		target, targetErr := icmpTargetForIPWithZone(candidate.IP, candidate.Zone)
		if targetErr != nil {
			if errors.Is(targetErr, errICMPTargetBlocked) {
				blocked++
				continue
			}
			return nil, nil, blocked, targetErr
		}
		if target.ip.To4() != nil {
			v4 = append(v4, target)
			continue
		}
		v6 = append(v6, target)
	}
	return v4, v6, blocked, nil
}

func normalizeICMPTarget(raw string) (string, error) {
	target := strings.TrimSpace(raw)
	if target == "" {
		return "", errors.New("target is required")
	}

	if strings.Contains(target, "://") {
		parsed, err := url.Parse(target)
		if err == nil {
			host := strings.TrimSpace(parsed.Hostname())
			if host != "" {
				target = host
			}
		}
	}

	if host, _, err := net.SplitHostPort(target); err == nil {
		target = strings.TrimSpace(host)
	}

	target = strings.Trim(target, "[]")
	if target == "" {
		return "", errors.New("target is required")
	}

	if addr, err := netip.ParseAddr(target); err == nil {
		return addr.String(), nil
	}

	if strings.ContainsAny(target, " /\\@") {
		return "", fmt.Errorf("icmp target must be a valid host or IPv4/IPv6 address: %s", target)
	}

	return asciiHost(target), nil
}

func icmpAddressFamilyFromTLSMode(mode TLSMode) icmpAddressFamily {
	switch mode {
	case TLSModeTLS:
		return icmpAddressFamilyIPv4
	case TLSModeSTARTTLS:
		return icmpAddressFamilyIPv6
	default:
		return icmpAddressFamilyAuto
	}
}

func isLiteralICMPTarget(target string) bool {
	host, err := normalizeICMPTarget(target)
	if err != nil {
		return false
	}
	_, err = netip.ParseAddr(host)
	return err == nil
}

func icmpFamilyLookupIsNeutral(err error) bool {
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
