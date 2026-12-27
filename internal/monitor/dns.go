package monitor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

// DNSChecker resolves a hostname using the configured resolver and optionally
// checks that a specific value appears in the results.
type DNSChecker struct{}

type dnsLookupResult struct {
	records []string
	hasIPv4 bool
	hasIPv6 bool
	// authoritative reports that the answer section carried the AA flag. It is
	// propagated from the server that actually answered, so a referral answer
	// from a zone nameserver is neither silent nor mislabelled.
	authoritative bool
	// answeredBy is the exact server that answered, including the referred zone
	// nameserver of a parent-referral path (never the configured resolver then).
	answeredBy string
}

func (c DNSChecker) Check(ctx context.Context, item Monitor) Result {
	started := time.Now()
	checkedAt := started.UTC()
	finish := func(result Result) Result {
		result.MonitorID = item.ID
		result.CheckedAt = checkedAt
		result.Latency = time.Since(started)
		return result
	}
	down := func(message string) Result {
		return finish(Result{Status: StatusDown, Message: message})
	}

	target, err := ParseDNSTargetStrict(item.Target)
	if err != nil {
		if errors.Is(err, errInvalidDNSRecordType) {
			return down("invalid dns record type")
		}
		return down(err.Error())
	}

	target.Host, target.Server = asciiHost(target.Host), asciiHostPort(target.Server)

	timeout := item.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	// One absolute deadline for the whole check: every attempt derives its
	// own socket deadline from it instead of starting a fresh full timeout.
	resolveCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	resolverLabel := "system resolver"
	resolver := net.DefaultResolver
	if target.Server != "" {
		// A configured resolver is exclusive: no system-resolver fallback.
		if host, _, splitErr := net.SplitHostPort(target.Server); splitErr == nil {
			if addr, ok := parseIPLiteral(host); ok && !monitorAllowsIP(net.IP(addr.AsSlice())) {
				return down("target address is blocked")
			}
		}
		resolverLabel = target.Server
		dialer := newMonitorDialer(timeout)
		server := target.Server
		resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(dialCtx, network, server)
			},
		}
	}

	lookupResult, err := lookupDNSAddresses(resolveCtx, resolver, target, timeout)
	if err != nil {
		return down(fmt.Sprintf("DNS lookup (%s via %s) failed: %v", dnsRecordTypeLabel(target.RecordType), resolverLabel, err))
	}
	if lookupResult.answeredBy != "" {
		resolverLabel = lookupResult.answeredBy
	}

	if len(lookupResult.records) == 0 {
		return down(fmt.Sprintf("DNS lookup (%s) returned no records", dnsRecordTypeLabel(target.RecordType)))
	}

	if missing := missingDNSExpectations(target.RecordType, lookupResult.records, item.ExpectedText); len(missing) > 0 {
		return down(fmt.Sprintf("DNS resolved but missing expected keyword(s) %q in: %s", strings.Join(missing, ", "), strings.Join(lookupResult.records, ", ")))
	}

	message := fmt.Sprintf("Resolved %s: %s", dnsRecordTypeLabel(target.RecordType), strings.Join(lookupResult.records, ", "))
	if NormalizeDNSRecordType(string(target.RecordType)) == DNSRecordTypeNS {
		if lookupResult.authoritative {
			message += " (authoritative)"
		} else {
			message += " (non-authoritative)"
		}
	}
	if target.Server != "" || lookupResult.answeredBy != "" {
		message += fmt.Sprintf(" via %s", resolverLabel)
	}

	return finish(Result{Status: StatusUp, Message: message})
}

func lookupDNSAddresses(ctx context.Context, resolver *net.Resolver, target DNSTarget, timeout time.Duration) (dnsLookupResult, error) {
	host := strings.TrimSpace(target.Host)
	if host == "" {
		return dnsLookupResult{}, fmt.Errorf("missing hostname")
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	// A configured resolver must answer the A/AAAA lookups itself: a
	// net.Resolver could otherwise serve /etc/hosts or short-circuit literals.
	customServer := strings.TrimSpace(target.Server)
	switch NormalizeDNSRecordType(string(target.RecordType)) {
	case DNSRecordTypeA:
		records, answeredBy, err := lookupDNSAddressFamily(ctx, resolver, host, "ip4", mdns.TypeA, customServer, timeout)
		return dnsLookupResult{records: records, hasIPv4: len(records) > 0, answeredBy: answeredBy}, err
	case DNSRecordTypeAAAA:
		records, answeredBy, err := lookupDNSAddressFamily(ctx, resolver, host, "ip6", mdns.TypeAAAA, customServer, timeout)
		return dnsLookupResult{records: records, hasIPv6: len(records) > 0, answeredBy: answeredBy}, err
	case DNSRecordTypeCNAME:
		records, answeredBy, err := lookupDNSCNAME(ctx, host, customServer, timeout)
		return dnsLookupResult{records: records, answeredBy: answeredBy}, err
	case DNSRecordTypeMX:
		records, err := lookupDNSMX(ctx, resolver, host)
		return dnsLookupResult{records: records}, err
	case DNSRecordTypeTXT:
		records, err := lookupDNSTXT(ctx, resolver, host)
		return dnsLookupResult{records: records}, err
	case DNSRecordTypeNS:
		answer, err := lookupDNSNSAnswer(ctx, host, customServer, timeout)
		return dnsLookupResult{records: answer.records, authoritative: answer.authoritative, answeredBy: answer.source}, err
	case DNSRecordTypeSRV:
		records, err := lookupDNSSRV(ctx, resolver, host)
		return dnsLookupResult{records: records}, err
	case DNSRecordTypeCAA:
		records, answeredBy, err := lookupDNSCAA(ctx, host, customServer, timeout)
		return dnsLookupResult{records: records, answeredBy: answeredBy}, err
	case DNSRecordTypeSOA:
		records, answeredBy, err := lookupDNSSOA(ctx, host, customServer, timeout)
		return dnsLookupResult{records: records, answeredBy: answeredBy}, err
	default:
		ipv4, answeredBy, err4 := lookupDNSAddressFamily(ctx, resolver, host, "ip4", mdns.TypeA, customServer, timeout)
		ipv6, answeredBy6, err6 := lookupDNSAddressFamily(ctx, resolver, host, "ip6", mdns.TypeAAAA, customServer, timeout)
		if answeredBy == "" {
			answeredBy = answeredBy6
		}
		hasIPv4 := len(ipv4) > 0
		hasIPv6 := len(ipv6) > 0
		if !hasIPv4 && !hasIPv6 && firstRealDNSError(err4, err6) == nil {
			// NOERROR with zero answers on both families: an empty result,
			// not an NXDOMAIN.
			return dnsLookupResult{answeredBy: answeredBy}, nil
		}
		if !hasIPv4 || !hasIPv6 {
			// Mixed mode needs both families: keep every family's diagnosis
			// instead of dropping the second one behind the first.
			failures := make(dnsErrorList, 0, 2)
			if !hasIPv4 {
				failures = append(failures, dnsFamilyFailure("A", err4))
			}
			if !hasIPv6 {
				failures = append(failures, dnsFamilyFailure("AAAA", err6))
			}
			return dnsLookupResult{}, failures
		}
		return dnsLookupResult{
			records:    append(append([]string{}, ipv4...), ipv6...),
			hasIPv4:    true,
			hasIPv6:    true,
			answeredBy: answeredBy,
		}, nil
	}
}

// lookupDNSAddressFamily resolves one address family. With a configured
// resolver it issues an explicit wire query so hosts files and literal
// short-circuits cannot answer without that server.
func lookupDNSAddressFamily(ctx context.Context, resolver *net.Resolver, host, network string, qtype uint16, customServer string, timeout time.Duration) ([]string, string, error) {
	if strings.TrimSpace(customServer) == "" {
		records, err := lookupDNSAddressesByNetwork(ctx, resolver, host, network)
		return records, "", err
	}
	return lookupDNSRawAddresses(ctx, host, qtype, customServer, timeout)
}

// dnsErrorList joins per-family errors without inserting newlines, so the
// monitor message stays on one line while errors.Is/As still sees every cause.
type dnsErrorList []error

func (e dnsErrorList) Error() string {
	parts := make([]string, 0, len(e))
	for _, err := range e {
		if err != nil {
			parts = append(parts, err.Error())
		}
	}
	return strings.Join(parts, "; ")
}

func (e dnsErrorList) Unwrap() []error { return e }

// dnsFamilyFailure describes one missing family: a resolver error keeps its
// cause, while a plain empty answer becomes "missing <type> record".
func dnsFamilyFailure(recordType string, err error) error {
	if realErr := firstRealDNSError(err); realErr != nil {
		return fmt.Errorf("%s lookup failed: %w", recordType, realErr)
	}
	return fmt.Errorf("missing %s record", recordType)
}

// firstRealDNSError returns the first error that is neither nil nor a plain
// "no such record" answer, so a resolver/network failure is not hidden behind
// a "missing AAAA record" diagnosis.
func firstRealDNSError(errs ...error) error {
	for _, err := range errs {
		if err == nil || errors.Is(err, errDNSNoRecords) {
			continue
		}
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			continue
		}
		return err
	}
	return nil
}

// missingDNSExpectations compares expected values with the resolved records.
// A, AAAA and mixed answers are compared numerically via netip, so "1.2.3.4"
// never matches "1.2.3.40" and an uncompressed IPv6 expectation matches the
// compressed record. Other record types keep keyword matching.
func missingDNSExpectations(recordType DNSRecordType, records []string, expectedText string) []string {
	keywords := parseExpectedDNSKeywords(expectedText)
	if len(keywords) == 0 {
		return nil
	}
	normalized := NormalizeDNSRecordType(string(recordType))
	compareAddresses := normalized == DNSRecordTypeA || normalized == DNSRecordTypeAAAA || normalized == DNSRecordTypeMixed
	addrs := make([]netip.Addr, 0, len(records))
	if compareAddresses {
		for _, record := range records {
			if addr, ok := parseIPExpectation(record); ok {
				addrs = append(addrs, addr)
			}
		}
	}
	joined := strings.ToLower(strings.Join(records, " | "))
	missing := make([]string, 0, len(keywords))
	for _, keyword := range keywords {
		if compareAddresses {
			if addr, ok := parseIPExpectation(keyword); ok {
				found := false
				for _, candidate := range addrs {
					if candidate == addr {
						found = true
						break
					}
				}
				if !found {
					missing = append(missing, keyword)
				}
				continue
			}
		}
		if !strings.Contains(joined, keyword) {
			missing = append(missing, keyword)
		}
	}
	return missing
}

func parseIPExpectation(raw string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func parseExpectedDNSKeywords(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	parts := strings.Split(trimmed, ",")
	keywords := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		keyword := strings.ToLower(strings.TrimSpace(part))
		if keyword == "" {
			continue
		}
		if _, ok := seen[keyword]; ok {
			continue
		}
		seen[keyword] = struct{}{}
		keywords = append(keywords, keyword)
	}
	return keywords
}

func dnsRecordTypeLabel(recordType DNSRecordType) string {
	switch NormalizeDNSRecordType(string(recordType)) {
	case DNSRecordTypeA:
		return "A"
	case DNSRecordTypeAAAA:
		return "AAAA"
	case DNSRecordTypeCNAME:
		return "CNAME"
	case DNSRecordTypeMX:
		return "MX"
	case DNSRecordTypeTXT:
		return "TXT"
	case DNSRecordTypeNS:
		return "NS"
	case DNSRecordTypeSRV:
		return "SRV"
	case DNSRecordTypeCAA:
		return "CAA"
	case DNSRecordTypeSOA:
		return "SOA"
	default:
		return "A+AAAA"
	}
}
