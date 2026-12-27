package monitor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
)

const (
	dnsNSPerServerTimeout = 2 * time.Second
	dnsNSMaxParentServers = 4
)

// dnsResolvConfPath is a seam so tests can exercise an unreadable system
// resolver configuration without touching the host.
var dnsResolvConfPath = "/etc/resolv.conf"

// dnsNSAnswer is an NS lookup result including its provenance: only an answer
// with the AA flag that came from a configured resolver counts as authoritative.
type dnsNSAnswer struct {
	records       []string
	authoritative bool
	source        string
}

// dnsNSExchange is one successful NS exchange including its provenance: the
// server that answered and whether the answer section carried the AA flag.
type dnsNSExchange struct {
	records       []string
	server        string
	authoritative bool
}

// lookupDNSNS returns only the NS records of lookupDNSNSAnswer.
func lookupDNSNS(ctx context.Context, host string, preferredServer string, timeout time.Duration) ([]string, error) {
	answer, err := lookupDNSNSAnswer(ctx, host, preferredServer, timeout)
	if err != nil {
		return nil, err
	}
	return answer.records, nil
}

// lookupDNSNSAnswer resolves NS records without relying on recursive answer
// caches and reports whether the answer was authoritative.
//
// Strategy (Docker/firewall friendly):
//  1. Ask the configured/system recursive resolvers with RD=false. Public
//     resolvers typically return a parent referral (or an AA answer) quickly.
//  2. Query up to a few referred parent nameservers in parallel with a short
//     per-server timeout.
//  3. Fall back to a normal recursive (RD=true) lookup.
//
// Root-hint spraying is avoided: many container networks allow DNS only to the
// configured resolvers and would otherwise stall on UDP timeouts.
func lookupDNSNSAnswer(ctx context.Context, host string, preferredServer string, timeout time.Duration) (dnsNSAnswer, error) {
	host = strings.Trim(strings.TrimSpace(host), ".")
	if host == "" {
		return dnsNSAnswer{}, fmt.Errorf("missing hostname")
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	resolvers, err := dnsResolverServersFn(preferredServer)
	if err != nil {
		return dnsNSAnswer{}, err
	}

	if records, source, authoritative, err := lookupDNSNSFromResolvers(ctx, host, resolvers, false, timeout); err == nil && len(records) > 0 {
		return dnsNSAnswer{records: records, authoritative: authoritative, source: source}, nil
	} else if err != nil && (ctx.Err() != nil || errors.Is(err, errDNSNXDomain) || errors.Is(err, errDNSBlockedAddress)) {
		return dnsNSAnswer{}, err
	}

	if answer, err := lookupDNSNSViaParentReferral(ctx, host, preferredServer, resolvers, timeout); err == nil && len(answer.records) > 0 {
		return answer, nil
	} else if err != nil && ctx.Err() != nil {
		return dnsNSAnswer{}, err
	}

	raw, err := lookupDNSRawRR(ctx, host, mdns.TypeNS, preferredServer, timeout)
	if err != nil {
		return dnsNSAnswer{}, err
	}
	// The recursive fallback (RD=true) may be answered from a cache, so its
	// answer is never authoritative even when a server sets AA.
	return dnsNSAnswer{records: formatNSRecords(raw.records), authoritative: false, source: raw.server}, nil
}

func lookupDNSNSFromResolvers(ctx context.Context, host string, resolvers []string, recursionDesired bool, timeout time.Duration) ([]string, string, bool, error) {
	if len(resolvers) == 0 {
		return nil, "", false, fmt.Errorf("no dns resolvers")
	}
	perTry := dnsNSPerServerTimeout
	if timeout < perTry {
		perTry = timeout
	}

	var lastErr error
	for _, server := range resolvers {
		records, authoritative, err := exchangeNS(ctx, server, host, recursionDesired, perTry)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil || errors.Is(err, errDNSNXDomain) || errors.Is(err, errDNSBlockedAddress) {
				return nil, "", false, err
			}
			continue
		}
		if len(records) > 0 {
			return records, server, authoritative, nil
		}
	}
	if lastErr != nil {
		return nil, "", false, lastErr
	}
	return nil, "", false, fmt.Errorf("no NS records from resolvers")
}
func lookupDNSNSViaParentReferral(ctx context.Context, host string, preferredServer string, resolvers []string, timeout time.Duration) (dnsNSAnswer, error) {
	parent := dnsParentName(host)
	if parent == "" {
		return dnsNSAnswer{}, fmt.Errorf("no parent zone")
	}

	parentNSHosts, err := lookupParentNSHosts(ctx, parent, preferredServer, resolvers, timeout)
	if err != nil {
		return dnsNSAnswer{}, err
	}
	if len(parentNSHosts) == 0 {
		return dnsNSAnswer{}, fmt.Errorf("parent %q has no NS records", parent)
	}

	// Parent nameserver hostnames are resolved with the selected resolver, not
	// with an unconfigured system lookup.
	resolveTimeout := minDuration(timeout, dnsNSPerServerTimeout)
	resolver := dnsLookupResolver(preferredServer, resolveTimeout)

	servers := make([]string, 0, dnsNSMaxParentServers)
	seen := make(map[string]struct{}, dnsNSMaxParentServers)
	for _, nsHost := range parentNSHosts {
		addresses, resolveErr := resolveDNSHostPortsFn(ctx, nsHost, resolver, resolveTimeout)
		if resolveErr != nil {
			if errors.Is(resolveErr, errDNSBlockedAddress) {
				return dnsNSAnswer{}, resolveErr
			}
			continue
		}
		for _, addr := range addresses {
			if _, ok := seen[addr]; ok {
				continue
			}
			seen[addr] = struct{}{}
			servers = append(servers, addr)
			if len(servers) >= dnsNSMaxParentServers {
				break
			}
		}
		if len(servers) >= dnsNSMaxParentServers {
			break
		}
	}
	if len(servers) == 0 {
		return dnsNSAnswer{}, fmt.Errorf("could not resolve parent nameservers for %q", parent)
	}

	records, err := exchangeNSFirstSuccess(ctx, servers, host, false, timeout)
	if err != nil {
		return dnsNSAnswer{}, err
	}
	// The answer came from a referred zone nameserver, not from the configured
	// server: keep both the real source and the AA flag of the answer section.
	return dnsNSAnswer{records: records.records, authoritative: records.authoritative, source: records.server}, nil
}

func lookupParentNSHosts(ctx context.Context, parent string, preferredServer string, resolvers []string, timeout time.Duration) ([]string, error) {
	if parent == "." {
		// Ask a recursive resolver for the root NS set instead of hard-coded root hints.
		records, _, _, err := lookupDNSNSFromResolvers(ctx, ".", resolvers, true, timeout)
		if err != nil {
			return nil, err
		}
		return records, nil
	}
	rrs, err := lookupDNSRawRR(ctx, parent, mdns.TypeNS, preferredServer, timeout)
	if err != nil {
		return nil, err
	}
	return formatNSRecords(rrs.records), nil
}

func exchangeNSFirstSuccess(ctx context.Context, servers []string, host string, recursionDesired bool, timeout time.Duration) (dnsNSExchange, error) {
	if len(servers) == 0 {
		return dnsNSExchange{}, fmt.Errorf("no servers")
	}
	perTry := dnsNSPerServerTimeout
	if timeout < perTry {
		perTry = timeout
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	type result struct {
		exchange dnsNSExchange
		err      error
	}
	results := make(chan result, len(servers))
	var wg sync.WaitGroup
	for _, server := range servers {
		wg.Add(1)
		go func(server string) {
			defer wg.Done()
			records, authoritative, err := exchangeNS(ctx, server, host, recursionDesired, perTry)
			if err != nil {
				results <- result{err: err}
				return
			}
			if len(records) == 0 {
				results <- result{err: fmt.Errorf("empty NS answer from %s", server)}
				return
			}
			results <- result{exchange: dnsNSExchange{records: records, server: server, authoritative: authoritative}}
		}(server)
	}
	go func() {
		wg.Wait()
		close(results)
	}()

	var lastErr error
	for item := range results {
		if item.err != nil {
			lastErr = item.err
			continue
		}
		cancel()
		return item.exchange, nil
	}
	if lastErr != nil {
		return dnsNSExchange{}, lastErr
	}
	return dnsNSExchange{}, fmt.Errorf("authoritative NS lookup returned no records")
}

func exchangeNS(ctx context.Context, server string, host string, recursionDesired bool, timeout time.Duration) ([]string, bool, error) {
	question := new(mdns.Msg)
	qname := "."
	if host != "" && host != "." {
		qname = host
	}
	question.SetQuestion(mdns.Fqdn(qname), mdns.TypeNS)
	question.RecursionDesired = recursionDesired
	response, err := dnsExchange(ctx, server, question, timeout)
	if err != nil {
		return nil, false, err
	}
	if response.Rcode == mdns.RcodeNameError {
		return nil, false, fmt.Errorf("%w: %s", errDNSNXDomain, qname)
	}
	if response.Rcode != mdns.RcodeSuccess {
		label := mdns.RcodeToString[response.Rcode]
		if label == "" {
			label = fmt.Sprintf("%d", response.Rcode)
		}
		return nil, false, fmt.Errorf("dns rcode %s from %s", label, server)
	}

	records := collectNSRecords(response.Answer, qname)
	// AA only describes the answer section. A delegation NS set in the
	// authority section is a referral, never an authoritative answer.
	authoritative := response.Authoritative && len(records) > 0
	if len(records) == 0 {
		// Parent referrals put the delegation NS set in the authority section.
		records = collectNSRecords(response.Ns, qname)
	}
	return records, authoritative, nil
}

func collectNSRecords(section []mdns.RR, host string) []string {
	want := strings.ToLower(strings.Trim(mdns.Fqdn(host), "."))
	if want == "" {
		want = "."
	}
	results := make([]string, 0, len(section))
	seen := make(map[string]struct{}, len(section))
	for _, rr := range section {
		ns, ok := rr.(*mdns.NS)
		if !ok || ns.Header() == nil {
			continue
		}
		owner := strings.ToLower(strings.Trim(ns.Header().Name, "."))
		if owner == "" {
			owner = "."
		}
		if owner != want && owner != strings.ToLower(strings.Trim(host, ".")) {
			continue
		}
		trimmed := strings.TrimSpace(strings.TrimSuffix(ns.Ns, "."))
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		results = append(results, trimmed)
	}
	sort.Strings(results)
	return results
}

func formatNSRecords(records []mdns.RR) []string {
	results := make([]string, 0, len(records))
	seen := make(map[string]struct{}, len(records))
	for _, record := range records {
		ns, ok := record.(*mdns.NS)
		if !ok {
			continue
		}
		trimmed := strings.TrimSpace(strings.TrimSuffix(ns.Ns, "."))
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		results = append(results, trimmed)
	}
	sort.Strings(results)
	return results
}

func dnsParentName(host string) string {
	host = strings.Trim(strings.TrimSpace(host), ".")
	if host == "" {
		return ""
	}
	parts := strings.Split(host, ".")
	if len(parts) == 1 {
		return "."
	}
	return strings.Join(parts[1:], ".")
}

// dnsResolverServers returns the resolvers for raw queries. A configured
// server is exclusive (the system resolvers are never added), and an
// unreadable resolv.conf is a clear error instead of a silent public fallback.
func dnsResolverServers(preferredServer string) ([]string, error) {
	normalized, err := NormalizeDNSServer(preferredServer)
	if err != nil {
		return nil, err
	}
	if normalized != "" {
		return []string{normalized}, nil
	}

	cfg, err := mdns.ClientConfigFromFile(dnsResolvConfPath)
	if err != nil {
		return nil, fmt.Errorf("system resolver configuration is unreadable: %w", err)
	}
	port := strings.TrimSpace(cfg.Port)
	if port == "" {
		port = "53"
	}
	servers := make([]string, 0, len(cfg.Servers))
	seen := make(map[string]struct{}, len(cfg.Servers))
	for _, srv := range cfg.Servers {
		hostPort, joinErr := NormalizeDNSServer(net.JoinHostPort(strings.TrimSpace(srv), port))
		if joinErr != nil || hostPort == "" {
			continue
		}
		if _, ok := seen[hostPort]; ok {
			continue
		}
		seen[hostPort] = struct{}{}
		servers = append(servers, hostPort)
	}
	if len(servers) == 0 {
		return nil, fmt.Errorf("system resolver configuration lists no usable nameservers")
	}
	return servers, nil
}

// dnsLookupResolver builds a resolver that dials one configured server through
// the monitor dialer, or returns the system resolver when none is configured.
func dnsLookupResolver(server string, timeout time.Duration) *net.Resolver {
	server = strings.TrimSpace(server)
	if server == "" {
		return net.DefaultResolver
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := newMonitorDialer(timeout)
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, server)
		},
	}
}

// resolveDNSHostPorts resolves a referred nameserver hostname to host:port
// addresses. Blocked addresses are rejected and IPv6 zones are preserved.
func resolveDNSHostPorts(ctx context.Context, host string, resolver *net.Resolver, timeout time.Duration) ([]string, error) {
	host = strings.Trim(strings.TrimSpace(host), ".")
	if host == "" {
		return nil, fmt.Errorf("missing nameserver host")
	}
	if addr, ok := parseIPLiteral(host); ok {
		if !monitorAllowsIP(net.IP(addr.AsSlice())) {
			return nil, errDNSBlockedAddress
		}
		return []string{net.JoinHostPort(strings.Trim(host, "[]"), "53")}, nil
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	resolveCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ips, err := resolver.LookupIPAddr(resolveCtx, host)
	if err != nil {
		return nil, err
	}
	addrs := make([]string, 0, len(ips))
	seen := make(map[string]struct{}, len(ips))
	blocked := false
	for _, ip := range ips {
		if !monitorAllowsIP(ip.IP) {
			blocked = true
			continue
		}
		hostPart := strings.TrimSpace(ip.IP.String())
		if hostPart == "" {
			continue
		}
		if ip.Zone != "" {
			hostPart += "%" + ip.Zone
		}
		addr := net.JoinHostPort(hostPart, "53")
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		addrs = append(addrs, addr)
	}
	if len(addrs) == 0 {
		if blocked {
			return nil, errDNSBlockedAddress
		}
		return nil, nil
	}
	return addrs, nil
}
func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

// Test seams for authoritative NS lookup (production defaults below).
var (
	resolveDNSHostPortsFn func(context.Context, string, *net.Resolver, time.Duration) ([]string, error) = resolveDNSHostPorts
	dnsResolverServersFn  func(string) ([]string, error)                                                = dnsResolverServers
)
