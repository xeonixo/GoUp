package monitor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

var (
	// errDNSNXDomain marks an authoritative "name does not exist" answer.
	errDNSNXDomain = errors.New("NXDOMAIN")
	// errDNSNoRecords marks a NOERROR answer without matching records; that is
	// an empty answer, not a failure.
	errDNSNoRecords = errors.New("dns answer contains no matching records")
	// errDNSBlockedAddress marks a peer rejected by the monitor network policy.
	errDNSBlockedAddress = errors.New("target address is blocked")
)

// dnsRawAnswer is one raw wire answer plus the server that produced it.
type dnsRawAnswer struct {
	records       []mdns.RR
	server        string
	authoritative bool
}

// lookupDNSCNAME issues an explicit TypeCNAME query that requires an
// owner-validated CNAME RR. net.Resolver.LookupCNAME returns the canonical name
// after zero or more CNAMEs (its own name when no CNAME exists), so it cannot
// prove the record exists.
func lookupDNSCNAME(ctx context.Context, host string, preferredServer string, timeout time.Duration) ([]string, string, error) {
	answer, err := lookupDNSRawRR(ctx, host, mdns.TypeCNAME, preferredServer, timeout)
	if err != nil {
		return nil, "", err
	}
	results := make([]string, 0, len(answer.records))
	seen := make(map[string]struct{}, len(answer.records))
	for _, record := range answer.records {
		cname, ok := record.(*mdns.CNAME)
		if !ok {
			continue
		}
		target := trimSDNSName(cname.Target)
		if target == "" {
			continue
		}
		key := strings.ToLower(target)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		results = append(results, target)
	}
	sort.Strings(results)
	return results, answer.server, nil
}

// dnsLookupName prevents search-domain expansion for dotted names. Single-label
// names stay unrooted so compose service names and /etc/hosts entries such as
// localhost keep working; Go normalizes dotted hosts-file names with a final dot.
func dnsLookupName(host string) string {
	host = strings.TrimSpace(host)
	if strings.Contains(host, ".") {
		return mdns.Fqdn(host)
	}
	return host
}

func cleanDNSLookupError(err error) error {
	dnsErr, ok := err.(*net.DNSError)
	if !ok {
		return err
	}
	cleaned := *dnsErr
	cleaned.Name = strings.TrimSuffix(cleaned.Name, ".")
	return &cleaned
}

func lookupDNSMX(ctx context.Context, resolver *net.Resolver, host string) ([]string, error) {
	records, err := resolver.LookupMX(ctx, dnsLookupName(host))
	if err != nil {
		return nil, cleanDNSLookupError(err)
	}
	results := make([]string, 0, len(records))
	for _, record := range records {
		mxHost := strings.TrimSpace(strings.TrimSuffix(record.Host, "."))
		if mxHost == "" {
			continue
		}
		results = append(results, fmt.Sprintf("%d %s", record.Pref, mxHost))
	}
	sort.Strings(results)
	return results, nil
}

func lookupDNSTXT(ctx context.Context, resolver *net.Resolver, host string) ([]string, error) {
	records, err := resolver.LookupTXT(ctx, dnsLookupName(host))
	if err != nil {
		return nil, cleanDNSLookupError(err)
	}
	results := make([]string, 0, len(records))
	seen := make(map[string]struct{}, len(records))
	for _, record := range records {
		trimmed := strings.TrimSpace(record)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		results = append(results, trimmed)
	}
	sort.Strings(results)
	return results, nil
}

func lookupDNSSRV(ctx context.Context, resolver *net.Resolver, host string) ([]string, error) {
	service, proto, name := parseSRVHost(host)
	name = dnsLookupName(name)
	if strings.Contains(strings.TrimSpace(host), ".") {
		// LookupSRV constructs _service._proto.name itself. Root the name
		// component when the original target was dotted, not the constructed query.
		name = mdns.Fqdn(name)
	}
	_, records, err := resolver.LookupSRV(ctx, service, proto, name)
	if err != nil {
		return nil, cleanDNSLookupError(err)
	}
	results := make([]string, 0, len(records))
	for _, record := range records {
		target := strings.TrimSpace(strings.TrimSuffix(record.Target, "."))
		if target == "" {
			continue
		}
		results = append(results, fmt.Sprintf("%d %d %d %s", record.Priority, record.Weight, record.Port, target))
	}
	sort.Strings(results)
	return results, nil
}

func lookupDNSCAA(ctx context.Context, host string, preferredServer string, timeout time.Duration) ([]string, string, error) {
	answer, err := lookupDNSRawRR(ctx, host, mdns.TypeCAA, preferredServer, timeout)
	if err != nil {
		return nil, "", err
	}
	records := answer.records
	results := make([]string, 0, len(records))
	for _, record := range records {
		caa, ok := record.(*mdns.CAA)
		if !ok {
			continue
		}
		results = append(results, fmt.Sprintf("%d %s %s", caa.Flag, strings.TrimSpace(caa.Tag), strings.TrimSpace(caa.Value)))
	}
	sort.Strings(results)
	return results, answer.server, nil
}

func lookupDNSSOA(ctx context.Context, host string, preferredServer string, timeout time.Duration) ([]string, string, error) {
	answer, err := lookupDNSRawRR(ctx, host, mdns.TypeSOA, preferredServer, timeout)
	if err != nil {
		return nil, "", err
	}
	records := answer.records
	results := make([]string, 0, len(records))
	for _, record := range records {
		soa, ok := record.(*mdns.SOA)
		if !ok {
			continue
		}
		ns := strings.TrimSpace(strings.TrimSuffix(soa.Ns, "."))
		mbox := strings.TrimSpace(strings.TrimSuffix(soa.Mbox, "."))
		results = append(results, fmt.Sprintf("%s %s %d %d %d %d %d", ns, mbox, soa.Serial, soa.Refresh, soa.Retry, soa.Expire, soa.Minttl))
	}
	sort.Strings(results)
	return results, answer.server, nil
}

// lookupDNSRawAddresses resolves A/AAAA through explicit wire queries.
func lookupDNSRawAddresses(ctx context.Context, host string, qtype uint16, preferredServer string, timeout time.Duration) ([]string, string, error) {
	answer, err := lookupDNSRawRR(ctx, host, qtype, preferredServer, timeout)
	if err != nil {
		return nil, "", err
	}
	results := make([]string, 0, len(answer.records))
	seen := make(map[string]struct{}, len(answer.records))
	for _, record := range answer.records {
		var formatted string
		switch rr := record.(type) {
		case *mdns.A:
			if rr.A == nil {
				continue
			}
			formatted = strings.TrimSpace(rr.A.String())
		case *mdns.AAAA:
			if rr.AAAA == nil {
				continue
			}
			formatted = strings.TrimSpace(rr.AAAA.String())
		default:
			continue
		}
		if formatted == "" {
			continue
		}
		if _, ok := seen[formatted]; ok {
			continue
		}
		seen[formatted] = struct{}{}
		results = append(results, formatted)
	}
	sort.Strings(results)
	return results, answer.server, nil
}

// lookupDNSRawRR performs an exclusive raw wire query. A configured server
// answers alone; without one the resolv.conf servers are used. There is no
// silent public-resolver fallback.
func lookupDNSRawRR(ctx context.Context, host string, qtype uint16, preferredServer string, timeout time.Duration) (dnsRawAnswer, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	qname := mdns.Fqdn(strings.TrimSpace(host))
	if _, ok := mdns.IsDomainName(qname); !ok {
		return dnsRawAnswer{}, fmt.Errorf("invalid dns name %q", host)
	}
	servers, err := dnsResolverServersFn(preferredServer)
	if err != nil {
		return dnsRawAnswer{}, err
	}
	if len(servers) == 0 {
		return dnsRawAnswer{}, fmt.Errorf("no dns resolvers configured")
	}

	deadline := dnsAttemptDeadline(ctx, timeout)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	attemptsPerServer := 1
	totalAttempts := len(servers)
	if len(servers) == 1 {
		attemptsPerServer = 2
		totalAttempts = 2
	}
	attemptsLeft := totalAttempts

	var lastErr error
	var empty *dnsRawAnswer
serverLoop:
	for _, server := range servers {
		question := new(mdns.Msg)
		question.SetQuestion(qname, qtype)
		question.RecursionDesired = true
		for attempt := 0; attempt < attemptsPerServer; attempt++ {
			// Give every remaining try an equal share of the time left. Fast
			// failures roll their unused budget forward instead of making a slow
			// but working server fail, and no try can starve the remaining servers.
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return dnsRawAnswer{}, context.DeadlineExceeded
			}
			perTry := remaining / time.Duration(attemptsLeft)
			attemptsLeft--
			response, exchangeErr := dnsExchange(ctx, server, question, perTry)
			if exchangeErr != nil {
				lastErr = exchangeErr
				if ctx.Err() != nil {
					return dnsRawAnswer{}, ctx.Err()
				}
				if errors.Is(exchangeErr, errDNSBlockedAddress) {
					return dnsRawAnswer{}, exchangeErr
				}
				continue
			}
			if response.Rcode == mdns.RcodeNameError {
				return dnsRawAnswer{}, fmt.Errorf("%w: %s", errDNSNXDomain, strings.TrimSuffix(qname, "."))
			}
			if response.Rcode != mdns.RcodeSuccess {
				label := mdns.RcodeToString[response.Rcode]
				if label == "" {
					label = fmt.Sprintf("%d", response.Rcode)
				}
				lastErr = fmt.Errorf("dns rcode %s from %s", label, server)
				continue serverLoop
			}
			matches := matchingDNSAnswers(response.Answer, qname, qtype)
			if len(matches) == 0 {
				// NOERROR without matching records is an empty answer, not NXDOMAIN.
				empty = &dnsRawAnswer{server: server, authoritative: response.Authoritative}
				continue serverLoop
			}
			return dnsRawAnswer{records: matches, server: server, authoritative: response.Authoritative}, nil
		}
	}
	if empty != nil {
		return *empty, nil
	}
	if lastErr != nil {
		return dnsRawAnswer{}, lastErr
	}
	return dnsRawAnswer{}, fmt.Errorf("%w: %s %s", errDNSNoRecords, qname, sdnsRecordTypeName(qtype))
}

// matchingDNSAnswers keeps answers of the requested type. A CNAME query also
// requires the owner to be the queried name: only an owner-validated CNAME
// proves the name has a CNAME record.
func matchingDNSAnswers(answers []mdns.RR, qname string, qtype uint16) []mdns.RR {
	want := strings.ToLower(mdns.Fqdn(qname))
	requireOwner := qtype == mdns.TypeCNAME
	matches := make([]mdns.RR, 0, len(answers))
	for _, answer := range answers {
		if answer == nil || answer.Header() == nil {
			continue
		}
		header := answer.Header()
		if header.Rrtype != qtype {
			continue
		}
		if requireOwner && strings.ToLower(mdns.Fqdn(header.Name)) != want {
			continue
		}
		matches = append(matches, answer)
	}
	return matches
}

// validateDNSResponse rejects a message that does not answer the query: the QR
// bit must be set and the question name, type and class must match. The same
// rule the secure-DNS transports apply (unpackSDNSResponse), so a same-id
// message for another question can never satisfy a check.
func validateDNSResponse(response *mdns.Msg, question *mdns.Msg) error {
	if response == nil || question == nil {
		return fmt.Errorf("dns response is missing")
	}
	if !response.Response {
		return fmt.Errorf("dns message is not a response")
	}
	if !sameSDNSQuestion(question, response) {
		return fmt.Errorf("dns response question does not match the query")
	}
	return nil
}

// dnsAttemptDeadline derives one attempt deadline from the absolute check
// deadline carried by ctx, so a slow attempt never gets a fresh full timeout.
func dnsAttemptDeadline(ctx context.Context, timeout time.Duration) time.Time {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	deadline := time.Now().Add(timeout)
	if checkDeadline, ok := ctx.Deadline(); ok && checkDeadline.Before(deadline) {
		return checkDeadline
	}
	return deadline
}

// dnsExchange sends one question to one server over UDP and retries a
// truncated (TC=1) response over TCP within the same deadline.
func dnsExchange(ctx context.Context, server string, question *mdns.Msg, timeout time.Duration) (*mdns.Msg, error) {
	deadline := dnsAttemptDeadline(ctx, timeout)
	udpNetwork, tcpNetwork := dnsExchangeNetworks(server)
	response, err := dnsExchangeOnce(ctx, udpNetwork, server, question, deadline)
	if err != nil {
		return nil, err
	}
	if response.Truncated {
		return dnsExchangeOnce(ctx, tcpNetwork, server, question, deadline)
	}
	return response, nil
}

func dnsExchangeNetworks(server string) (string, string) {
	host, _, err := net.SplitHostPort(server)
	if err != nil {
		return "udp", "tcp"
	}
	addr, ok := parseIPLiteral(host)
	if !ok {
		return "udp", "tcp"
	}
	if addr.Is4() || addr.Is4In6() {
		return "udp4", "tcp4"
	}
	return "udp6", "tcp6"
}

// dnsExchangeOnce performs a single guarded exchange. miekg/dns only applies
// ctx deadlines to the socket and never selects on ctx.Done(), so the
// connection is closed by context.AfterFunc on cancellation.
func dnsExchangeOnce(ctx context.Context, network, server string, question *mdns.Msg, deadline time.Time) (*mdns.Msg, error) {
	if strings.TrimSpace(server) == "" {
		return nil, fmt.Errorf("missing dns server")
	}
	if host, _, err := net.SplitHostPort(server); err == nil {
		if addr, ok := parseIPLiteral(host); ok && !monitorAllowsIP(net.IP(addr.AsSlice())) {
			return nil, errDNSBlockedAddress
		}
	}
	payload, err := question.Pack()
	if err != nil {
		return nil, err
	}
	dialTimeout := time.Until(deadline)
	if dialTimeout <= 0 {
		return nil, context.DeadlineExceeded
	}
	dialer := newMonitorDialer(dialTimeout)
	conn, err := dialer.DialContext(ctx, network, server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}

	if strings.HasPrefix(network, "udp") {
		if _, err := conn.Write(payload); err != nil {
			return nil, err
		}
		buffer := make([]byte, 65535)
		for {
			n, readErr := conn.Read(buffer)
			if readErr != nil {
				return nil, readErr
			}
			response := new(mdns.Msg)
			if unpackErr := response.Unpack(buffer[:n]); unpackErr != nil {
				return nil, fmt.Errorf("dns response unpack failed: %w", unpackErr)
			}
			if response.Id != question.Id {
				continue // stray datagram
			}
			if err := validateDNSResponse(response, question); err != nil {
				return nil, err
			}
			return response, nil
		}
	}

	if err := writeDNSFrame(conn, payload); err != nil {
		return nil, err
	}
	raw, err := readDNSFrame(conn)
	if err != nil {
		return nil, err
	}
	response := new(mdns.Msg)
	if err := response.Unpack(raw); err != nil {
		return nil, fmt.Errorf("dns response unpack failed: %w", err)
	}
	if response.Id != question.Id {
		return nil, fmt.Errorf("dns response id mismatch")
	}
	if err := validateDNSResponse(response, question); err != nil {
		return nil, err
	}
	return response, nil
}

func parseSRVHost(raw string) (service string, proto string, name string) {
	trimmed := strings.Trim(strings.TrimSpace(raw), ".")
	if trimmed == "" {
		return "", "", ""
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) >= 3 && strings.HasPrefix(parts[0], "_") && strings.HasPrefix(parts[1], "_") {
		service = strings.TrimPrefix(parts[0], "_")
		proto = strings.TrimPrefix(parts[1], "_")
		name = strings.Join(parts[2:], ".")
		if name != "" {
			return service, proto, name
		}
	}
	return "", "", trimmed
}

func lookupDNSAddressesByNetwork(ctx context.Context, resolver *net.Resolver, host string, network string) ([]string, error) {
	ips, err := resolver.LookupIP(ctx, network, dnsLookupName(host))
	if err != nil {
		return nil, cleanDNSLookupError(err)
	}
	results := make([]string, 0, len(ips))
	seen := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		formatted := strings.TrimSpace(ip.String())
		if formatted == "" {
			continue
		}
		if _, ok := seen[formatted]; ok {
			continue
		}
		seen[formatted] = struct{}{}
		results = append(results, formatted)
	}
	sort.Strings(results)
	return results, nil
}
