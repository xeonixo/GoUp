package monitor

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"
)

// WhoisChecker queries the WHOIS system for a domain name and reports the
// number of days until the domain expires.
//
// Target: bare domain name (e.g. "example.com")
//
// The check resolves the authoritative WHOIS server for the TLD (cached per
// TLD for 24 h) and asks it for the domain record. Thin registries are followed
// for one additional referral hop.
//
// Result fields:
//   - TLSDaysRemaining – days until domain expiry (whole days, rounded up)
//   - TLSNotAfter      – domain expiry date (reused for display)
//
// Status logic:
//   - DOWN     if the domain is not registered, has failed, or is expired
//   - DEGRADED if it expires within the monitor's certificate warning days
//   - UP       otherwise
type WhoisChecker struct{}

const (
	whoisPort               = "43"
	whoisIANA               = "whois.iana.org"
	whoisDefaultTimeout     = 10 * time.Second
	whoisReadTimeout        = 15 * time.Second
	whoisMaxResponseBytes   = 256 << 10
	whoisReferralTTL        = 24 * time.Hour
	whoisMaxReferralEntries = 256
)

var whoisExpiryPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(registry\s+)?expir(?:y|ation)\s+date:\s*(.+)`),
	regexp.MustCompile(`(?i)record\s+expires\s+on:\s*(.+)`),
	regexp.MustCompile(`(?i)domain\s+expir(?:y|ation)\s+date:\s*(.+)`),
	regexp.MustCompile(`(?i)\bexpire\s+date:\s*(.+)`),
	regexp.MustCompile(`(?i)expiration\s+time:\s*(.+)`),
	regexp.MustCompile(`(?i)paid-till:\s*(.+)`),
	regexp.MustCompile(`(?i)valid-date:\s*(.+)`),
	regexp.MustCompile(`(?i)renewal\s+date:\s*(.+)`),
	regexp.MustCompile(`(?i)\bexpires?\s+on\s*:?\s*(.+)`),
	regexp.MustCompile(`(?i)\bexpir(?:y|ation)\s*:\s*(.+)`),
	regexp.MustCompile(`(?i)\bexpire(?:s|d)?\.*:\s*(.+)`),
}

var whoisExpiryDateFormats = []string{
	time.RFC3339Nano,
	"2006-01-02T15:04:05.000000Z",
	"2006-01-02T15:04:05",
	"2006-01-02T15:04:05-0700",
	"2006-01-02 15:04:05",
	"2006-01-02 15:04:05Z07:00",
	"2006-01-02 15:04:05-0700",
	"2006-01-02",
	"20060102",
	"2006/01/02",
	"02-Jan-2006 15:04:05",
	"02-Jan-2006",
	"02-January-2006",
	"January 2, 2006 15:04:05",
	"January 2, 2006",
	"Jan 2, 2006 15:04:05",
	"Jan 2, 2006",
	// DD/MM/YYYY is the historical assumption for ambiguous 02/01/2006 style
	// replies; it stays documented as a limitation.
	"02/01/2006",
	"2006.01.02",
	"2006.01.02 15:04:05",
	"02.01.2006",
	"2.1.2006 15:04:05",
	"2.1.2006",
	time.RFC1123Z,
	time.RFC1123,
}

func (c WhoisChecker) Check(ctx context.Context, item Monitor) Result {
	started := time.Now()
	checkedAt := started.UTC()
	result := func(status Status, message string) Result {
		return Result{
			MonitorID: item.ID,
			CheckedAt: checkedAt,
			Status:    status,
			Latency:   time.Since(started),
			Message:   message,
		}
	}

	timeout := item.Timeout
	if timeout <= 0 {
		timeout = whoisDefaultTimeout
	}
	deadline := started.Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	domain, err := normalizeWhoisTarget(item.Target)
	if err != nil {
		return result(StatusDown, fmt.Sprintf("invalid WHOIS target: %v", err))
	}
	tld := tldOf(domain)
	if tld == "" {
		return result(StatusDown, "invalid WHOIS target: missing top-level domain")
	}

	// Step 1: authoritative WHOIS server for the TLD (cached, so IANA is not
	// queried on every check).
	server, err := whoisServerForTLD(ctx, tld, deadline)
	if err != nil {
		return result(StatusDown, fmt.Sprintf("WHOIS IANA referral lookup failed for .%s: %v", tld, err))
	}

	// Step 2: the domain record at the registry/registrar.
	response, err := queryWhois(ctx, server, domain, deadline)
	if err != nil {
		return result(StatusDown, fmt.Sprintf("WHOIS lookup at %s failed: %v", server, err))
	}
	if whoisResponseIndicatesRateLimit(response) {
		return result(StatusDown, fmt.Sprintf("WHOIS server %s rate limit reached; the domain state could not be determined, retry later", server))
	}
	if whoisResponseDomainMismatch(response, domain) {
		return result(StatusDown, fmt.Sprintf("WHOIS response domain mismatch: reply does not name queried domain %s", domain))
	}

	// Step 3: read the expiry date; thin registries need one additional hop.
	expiry, expiryErr := parseWhoisExpiry(response)
	if expiryErr != nil {
		if referral := parseWhoisReferral(response); referral != "" && !strings.EqualFold(referral, server) {
			hopResponse, hopErr := queryWhois(ctx, referral, domain, deadline)
			if hopErr == nil {
				if whoisResponseIndicatesRateLimit(hopResponse) {
					return result(StatusDown, fmt.Sprintf("WHOIS server %s rate limit reached; the domain state could not be determined, retry later", referral))
				}
				if whoisResponseDomainMismatch(hopResponse, domain) {
					return result(StatusDown, fmt.Sprintf("WHOIS response domain mismatch: reply does not name queried domain %s", domain))
				}
				response = hopResponse
				expiry, expiryErr = parseWhoisExpiry(response)
			}
		}
	}

	if whoisResponseIndicatesNoMatch(response) && expiryErr != nil {
		return result(StatusDown, fmt.Sprintf("domain not registered: no WHOIS record for %s", domain))
	}

	if expiryErr != nil && tld == "de" {
		return resultWhoisDENIC(result, domain, response)
	}

	if expiryErr != nil {
		return result(StatusDegraded, fmt.Sprintf("WHOIS expiry date not found: %v", expiryErr))
	}

	// Step 4: classify by days remaining. Whole days are rounded up so a
	// domain expiring in 20 hours is not reported as already expired.
	now := time.Now()
	daysRemaining := int(math.Ceil(time.Until(expiry).Hours() / 24))
	formatted := expiry.UTC().Format("2006-01-02")
	warningDays := item.EffectiveCertWarningDays()

	var status Status
	var message string
	switch {
	case expiry.Before(now):
		status = StatusDown
		message = fmt.Sprintf("Domain expired on %s", formatted)
	case daysRemaining <= warningDays:
		status = StatusDegraded
		message = fmt.Sprintf("Domain expires in %d days (%s)", daysRemaining, formatted)
	default:
		status = StatusUp
		message = fmt.Sprintf("Domain expires %s (%d days remaining)", formatted, daysRemaining)
	}

	return Result{
		MonitorID:        item.ID,
		CheckedAt:        checkedAt,
		Status:           status,
		Latency:          time.Since(started),
		Message:          message,
		TLSDaysRemaining: &daysRemaining,
		TLSNotAfter:      &expiry,
	}
}

// resultWhoisDENIC maps DENIC's ("Status:") reply, which never contains an
// expiry date, to an explicit status.
func resultWhoisDENIC(result func(Status, string) Result, domain, response string) Result {
	status, ok := parseWhoisStatus(response)
	if !ok {
		return result(StatusDown, "DENIC WHOIS reply has no Status field; the domain state cannot be determined")
	}
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "connect":
		return result(StatusUp, "DENIC domain is registered (Status: connect); .de WHOIS provides no expiry date")
	case "failed":
		return result(StatusDown, "DENIC domain is not delegated (Status: failed)")
	case "free":
		return result(StatusDown, fmt.Sprintf("domain not registered: no WHOIS record for %s", domain))
	default:
		return result(StatusDown, fmt.Sprintf("DENIC domain status %q is unknown; the domain state cannot be determined", status))
	}
}

// normalizeWhoisTarget lower-cases the target, strips a trailing dot, rejects
// control characters (WHOIS protocol injection) and wildcards, and converts
// internationalised domain names to their A-label (punycode) form.
func normalizeWhoisTarget(raw string) (string, error) {
	target := strings.TrimSpace(raw)
	if target == "" {
		return "", errors.New("target is required")
	}
	for _, r := range target {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("target must not contain control characters")
		}
	}
	if strings.Contains(target, "*") {
		return "", errors.New("wildcard targets are not supported")
	}
	if strings.ContainsAny(target, " /\\@:\"'") {
		return "", fmt.Errorf("invalid domain name: %s", target)
	}

	target = strings.TrimSuffix(target, ".")
	target = strings.ToLower(target)
	if target == "" {
		return "", errors.New("target is required")
	}

	ascii, err := idna.Lookup.ToASCII(target)
	if err != nil {
		return "", fmt.Errorf("invalid international domain name: %w", err)
	}
	ascii = strings.TrimSuffix(strings.ToLower(ascii), ".")
	if ascii == "" || strings.HasPrefix(ascii, ".") || strings.HasSuffix(ascii, ".") || strings.Contains(ascii, "..") {
		return "", fmt.Errorf("invalid domain name: %s", target)
	}
	if net.ParseIP(ascii) != nil {
		return "", errors.New("WHOIS requires a domain name, not an IP address")
	}
	if !strings.Contains(ascii, ".") {
		return "", errors.New("target must be a fully qualified domain name")
	}
	return ascii, nil
}

// tldOf returns the top-level domain of a FQDN (everything after the last dot).
func tldOf(domain string) string {
	if idx := strings.LastIndex(domain, "."); idx >= 0 {
		return domain[idx+1:]
	}
	return domain
}

// whoisDialAddress returns the TCP address of a WHOIS server; replaceable in tests.
var whoisDialAddress = func(server string) string {
	return net.JoinHostPort(server, whoisPort)
}

// whoisReferral is a cached TLD -> WHOIS server mapping.
type whoisReferral struct {
	server    string
	expiresAt time.Time
}

type whoisReferralCall struct {
	done   chan struct{}
	server string
	err    error
}

var (
	whoisReferralMu       sync.Mutex
	whoisReferralCache    = make(map[string]whoisReferral)
	whoisReferralInflight = make(map[string]*whoisReferralCall)
)

// whoisReferralFetcher asks IANA for the TLD's WHOIS server. Replaceable in tests.
var whoisReferralFetcher = func(ctx context.Context, tld string, deadline time.Time) (string, error) {
	response, err := queryWhois(ctx, whoisIANA, tld, deadline)
	if err != nil {
		return "", err
	}
	server := parseWhoisReferral(response)
	if server == "" {
		return "", fmt.Errorf("no WHOIS referral for .%s in the IANA reply", tld)
	}
	return server, nil
}

// whoisServerForTLD returns the WHOIS server for a TLD, using a bounded,
// concurrency-safe cache with a 24 h TTL.
func whoisServerForTLD(ctx context.Context, tld string, deadline time.Time) (string, error) {
	if tld == "" {
		return "", errors.New("missing top-level domain")
	}
	now := time.Now()
	whoisReferralMu.Lock()
	entry, cached := whoisReferralCache[tld]
	if cached && now.Before(entry.expiresAt) && entry.server != "" {
		whoisReferralMu.Unlock()
		return entry.server, nil
	}
	if call, ok := whoisReferralInflight[tld]; ok {
		whoisReferralMu.Unlock()
		waitCtx, cancel := context.WithDeadline(ctx, deadline)
		defer cancel()
		select {
		case <-call.done:
			return call.server, call.err
		case <-waitCtx.Done():
			return "", fmt.Errorf("WHOIS referral lookup for .%s canceled: %w", tld, waitCtx.Err())
		}
	}
	call := &whoisReferralCall{done: make(chan struct{})}
	whoisReferralInflight[tld] = call
	whoisReferralMu.Unlock()

	server, err := whoisReferralFetcher(ctx, tld, deadline)
	if err == nil && server == "" {
		err = fmt.Errorf("empty WHOIS referral for .%s", tld)
	}
	completedAt := time.Now()

	whoisReferralMu.Lock()
	if err == nil {
		if len(whoisReferralCache) >= whoisMaxReferralEntries {
			for key, cachedEntry := range whoisReferralCache {
				if !completedAt.Before(cachedEntry.expiresAt) {
					delete(whoisReferralCache, key)
				}
			}
			for key := range whoisReferralCache {
				if len(whoisReferralCache) < whoisMaxReferralEntries {
					break
				}
				delete(whoisReferralCache, key)
			}
		}
		whoisReferralCache[tld] = whoisReferral{server: server, expiresAt: completedAt.Add(whoisReferralTTL)}
	}
	call.server = server
	call.err = err
	delete(whoisReferralInflight, tld)
	close(call.done)
	whoisReferralMu.Unlock()
	return server, err
}

// queryWhois dials a WHOIS server on port 43, sends "query\r\n", and returns
// the full response as a string. One absolute deadline governs dial, send and
// read; the reply is capped at whoisMaxResponseBytes and every read error is
// surfaced.
func queryWhois(ctx context.Context, server, query string, deadline time.Time) (string, error) {
	server = cleanWhoisServer(server)
	if server == "" {
		return "", errors.New("invalid WHOIS server")
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return "", fmt.Errorf("check deadline exceeded before querying %s", server)
	}
	readTimeout := remaining
	if readTimeout > whoisReadTimeout {
		readTimeout = whoisReadTimeout
	}

	dialCtx, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()

	if err := whoisValidateServerHost(ctx, server); err != nil {
		return "", err
	}

	dialer := newMonitorDialer(remaining)
	conn, err := dialer.DialContext(dialCtx, "tcp", whoisDialAddress(server))
	if err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("connect to %s: %w", server, ctx.Err())
		}
		return "", fmt.Errorf("connect to %s: %w", server, err)
	}
	defer conn.Close()
	// An expired context must unblock the read immediately.
	stopWatcher := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopWatcher()

	readDeadline := time.Now().Add(readTimeout)
	if readDeadline.After(deadline) {
		readDeadline = deadline
	}
	if err := conn.SetDeadline(readDeadline); err != nil {
		return "", fmt.Errorf("set deadline for %s: %w", server, err)
	}

	if _, err := fmt.Fprintf(conn, "%s\r\n", query); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("send to %s: %w", server, ctx.Err())
		}
		return "", fmt.Errorf("send to %s: %w", server, err)
	}

	limited := io.LimitReader(conn, int64(whoisMaxResponseBytes)+1)
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 64*1024), whoisMaxResponseBytes+1)
	var sb strings.Builder
	for scanner.Scan() {
		sb.WriteString(scanner.Text())
		sb.WriteByte('\n')
	}
	if err := scanner.Err(); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("read from %s: %w", server, ctx.Err())
		}
		return "", fmt.Errorf("read from %s: %w", server, err)
	}
	if sb.Len() > whoisMaxResponseBytes {
		return "", fmt.Errorf("WHOIS reply from %s exceeds %d bytes", server, whoisMaxResponseBytes)
	}
	if strings.TrimSpace(sb.String()) == "" {
		return "", fmt.Errorf("empty WHOIS reply from %s", server)
	}
	return sb.String(), nil
}

// whoisValidateServerHost resolves the server and rejects it when no address is
// allowed by the monitor network policy (the guarded dialer checks again at
// connect time).
func whoisValidateServerHost(ctx context.Context, server string) error {
	if ip := net.ParseIP(server); ip != nil {
		if !monitorAllowsIP(ip) {
			return fmt.Errorf("whois server %s is refused by the monitor network policy", server)
		}
		return nil
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, server)
	if err != nil {
		return fmt.Errorf("resolve whois server %s: %w", server, err)
	}
	if len(addresses) == 0 {
		return fmt.Errorf("resolve whois server %s: no addresses", server)
	}
	for _, address := range addresses {
		if monitorAllowsIP(address.IP) {
			return nil
		}
	}
	return fmt.Errorf("whois server %s resolves only to addresses refused by the monitor network policy", server)
}

var whoisReferralPrefixes = []string{
	"whois:",
	"refer:",
	"referralserver:",
	"whois server:",
	"registrar whois server:",
}

// parseWhoisReferral extracts the WHOIS server hostname from an IANA or thin
// registry response. Schemes, ports and paths are stripped; the result is
// lower-cased and validated as a hostname or IP literal.
func parseWhoisReferral(response string) string {
	scanner := bufio.NewScanner(strings.NewReader(response))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		for _, prefix := range whoisReferralPrefixes {
			if !strings.HasPrefix(lower, prefix) {
				continue
			}
			if server := cleanWhoisServer(line[len(prefix):]); server != "" {
				return server
			}
		}
	}
	return ""
}

// cleanWhoisServer normalises a referral value: it cuts trailing comments,
// strips the scheme via url.Parse, strips a port, a bracketed IPv6 wrapper and
// a trailing dot, and rejects anything that is not a plausible host.
func cleanWhoisServer(raw string) string {
	value := strings.TrimSpace(raw)
	if value == "" {
		return ""
	}
	if idx := strings.IndexAny(value, " \t"); idx >= 0 {
		value = value[:idx]
	}
	if strings.Contains(value, "://") {
		if parsed, err := url.Parse(value); err == nil && parsed.Hostname() != "" {
			value = parsed.Hostname()
		} else if idx := strings.Index(value, "://"); idx >= 0 {
			value = value[idx+3:]
		}
	}
	if idx := strings.IndexAny(value, "/?#"); idx >= 0 {
		value = value[:idx]
	}
	value = strings.TrimSpace(value)
	// Split a port off first: net.SplitHostPort needs the brackets around an
	// IPv6 literal, so they are only stripped for bare addresses.
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	value = strings.Trim(value, "[]")
	value = strings.TrimSuffix(value, ".")
	value = strings.ToLower(strings.TrimSpace(value))
	if ip := net.ParseIP(value); ip != nil {
		return ip.String()
	}
	if !validWhoisHostname(value) {
		return ""
	}
	return value
}

func validWhoisHostname(host string) bool {
	if host == "" || len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for i, r := range label {
			ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_'
			if !ok {
				return false
			}
			if i == 0 && r == '-' {
				return false
			}
		}
	}
	return true
}

func whoisResponseDomainMismatch(response, domain string) bool {
	candidates := []string{strings.ToLower(strings.TrimSuffix(domain, "."))}
	if unicode, err := idna.Lookup.ToUnicode(domain); err == nil {
		unicode = strings.ToLower(strings.TrimSuffix(unicode, "."))
		if unicode != "" && unicode != candidates[0] {
			candidates = append(candidates, unicode)
		}
	}

	foundDomainField := false
	matchedDomain := false
	lines := strings.Split(response, "\n")
	for lineIndex := 0; lineIndex < len(lines); lineIndex++ {
		line := strings.TrimSpace(lines[lineIndex])
		lower := strings.ToLower(line)
		var value string
		switch {
		case strings.HasPrefix(lower, "domain name:"):
			value = line[len("domain name:"):]
		case strings.HasPrefix(lower, "domain:"):
			value = line[len("domain:"):]
		default:
			continue
		}
		if strings.TrimSpace(value) == "" {
			for lineIndex+1 < len(lines) {
				lineIndex++
				value = strings.TrimSpace(lines[lineIndex])
				if value != "" {
					break
				}
			}
		}
		foundDomainField = true
		for _, candidate := range candidates {
			if whoisDomainValueMatches(value, candidate) {
				matchedDomain = true
			}
		}
	}
	return foundDomainField && !matchedDomain
}

// whoisDomainValueMatches reports whether a WHOIS "Domain Name:" value really
// names the candidate. The comparison is label-bounded and case-insensitive
// after trimming one trailing dot, so "example.com.evil.example" or
// "notexample.com" never satisfies a query for "example.com". A proper suffix
// at a label boundary ("www.example.com") still matches.
func whoisDomainValueMatches(value, candidate string) bool {
	value = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	candidate = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(candidate)), ".")
	if value == "" || candidate == "" {
		return false
	}
	return value == candidate || strings.HasSuffix(value, "."+candidate)
}

// parseWhoisExpiry scans the WHOIS response for a recognisable expiry date line
// and returns the parsed time.
func parseWhoisExpiry(response string) (time.Time, error) {
	lines := strings.Split(response, "\n")
	for lineIndex := len(lines) - 1; lineIndex >= 0; lineIndex-- {
		for _, pattern := range whoisExpiryPatterns {
			matches := pattern.FindAllStringSubmatch(lines[lineIndex], -1)
			for matchIndex := len(matches) - 1; matchIndex >= 0; matchIndex-- {
				match := matches[matchIndex]
				if len(match) < 2 {
					continue
				}
				raw := strings.TrimSpace(match[len(match)-1])
				if raw == "" {
					continue
				}
				t, err := parseWhoisDate(raw)
				if err == nil {
					return t, nil
				}
			}
		}
	}
	return time.Time{}, fmt.Errorf("no expiry date found in WHOIS response")
}

// parseWhoisDate tries to parse a raw date string using several common formats.
func parseWhoisDate(raw string) (time.Time, error) {
	value := cleanWhoisDate(raw)
	if value == "" {
		return time.Time{}, errors.New("empty expiry date")
	}
	for _, format := range whoisExpiryDateFormats {
		if t, err := time.Parse(format, value); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("cannot parse date %q", value)
}

// cleanWhoisDate trims quotes, bracketed prefixes/suffixes, trailing notes and
// a trailing dot from a raw date value.
func cleanWhoisDate(raw string) string {
	value := strings.TrimSpace(raw)
	value = strings.Trim(value, "\"'`")
	value = strings.TrimSpace(strings.TrimLeft(value, "[]:"))
	for _, marker := range []string{" (", " [", " #", "\t"} {
		if idx := strings.Index(value, marker); idx > 0 {
			value = value[:idx]
		}
	}
	if idx := strings.Index(value, "]"); idx >= 0 && idx == len(value)-1 {
		value = value[:idx]
	}
	value = strings.TrimSpace(value)
	value = strings.TrimSuffix(value, ".")
	return strings.TrimSpace(value)
}

func parseWhoisStatus(response string) (string, bool) {
	scanner := bufio.NewScanner(strings.NewReader(response))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(line), "status:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) != 2 {
				continue
			}
			status := strings.TrimSpace(parts[1])
			if status == "" {
				continue
			}
			return status, true
		}
	}
	return "", false
}

func whoisResponseIndicatesNoMatch(response string) bool {
	lower := strings.ToLower(response)
	markers := []string{
		"no entries found",
		"no match",
		"not found",
		"domain not found",
		"status: free",
		"no data found",
		"object does not exist",
	}
	for _, marker := range markers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// whoisResponseIndicatesRateLimit distinguishes a throttled WHOIS server from a
// domain without an expiry date.
func whoisResponseIndicatesRateLimit(response string) bool {
	lower := strings.ToLower(response)
	markers := []string{
		"query rate limit",
		"rate limit exceeded",
		"too many queries",
		"too many requests",
		"quota exceeded",
		"exceeded the maximum allowable",
		"try again later",
		"limit exceeded",
	}
	for _, marker := range markers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}
