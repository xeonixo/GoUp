package monitor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	mdns "github.com/miekg/dns"
)

// SDNSChecker resolves a name through an encrypted DNS transport:
// DNS over HTTPS (GET and POST), DNS over TLS, DNS over QUIC, or DNS over HTTP/3.
type SDNSChecker struct{}

type sdnsAttempt struct {
	result  Result
	records []string
	// neutral marks a family that could not be judged because the caller
	// cancelled the check or lookup alone exhausted the budget.
	neutral bool
	reason  string
}

// sdnsAttemptUp reports whether an attempt proves that its family works.
func sdnsAttemptUp(attempt sdnsAttempt) bool {
	if attempt.neutral {
		return false
	}
	return attempt.result.Status == StatusUp || attempt.result.Status == StatusDegraded
}

// sdnsAttemptFailed reports whether an attempt is a real family failure.
func sdnsAttemptFailed(attempt sdnsAttempt) bool {
	return !attempt.neutral && !sdnsAttemptUp(attempt)
}

type sdnsSession interface {
	Exchange(ctx context.Context, query *mdns.Msg) (*mdns.Msg, error)
	HTTPStatus() *int
	TLS() *tls.ConnectionState
	Close()
}

func openSDNSSession(ctx context.Context, item Monitor, target SDNSTarget, settings sdnsSettings, network string) (sdnsSession, error) {
	timeout := item.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	switch settings.Transport {
	case SDNSTransportDoT:
		return openDoTSession(ctx, target, settings, network, timeout)
	case SDNSTransportDoQ:
		return openDoQSession(ctx, target, settings, network, timeout)
	case SDNSTransportDoH3:
		return openDoH3Session(ctx, target, settings, network, timeout)
	default:
		return openDoHSession(ctx, target, settings, network, timeout)
	}
}

func (c SDNSChecker) Check(ctx context.Context, item Monitor) Result {
	started := time.Now()
	checkedAt := started.UTC()
	down := func(message string) Result {
		return Result{
			MonitorID: item.ID,
			CheckedAt: checkedAt,
			Status:    StatusDown,
			Latency:   time.Since(started),
			Message:   message,
		}
	}

	settings, settingsErr := ParseSDNSMode(item.TLSMode)
	if settingsErr != nil {
		return down("invalid secure dns transport")
	}
	normalized, err := NormalizeSDNSTarget(item.Target, settings.Transport)
	if err != nil {
		if errors.Is(err, errInvalidDNSRecordType) {
			return down("invalid dns record type")
		}
		return down(err.Error())
	}
	target := ParseSDNSTarget(normalized)
	if settings.Transport.UsesHTTP() {
		target.Endpoint = asciiURL(target.Endpoint)
	} else {
		target.Endpoint = asciiHostPort(target.Endpoint)
	}
	host := SDNSEndpointHost(settings.Transport, target.Endpoint)
	if host == "" {
		return down("secure DNS resolver is missing a host")
	}

	timeout := item.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	checkCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// A hostname on dual-stack is checked on IPv4 and IPv6 independently, in
	// parallel. A family with zero addresses is neutral ("n/a"): a resolver
	// that only publishes an A record is not a degraded resolver. An
	// operational lookup error (timeout, SERVFAIL, refused) is a failed
	// family, never a silent "n/a".
	// A literal address uses only that address.
	if settings.Family == TCPAddressFamilyDual && net.ParseIP(host) == nil {
		v4Family, v6Family := sdnsResolveFamilies(checkCtx, host)
		n4, n6 := "tcp4", "tcp6"
		if settings.Transport.UsesUDP() {
			n4, n6 = "udp4", "udp6"
		}
		// Only a family with usable addresses is checked. An operational lookup
		// error is a failed family even when it came with partial addresses; a
		// genuine zero-address result stays neutral ("n/a"). The aggregate names
		// the reason when no family could be judged at all.
		v4Fallback, v4Countable := sdnsAbsenceAttempt(checkCtx, item.ID, checkedAt, "IPv4", v4Family)
		v6Fallback, v6Countable := sdnsAbsenceAttempt(checkCtx, item.ID, checkedAt, "IPv6", v6Family)
		v4Judged, v6Judged := v4Countable, v6Countable
		var v4, v6 sdnsAttempt
		var wg sync.WaitGroup
		if v4Family.usable() {
			v4Judged = true
			wg.Add(1)
			go func() {
				defer wg.Done()
				v4 = c.checkNetwork(checkCtx, item, target, settings, n4, checkedAt)
				if v4.neutral && !callerContextCut(ctx, checkCtx) {
					v4.neutral = false
				}
			}()
		} else {
			v4 = v4Fallback
		}
		if v6Family.usable() {
			v6Judged = true
			wg.Add(1)
			go func() {
				defer wg.Done()
				v6 = c.checkNetwork(checkCtx, item, target, settings, n6, checkedAt)
				if v6.neutral && !callerContextCut(ctx, checkCtx) {
					v6.neutral = false
				}
			}()
		} else {
			v6 = v6Fallback
		}
		wg.Wait()
		return aggregateSDNSDualStack(item.ID, checkedAt, started, settings, v4, v6, v4Judged, v6Judged)
	}

	network, err := sdnsDialNetwork(host, settings.Family, settings.Transport.UsesUDP())
	if err != nil {
		return down(err.Error())
	}
	return c.checkNetwork(checkCtx, item, target, settings, network, checkedAt).result
}

func (c SDNSChecker) checkNetwork(ctx context.Context, item Monitor, target SDNSTarget, settings sdnsSettings, network string, checkedAt time.Time) sdnsAttempt {
	started := time.Now()
	attempt := sdnsAttempt{result: Result{MonitorID: item.ID, CheckedAt: checkedAt, Status: StatusDown}}
	var session sdnsSession
	fail := func(err error) sdnsAttempt {
		// Failure paths keep the metadata that is already known: an HTTP 500
		// from a DoH resolver and its certificate are still real observations.
		if session != nil {
			if status := session.HTTPStatus(); status != nil {
				code := *status
				attempt.result.HTTPStatusCode = &code
			}
			if state := session.TLS(); state != nil {
				applyTLSMetadata(&attempt.result, *state)
				overrideSDNSIPLiteralTLSValid(&attempt.result, settings, target)
			}
		}
		attempt.result.Latency = time.Since(started)
		attempt.result.Message = fmt.Sprintf("%s via %s failed: %v", sdnsTransportPhrase(settings), target.Endpoint, err)
		if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			// The budget ran out while this family was being checked: a cut
			// attempt says nothing about the family and must never turn a
			// healthy single-family resolver into a degraded one.
			// Accepted limitation: an operational error that arrives at the
			// exact moment the budget expires is classified as neutral here
			// (fail-open, never a false Down), so the outcome depends on
			// scheduling very close to the deadline.
			attempt.neutral = true
			attempt.reason = "check budget exhausted"
		}
		return attempt
	}

	opened, err := openSDNSSession(ctx, item, target, settings, network)
	if err != nil {
		return fail(err)
	}
	session = opened
	defer session.Close()

	qtypes := sdnsQtypes(target.RecordType)
	mixed := len(qtypes) > 1
	records := make([]string, 0, 4)
	for _, qtype := range qtypes {
		query, buildErr := buildSDNSQuery(target.Name, qtype, sdnsQueryID(settings.Transport, qtype))
		if buildErr != nil {
			return fail(buildErr)
		}
		response, exchangeErr := session.Exchange(ctx, query)
		if exchangeErr != nil {
			return fail(exchangeErr)
		}
		formatted, interpretErr := interpretSDNSResponse(response, qtype)
		if interpretErr != nil {
			return fail(interpretErr)
		}
		if len(formatted) == 0 {
			if mixed {
				return fail(fmt.Errorf("missing %s record", sdnsRecordTypeName(qtype)))
			}
			return fail(fmt.Errorf("no %s records", sdnsRecordTypeName(qtype)))
		}
		records = append(records, formatted...)
	}

	attempt.records = records
	attempt.result.Latency = time.Since(started)
	if status := session.HTTPStatus(); status != nil {
		code := *status
		attempt.result.HTTPStatusCode = &code
	}
	if state := session.TLS(); state != nil {
		applyTLSMetadata(&attempt.result, *state)
		overrideSDNSIPLiteralTLSValid(&attempt.result, settings, target)
	}

	label := dnsRecordTypeLabel(target.RecordType)
	message := fmt.Sprintf("%s resolved %s: %s via %s", sdnsTransportPhrase(settings), label, strings.Join(records, ", "), target.Endpoint)
	if target.SNI != "" {
		message += fmt.Sprintf(" (SNI %s)", target.SNI)
	}
	if attempt.result.HTTPStatusCode != nil {
		message += fmt.Sprintf(" (HTTP %d)", *attempt.result.HTTPStatusCode)
	}

	if missing := missingDNSExpectations(target.RecordType, records, item.ExpectedText); len(missing) > 0 {
		attempt.result.Status = StatusDown
		attempt.result.Message = fmt.Sprintf("%s resolved but missing expected keyword(s) %q in: %s", sdnsTransportPhrase(settings), strings.Join(missing, ", "), strings.Join(records, ", "))
		return attempt
	}

	status := StatusUp
	if attempt.result.TLSDaysRemaining != nil {
		status, message = finalizeTLSResult(&attempt.result, message, item.EffectiveCertWarningDays())
		if !settings.Verify && status == StatusUp {
			if state := session.TLS(); state != nil && len(state.PeerCertificates) > 0 {
				leaf := state.PeerCertificates[0]
				if leaf.CheckSignatureFrom(leaf) == nil && attempt.result.TLSDaysRemaining != nil {
					message = fmt.Sprintf("%s (self-signed cert, expires in %d days)", message, *attempt.result.TLSDaysRemaining)
				}
			}
		}
	}
	attempt.result.Status = status
	attempt.result.Message = message
	return attempt
}

// aggregateSDNSDualStack combines the per-family attempts.
//
// Contract: a family with zero addresses, caller cancellation, or lookup-only
// budget exhaustion is neutral ("n/a") and is skipped. A resolved family's own
// timeout is a failure. At least one up family with no failed family
// is Up (a Degraded attempt counts as up-equivalent), one up next to a failed
// family is Degraded, no up family is Down. If nothing could be judged at all,
// the down message names the budget only when the budget really cut an attempt;
// two absent families report the missing addresses instead.
// v4Judged/v6Judged report that a family produced a countable attempt.
func aggregateSDNSDualStack(monitorID int64, checkedAt time.Time, started time.Time, settings sdnsSettings, v4 sdnsAttempt, v6 sdnsAttempt, v4Judged bool, v6Judged bool) Result {
	result := Result{MonitorID: monitorID, CheckedAt: checkedAt, Status: StatusDown}
	v4Label := sdnsAttemptLabel("IPv4", v4, v4Judged)
	v6Label := sdnsAttemptLabel("IPv6", v6, v6Judged)
	v4Up := v4Judged && sdnsAttemptUp(v4)
	v6Up := v6Judged && sdnsAttemptUp(v6)
	v4Failed := v4Judged && sdnsAttemptFailed(v4)
	v6Failed := v6Judged && sdnsAttemptFailed(v6)
	phrase := sdnsTransportPhrase(settings)

	switch {
	case (v4Up || v6Up) && !v4Failed && !v6Failed:
		// At least one family answered and no judged family failed: a missing
		// or cut-short family is neutral, not a failure.
		result.Status = StatusUp
		if (v4Up && v4.result.Status == StatusDegraded) || (v6Up && v6.result.Status == StatusDegraded) {
			result.Status = StatusDegraded
		}
		// Wall clock across both parallel attempts, not an average.
		result.Latency = time.Since(started)
		adoptSDNSAttemptMetadata(&result, v4, v6)
		state := "ok"
		if result.Status == StatusDegraded {
			state = "degraded"
		}
		result.Message = buildSDNSDualMessage(phrase, state, v4Label, v6Label, sdnsDualRecordSuffix("IPv4", "IPv6", v4, v6))
	case v4Up || v6Up:
		result.Status = StatusDegraded
		winner, winnerLabel := v4, "IPv4"
		if v6Up {
			winner, winnerLabel = v6, "IPv6"
		}
		result.Latency = time.Since(started)
		adoptSDNSAttemptMetadata(&result, v4, v6)
		result.Message = buildSDNSDualMessage(phrase, "degraded", v4Label, v6Label, sdnsDualRecordSuffix(winnerLabel, "", winner, sdnsAttempt{}))
	case v4Failed || v6Failed:
		result.Status = StatusDown
		result.Latency = time.Since(started)
		// Keep the metadata of the failure path (e.g. DoH HTTP 500).
		adoptSDNSAttemptMetadata(&result, v4, v6)
		result.Message = buildSDNSDualMessage(phrase, "failed", v4Label, v6Label, "")
	default:
		// Nothing was judged: both families are absent, or the budget cut both.
		// Name the actual reason instead of a generic "failed".
		result.Status = StatusDown
		result.Latency = time.Since(started)
		result.Message = buildSDNSDualMessage(phrase, sdnsAllNeutralState(v4, v6), v4Label, v6Label, "")
	}
	return result
}

// sdnsAllNeutralState names why no family could be judged at all. Only a budget
// that actually cut an attempt may name the budget; a resolver host without
// addresses for either family names the missing addresses instead.
func sdnsAllNeutralState(attempts ...sdnsAttempt) string {
	for _, attempt := range attempts {
		if attempt.neutral && attempt.reason == neutralReasonBudget {
			return neutralReasonBudget
		}
	}
	return "failed: no addresses found"
}

// adoptSDNSAttemptMetadata keeps the HTTP status that was actually observed and
// the certificate metadata of the attempt that expires first.
func adoptSDNSAttemptMetadata(target *Result, attempts ...sdnsAttempt) {
	if target == nil {
		return
	}
	var earliest *Result
	for i := range attempts {
		candidate := &attempts[i].result
		if candidate.TLSNotAfter == nil {
			continue
		}
		if earliest == nil || candidate.TLSNotAfter.Before(*earliest.TLSNotAfter) {
			earliest = candidate
		}
	}
	if earliest != nil {
		target.TLSValid = earliest.TLSValid
		target.TLSNotAfter = earliest.TLSNotAfter
		target.TLSDaysRemaining = earliest.TLSDaysRemaining
	}
	if target.HTTPStatusCode == nil {
		for i := range attempts {
			if status := attempts[i].result.HTTPStatusCode; status != nil {
				code := *status
				target.HTTPStatusCode = &code
				break
			}
		}
	}
}

// buildSDNSDualMessage takes the family labels explicitly instead of assuming a
// position, so a neutral family never prints as an empty segment.
func buildSDNSDualMessage(transportPhrase string, state string, v4Label string, v6Label string, suffix string) string {
	return transportPhrase + " dual stack " + state + " · " + v4Label + " · " + v6Label + suffix
}

// sdnsAttemptLabel renders one family. A neutral family is "n/a", not "down".
func sdnsAttemptLabel(label string, attempt sdnsAttempt, judged bool) string {
	if !judged {
		return label + " n/a"
	}
	if attempt.neutral {
		if attempt.reason == "" {
			return label + " n/a"
		}
		return label + " n/a (" + attempt.reason + ")"
	}
	return formatAttemptLabel(label, attempt.result)
}

// sdnsDualRecordSuffix lists the resolved values. A neutral family contributes
// no record suffix, so its empty segment is never printed ("· IPv4  ·").
func sdnsDualRecordSuffix(primaryLabel string, secondaryLabel string, primary sdnsAttempt, secondary sdnsAttempt) string {
	primaryRecords := strings.Join(primary.records, ", ")
	secondaryRecords := strings.Join(secondary.records, ", ")
	switch {
	case primaryRecords == "" && secondaryRecords == "":
		return ""
	case secondaryRecords == "":
		return " · " + primaryRecords
	case primaryRecords == "":
		return " · " + secondaryRecords
	case sameSDNSRecords(primary.records, secondary.records):
		return " · " + primaryRecords
	default:
		return " · " + primaryLabel + " " + primaryRecords + " · " + secondaryLabel + " " + secondaryRecords
	}
}

// sdnsFamily is one address family of the resolver host.
type sdnsFamily struct {
	// present reports that the family has at least one address.
	present bool
	// err is a lookup error (timeout, SERVFAIL, refused). It survives a partial
	// address list, so an operational failure is never mistaken for a healthy
	// family. A family without an address and without an error is absent
	// (neutral); see sdnsFamilyUnavailable for the absence-shaped errors.
	err error
}

// sdnsResolveFamilies reports both address families of a resolver hostname.
// A family with zero addresses keeps err == nil and is neutral. An operational
// lookup error is kept even when the lookup also returned some addresses: a
// resolver that answers SERVFAIL/timeout/refused for one family is a failed
// family, never a healthy one.
func sdnsResolveFamilies(ctx context.Context, host string) (sdnsFamily, sdnsFamily) {
	var (
		v4IPs, v6IPs []net.IP
		v4, v6       sdnsFamily
		wg           sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		v4IPs, v4.err = sdnsLookupIPFn(ctx, "ip4", host)
	}()
	go func() {
		defer wg.Done()
		v6IPs, v6.err = sdnsLookupIPFn(ctx, "ip6", host)
	}()
	wg.Wait()
	v4.present = len(v4IPs) > 0
	v6.present = len(v6IPs) > 0
	return v4, v6
}

// usable reports that the family can be dialed: it has at least one address and
// the lookup did not report an operational error.
func (f sdnsFamily) usable() bool {
	return f.present && !f.operationalFailure()
}

// operationalFailure reports a lookup error that is more than family absence.
func (f sdnsFamily) operationalFailure() bool {
	return f.err != nil && !sdnsFamilyUnavailable(f.err)
}

// sdnsFamilyUnavailable reports whether a family lookup only says that the
// family is absent here: no record, no suitable address, or an unsupported
// socket family. Such an error is neutral, not a failure.
func sdnsFamilyUnavailable(err error) bool {
	if err == nil {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.IsNotFound && !dnsErr.IsTimeout && !dnsErr.IsTemporary
	}
	var addrErr *net.AddrError
	if errors.As(err, &addrErr) {
		return strings.Contains(strings.ToLower(addrErr.Err), "no suitable address")
	}
	var unknownNetwork net.UnknownNetworkError
	if errors.As(err, &unknownNetwork) {
		return true
	}
	return errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EPROTONOSUPPORT)
}

// sdnsAbsenceAttempt builds the attempt for a family the resolver host cannot be
// checked on. The bool reports whether the attempt can be counted: a zero-address
// family stays a plain "n/a" (false), an operational lookup error is a failed
// family (true, even when the lookup returned partial addresses), and a lookup
// cut short by the check budget is neutral (true).
func sdnsAbsenceAttempt(ctx context.Context, monitorID int64, checkedAt time.Time, label string, family sdnsFamily) (sdnsAttempt, bool) {
	if !family.operationalFailure() {
		return sdnsAttempt{}, false
	}
	base := Result{MonitorID: monitorID, CheckedAt: checkedAt, Status: StatusDown}
	if ctx.Err() != nil || errors.Is(family.err, context.Canceled) || errors.Is(family.err, context.DeadlineExceeded) {
		base.Message = fmt.Sprintf("%s lookup did not finish: %v", label, family.err)
		return sdnsAttempt{result: base, neutral: true, reason: "check budget exhausted"}, true
	}
	base.Message = fmt.Sprintf("%s lookup failed: %v", label, family.err)
	return sdnsAttempt{result: base}, true
}

// sdnsLookupIPFn is a seam so tests can force an address-family set.
var sdnsLookupIPFn = func(ctx context.Context, network, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, network, host)
}

func sameSDNSRecords(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func sdnsTransportPhrase(settings sdnsSettings) string {
	if settings.Transport.UsesHTTP() {
		if settings.Method == SDNSMethodGET {
			return settings.Transport.Label() + " GET"
		}
		return settings.Transport.Label() + " POST"
	}
	return settings.Transport.Label()
}

// verifyCertificateIP checks the peer certificate against an IP SAN.
// QUIC and HTTP/3 fill ServerName with the IP string, which makes the default
// verifier look for a DNS name instead of an IP address.
func verifyCertificateIP(ip net.IP) func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	want := ip.String()
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return fmt.Errorf("tls: no peer certificate")
		}
		leaf, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return err
		}
		intermediates := x509.NewCertPool()
		for _, raw := range rawCerts[1:] {
			cert, parseErr := x509.ParseCertificate(raw)
			if parseErr != nil {
				return parseErr
			}
			intermediates.AddCert(cert)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Intermediates: intermediates, Roots: sdnsRootCAs}); err != nil {
			return err
		}
		return leaf.VerifyHostname(want)
	}
}

// sdnsVerifiesIPLiteral reports whether sdnsTLSConfig verified this connection
// through the IP-SAN callback. That path sets InsecureSkipVerify plus a custom
// verifier, so Go leaves VerifiedChains empty although the certificate was
// verified against the expected IP.
func sdnsVerifiesIPLiteral(settings sdnsSettings, target SDNSTarget) bool {
	if !settings.Verify {
		return false
	}
	name := strings.Trim(strings.TrimSpace(target.SNI), "[]")
	if name == "" {
		name = SDNSEndpointHost(settings.Transport, target.Endpoint)
	}
	return name != "" && net.ParseIP(name) != nil
}

// overrideSDNSIPLiteralTLSValid restores the verified state that applyTLSMetadata
// cannot see in the custom IP-SAN verification path. It only runs after the
// handshake succeeded, so the certificate really was verified.
func overrideSDNSIPLiteralTLSValid(result *Result, settings sdnsSettings, target SDNSTarget) {
	if result == nil || !sdnsVerifiesIPLiteral(settings, target) {
		return
	}
	valid := true
	result.TLSValid = &valid
}

// sdnsRootCAs is set by tests to trust a local CA; production keeps the system
// trust store.
var sdnsRootCAs *x509.CertPool

func sdnsTLSConfig(connectHost, sni string, verify bool, nextProtos []string) *tls.Config {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: nextProtos,
		RootCAs:    sdnsRootCAs,
	}
	name := strings.TrimSpace(sni)
	if name == "" {
		name = strings.Trim(strings.TrimSpace(connectHost), "[]")
	}
	if name != "" && net.ParseIP(name) == nil {
		cfg.ServerName = name
		cfg.InsecureSkipVerify = !verify
		return cfg
	}
	if !verify {
		cfg.InsecureSkipVerify = true
		return cfg
	}
	ip := net.ParseIP(name)
	if ip == nil {
		return cfg
	}
	cfg.InsecureSkipVerify = true
	cfg.VerifyPeerCertificate = verifyCertificateIP(ip)
	return cfg
}
