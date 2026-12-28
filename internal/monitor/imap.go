package monitor

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

type IMAPChecker struct{}

func (c IMAPChecker) Check(ctx context.Context, item Monitor) (result Result) {
	startedAt := time.Now()
	defer func() { result.Latency = time.Since(startedAt) }()

	securityMode, verifyCertificate, family := ParseMailTLSMode(item.TLSMode)
	if !IsValidMailTLSMode(item.TLSMode) || !mailSecurityModeSupported(securityMode) {
		return Result{
			MonitorID: item.ID,
			CheckedAt: startedAt.UTC(),
			Status:    StatusDown,
			Message:   fmt.Sprintf("invalid mail tls mode: %q", string(item.TLSMode)),
		}
	}

	deadline := mailCheckDeadline(ctx, startedAt, item.Timeout)
	checkCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	if family == TCPAddressFamilyDual && mailTargetUsesHostname(item.Target) {
		return c.checkDualStack(ctx, checkCtx, item, securityMode, verifyCertificate, deadline)
	}
	attempt, _ := c.checkSingle(checkCtx, item, securityMode, family, verifyCertificate, deadline)
	return attempt
}

func (c IMAPChecker) checkSingle(ctx context.Context, item Monitor, securityMode TLSMode, family TCPAddressFamily, verifyCertificate bool, deadline time.Time) (Result, error) {
	switch securityMode {
	case TLSModeTLS:
		return c.checkTLS(ctx, item, family, verifyCertificate, deadline)
	case TLSModeSTARTTLS:
		return c.checkSTARTTLS(ctx, item, family, verifyCertificate, deadline)
	case TLSModeNone:
		return c.checkPlain(ctx, item, family, deadline)
	default:
		// Defensive: Check rejects unknown modes before they reach this point.
		return Result{
			MonitorID: item.ID,
			CheckedAt: time.Now().UTC(),
			Status:    StatusDown,
			Message:   fmt.Sprintf("invalid mail tls mode: %q", string(item.TLSMode)),
		}, nil
	}
}

// checkDualStack checks both families concurrently under the shared context and
// the one absolute deadline of the check.
func (c IMAPChecker) checkDualStack(parentCtx, ctx context.Context, item Monitor, securityMode TLSMode, verifyCertificate bool, deadline time.Time) Result {
	startedAt := time.Now()
	checkedAt := startedAt.UTC()

	var v4Attempt, v6Attempt mailAttempt
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		v4Attempt = c.checkFamily(parentCtx, ctx, item, securityMode, TCPAddressFamilyIPv4, verifyCertificate, deadline)
	}()
	go func() {
		defer wg.Done()
		v6Attempt = c.checkFamily(parentCtx, ctx, item, securityMode, TCPAddressFamilyIPv6, verifyCertificate, deadline)
	}()
	wg.Wait()

	return aggregateMailDualStackResult(item.ID, checkedAt, startedAt, "IMAP", v4Attempt, v6Attempt)
}

func (c IMAPChecker) checkFamily(parentCtx, ctx context.Context, item Monitor, securityMode TLSMode, family TCPAddressFamily, verifyCertificate bool, deadline time.Time) mailAttempt {
	result, dialErr := c.checkSingle(ctx, item, securityMode, family, verifyCertificate, deadline)
	return newMailAttempt(parentCtx, ctx, family, result, dialErr)
}

func (c IMAPChecker) checkPlain(ctx context.Context, item Monitor, family TCPAddressFamily, deadline time.Time) (result Result, retErr error) {
	startedAt := time.Now()
	result = Result{MonitorID: item.ID, CheckedAt: startedAt.UTC(), Status: StatusDown}
	defer func() { result.Latency = time.Since(startedAt) }()

	dialTarget, host, err := normalizeMailTarget(item.Target)
	if err != nil {
		result.Message = fmt.Sprintf("invalid imap target: %v", err)
		return result, nil
	}
	network, networkErr := mailDialNetwork(host, family)
	if networkErr != nil {
		result.Message = fmt.Sprintf("invalid imap target: %v", networkErr)
		return result, nil
	}

	conn, stop, err := mailDialConn(ctx, deadline, network, dialTarget)
	if err != nil {
		result.Message = fmt.Sprintf("imap connect failed: %v", err)
		return result, err
	}
	defer conn.Close()
	defer stop()

	reader := bufio.NewReader(conn)
	if _, err := imapGreeting(reader, &result); err != nil {
		return result, nil
	}

	result.Latency = time.Since(startedAt)
	result.Status = StatusUp
	result.Message = fmt.Sprintf("IMAP plaintext ok in %s", formatLatency(result.Latency))
	return result, nil
}

func (c IMAPChecker) checkTLS(ctx context.Context, item Monitor, family TCPAddressFamily, verifyCertificate bool, deadline time.Time) (result Result, retErr error) {
	startedAt := time.Now()
	result = Result{MonitorID: item.ID, CheckedAt: startedAt.UTC(), Status: StatusDown}
	defer func() { result.Latency = time.Since(startedAt) }()

	dialTarget, host, err := normalizeMailTarget(item.Target)
	if err != nil {
		result.Message = fmt.Sprintf("invalid imap target: %v", err)
		return result, nil
	}
	network, networkErr := mailDialNetwork(host, family)
	if networkErr != nil {
		result.Message = fmt.Sprintf("invalid imap target: %v", networkErr)
		return result, nil
	}

	conn, stop, err := mailDialConn(ctx, deadline, network, dialTarget)
	if err != nil {
		result.Message = fmt.Sprintf("imap tls connect failed: %v", err)
		return result, err
	}
	defer conn.Close()
	defer stop()

	tlsConn := tls.Client(conn, &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         host,
		InsecureSkipVerify: !verifyCertificate,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		result.Message = fmt.Sprintf("imap tls handshake failed: %v", err)
		return result, err
	}
	// Capture the certificate right after the handshake: a failed greeting
	// still reports its expiry, so a failed family cannot hide the earliest
	// certificate of the check.
	applyTLSMetadata(&result, tlsConn.ConnectionState())
	markMailCertificateVerification(&result, verifyCertificate)

	reader := bufio.NewReader(tlsConn)
	if _, err := imapGreeting(reader, &result); err != nil {
		return result, nil
	}

	result.Latency = time.Since(startedAt)
	okMessage := fmt.Sprintf("IMAP TLS ok in %s", formatLatency(result.Latency))
	finalizeMailTLSResult(&result, okMessage, item.EffectiveCertWarningDays(), verifyCertificate)
	return result, nil
}

func (c IMAPChecker) checkSTARTTLS(ctx context.Context, item Monitor, family TCPAddressFamily, verifyCertificate bool, deadline time.Time) (result Result, retErr error) {
	startedAt := time.Now()
	result = Result{MonitorID: item.ID, CheckedAt: startedAt.UTC(), Status: StatusDown}
	defer func() { result.Latency = time.Since(startedAt) }()

	dialTarget, host, err := normalizeMailTarget(item.Target)
	if err != nil {
		result.Message = fmt.Sprintf("invalid imap target: %v", err)
		return result, nil
	}
	network, networkErr := mailDialNetwork(host, family)
	if networkErr != nil {
		result.Message = fmt.Sprintf("invalid imap target: %v", networkErr)
		return result, nil
	}

	conn, stop, err := mailDialConn(ctx, deadline, network, dialTarget)
	if err != nil {
		result.Message = fmt.Sprintf("imap connect failed: %v", err)
		return result, err
	}
	defer conn.Close()
	defer stop()

	reader := bufio.NewReader(conn)
	greeting, err := imapGreeting(reader, &result)
	if err != nil {
		return result, nil
	}
	if greeting == "PREAUTH" {
		// RFC 3501 allows a pre-authenticated greeting; such a session cannot
		// be upgraded, and an unencrypted one does not meet the monitor's
		// STARTTLS requirement.
		result.Message = "imap server greeted with PREAUTH; STARTTLS cannot be negotiated with a pre-authenticated session"
		return result, nil
	}

	capabilities, ok, err := imapCommand(conn, reader, "A001 CAPABILITY")
	if err != nil {
		result.Message = fmt.Sprintf("imap capability response failed: %v", err)
		return result, nil
	}
	if !ok {
		result.Message = fmt.Sprintf("imap capability command failed: %s", capabilities.Text())
		return result, nil
	}
	if !capabilities.advertises("STARTTLS") {
		result.Message = "imap server does not advertise STARTTLS"
		return result, nil
	}

	starttlsReply, ok, err := imapCommand(conn, reader, "A002 STARTTLS")
	if err != nil {
		result.Message = fmt.Sprintf("imap starttls response failed: %v", err)
		return result, nil
	}
	if !ok {
		result.Message = fmt.Sprintf("imap starttls rejected: %s", starttlsReply.Text())
		return result, nil
	}

	tlsConn := tls.Client(conn, &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         host,
		InsecureSkipVerify: !verifyCertificate,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		result.Message = fmt.Sprintf("imap starttls handshake failed: %v", err)
		return result, err
	}
	// The certificate is captured right after the handshake, so a failed
	// CAPABILITY over the upgraded session still carries its expiry.
	applyTLSMetadata(&result, tlsConn.ConnectionState())
	markMailCertificateVerification(&result, verifyCertificate)

	// Prove the encrypted session actually works before reporting health.
	tlsReader := bufio.NewReader(tlsConn)
	if _, ok, err := imapCommand(tlsConn, tlsReader, "A003 CAPABILITY"); err != nil || !ok {
		result.Message = "imap capability after starttls failed"
		if err != nil {
			result.Message = fmt.Sprintf("imap capability after starttls failed: %v", err)
		}
		return result, nil
	}

	result.Latency = time.Since(startedAt)
	okMessage := fmt.Sprintf("IMAP STARTTLS ok in %s", formatLatency(result.Latency))
	finalizeMailTLSResult(&result, okMessage, item.EffectiveCertWarningDays(), verifyCertificate)
	return result, nil
}

// imapGreeting reads the server greeting and returns its status keyword. It
// accepts the legal "* OK" and "* PREAUTH" greetings and rejects look-alikes
// such as "* OKAY".
func imapGreeting(reader *bufio.Reader, result *Result) (string, error) {
	line, err := newMailLineReader(reader).ReadLine()
	if err != nil {
		result.Message = fmt.Sprintf("imap greeting failed: %v", err)
		return "", err
	}

	status, untagged := imapUntaggedStatus(line)
	if untagged && (status == "OK" || status == "PREAUTH") {
		return status, nil
	}

	result.Message = fmt.Sprintf("unexpected imap greeting %q", line)
	return "", fmt.Errorf("unexpected imap greeting")
}

// imapTaggedResponse is the reply to one IMAP command: the untagged lines that
// came with it and the final tagged status.
type imapTaggedResponse struct {
	Lines  []string
	Status string
}

func (r imapTaggedResponse) Text() string {
	return strings.Join(r.Lines, " | ")
}

// advertises reports whether the reply contains a "* CAPABILITY" line listing
// capability as a whole token (so "X-STARTTLS-Y" does not match).
func (r imapTaggedResponse) advertises(capability string) bool {
	for _, line := range r.Lines {
		status, untagged := imapUntaggedStatus(line)
		if !untagged || status != "CAPABILITY" {
			continue
		}
		fields := strings.Fields(line)
		for _, token := range fields[2:] {
			token = strings.Trim(token, "()")
			if strings.EqualFold(token, capability) {
				return true
			}
		}
	}
	return false
}

// imapCommand writes one tagged command and reads its reply.
func imapCommand(conn net.Conn, reader *bufio.Reader, command string) (imapTaggedResponse, bool, error) {
	tag, _, _ := strings.Cut(command, " ")

	if err := writeCRLF(conn, command); err != nil {
		return imapTaggedResponse{}, false, err
	}
	reply, err := readIMAPTaggedResponse(reader, tag)
	if err != nil {
		return reply, false, err
	}
	return reply, reply.Status == "OK", nil
}

// imapUntaggedStatus returns the status keyword of an untagged response
// ("* OK", "* PREAUTH", "* CAPABILITY", ...) and whether the line is one.
func imapUntaggedStatus(line string) (string, bool) {
	if len(line) < 2 || line[0] != '*' || line[1] != ' ' {
		return "", false
	}
	fields := strings.Fields(line[2:])
	if len(fields) == 0 {
		return "", true
	}
	return strings.ToUpper(fields[0]), true
}

// readIMAPTaggedResponse reads lines until the tagged status line of tag.
func readIMAPTaggedResponse(reader *bufio.Reader, tag string) (imapTaggedResponse, error) {
	lines := newMailLineReader(reader)
	response := imapTaggedResponse{}

	for {
		line, err := lines.ReadLine()
		if err != nil {
			return response, err
		}
		response.Lines = append(response.Lines, line)

		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], tag) {
			continue
		}
		response.Status = strings.ToUpper(fields[1])
		return response, nil
	}
}
