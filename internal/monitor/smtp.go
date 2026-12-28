package monitor

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// smtpEHLOIdentity is the EHLO argument sent by the checker; servers only need
// a syntactically valid domain.
const smtpEHLOIdentity = "goup.local"

type SMTPChecker struct{}

func (c SMTPChecker) Check(ctx context.Context, item Monitor) (result Result) {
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

func (c SMTPChecker) checkSingle(ctx context.Context, item Monitor, securityMode TLSMode, family TCPAddressFamily, verifyCertificate bool, deadline time.Time) (Result, error) {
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
func (c SMTPChecker) checkDualStack(parentCtx, ctx context.Context, item Monitor, securityMode TLSMode, verifyCertificate bool, deadline time.Time) Result {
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

	return aggregateMailDualStackResult(item.ID, checkedAt, startedAt, "SMTP", v4Attempt, v6Attempt)
}

func (c SMTPChecker) checkFamily(parentCtx, ctx context.Context, item Monitor, securityMode TLSMode, family TCPAddressFamily, verifyCertificate bool, deadline time.Time) mailAttempt {
	result, dialErr := c.checkSingle(ctx, item, securityMode, family, verifyCertificate, deadline)
	return newMailAttempt(parentCtx, ctx, family, result, dialErr)
}

func (c SMTPChecker) checkPlain(ctx context.Context, item Monitor, family TCPAddressFamily, deadline time.Time) (result Result, retErr error) {
	startedAt := time.Now()
	result = Result{MonitorID: item.ID, CheckedAt: startedAt.UTC(), Status: StatusDown}
	defer func() { result.Latency = time.Since(startedAt) }()

	dialTarget, host, err := normalizeMailTarget(item.Target)
	if err != nil {
		result.Message = fmt.Sprintf("invalid smtp target: %v", err)
		return result, nil
	}
	network, networkErr := mailDialNetwork(host, family)
	if networkErr != nil {
		result.Message = fmt.Sprintf("invalid smtp target: %v", networkErr)
		return result, nil
	}

	conn, stop, err := mailDialConn(ctx, deadline, network, dialTarget)
	if err != nil {
		result.Message = fmt.Sprintf("smtp connect failed: %v", err)
		return result, err
	}
	defer conn.Close()
	defer stop()

	reader := bufio.NewReader(conn)
	if err := smtpBanner(reader, &result); err != nil {
		return result, nil
	}
	if _, err := smtpEHLO(conn, reader, &result); err != nil {
		return result, nil
	}

	result.Latency = time.Since(startedAt)
	result.Status = StatusUp
	result.Message = fmt.Sprintf("SMTP plaintext ok in %s", formatLatency(result.Latency))
	return result, nil
}

func (c SMTPChecker) checkTLS(ctx context.Context, item Monitor, family TCPAddressFamily, verifyCertificate bool, deadline time.Time) (result Result, retErr error) {
	startedAt := time.Now()
	result = Result{MonitorID: item.ID, CheckedAt: startedAt.UTC(), Status: StatusDown}
	defer func() { result.Latency = time.Since(startedAt) }()

	dialTarget, host, err := normalizeMailTarget(item.Target)
	if err != nil {
		result.Message = fmt.Sprintf("invalid smtp target: %v", err)
		return result, nil
	}
	network, networkErr := mailDialNetwork(host, family)
	if networkErr != nil {
		result.Message = fmt.Sprintf("invalid smtp target: %v", networkErr)
		return result, nil
	}

	conn, stop, err := mailDialConn(ctx, deadline, network, dialTarget)
	if err != nil {
		result.Message = fmt.Sprintf("smtp tls connect failed: %v", err)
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
		result.Message = fmt.Sprintf("smtp tls handshake failed: %v", err)
		return result, err
	}
	// Capture the certificate before the protocol assertions: a server that
	// completes the handshake but fails its banner or EHLO still reports its
	// certificate expiry, and a failed family must not hide the earliest one.
	applyTLSMetadata(&result, tlsConn.ConnectionState())
	markMailCertificateVerification(&result, verifyCertificate)

	reader := bufio.NewReader(tlsConn)
	if err := smtpBanner(reader, &result); err != nil {
		return result, nil
	}
	if _, err := smtpEHLO(tlsConn, reader, &result); err != nil {
		return result, nil
	}

	result.Latency = time.Since(startedAt)
	okMessage := fmt.Sprintf("SMTP TLS ok in %s", formatLatency(result.Latency))
	finalizeMailTLSResult(&result, okMessage, item.EffectiveCertWarningDays(), verifyCertificate)
	return result, nil
}

func (c SMTPChecker) checkSTARTTLS(ctx context.Context, item Monitor, family TCPAddressFamily, verifyCertificate bool, deadline time.Time) (result Result, retErr error) {
	startedAt := time.Now()
	result = Result{MonitorID: item.ID, CheckedAt: startedAt.UTC(), Status: StatusDown}
	defer func() { result.Latency = time.Since(startedAt) }()

	dialTarget, host, err := normalizeMailTarget(item.Target)
	if err != nil {
		result.Message = fmt.Sprintf("invalid smtp target: %v", err)
		return result, nil
	}
	network, networkErr := mailDialNetwork(host, family)
	if networkErr != nil {
		result.Message = fmt.Sprintf("invalid smtp target: %v", networkErr)
		return result, nil
	}

	conn, stop, err := mailDialConn(ctx, deadline, network, dialTarget)
	if err != nil {
		result.Message = fmt.Sprintf("smtp connect failed: %v", err)
		return result, err
	}
	defer conn.Close()
	defer stop()

	reader := bufio.NewReader(conn)
	if err := smtpBanner(reader, &result); err != nil {
		return result, nil
	}
	ehloReply, err := smtpEHLO(conn, reader, &result)
	if err != nil {
		return result, nil
	}
	if !ehloReply.Capability("STARTTLS") {
		result.Message = "smtp server does not advertise STARTTLS"
		return result, nil
	}

	if err := writeCRLF(conn, "STARTTLS"); err != nil {
		result.Message = fmt.Sprintf("smtp starttls command failed: %v", err)
		return result, nil
	}
	reply, err := readSMTPResponse(reader)
	if err != nil {
		result.Message = fmt.Sprintf("smtp starttls response failed: %v", err)
		return result, nil
	}
	if reply.Code != 220 {
		result.Message = fmt.Sprintf("unexpected smtp starttls code %d: %s", reply.Code, reply.Text())
		return result, nil
	}

	tlsConn := tls.Client(conn, &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         host,
		InsecureSkipVerify: !verifyCertificate,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		result.Message = fmt.Sprintf("smtp starttls handshake failed: %v", err)
		return result, err
	}
	// The certificate is captured right after the handshake, so a failed EHLO
	// over the upgraded session still carries its expiry into the aggregation.
	applyTLSMetadata(&result, tlsConn.ConnectionState())
	markMailCertificateVerification(&result, verifyCertificate)

	// A server that completed the handshake but cannot serve EHLO over TLS is
	// not healthy, so the application check is repeated on the TLS session.
	tlsReader := bufio.NewReader(tlsConn)
	if _, err := smtpEHLO(tlsConn, tlsReader, &result); err != nil {
		result.Message = fmt.Sprintf("smtp ehlo after starttls failed: %s", result.Message)
		return result, nil
	}

	result.Latency = time.Since(startedAt)
	okMessage := fmt.Sprintf("SMTP STARTTLS ok in %s", formatLatency(result.Latency))
	finalizeMailTLSResult(&result, okMessage, item.EffectiveCertWarningDays(), verifyCertificate)
	return result, nil
}

// smtpBanner reads and validates the server greeting.
func smtpBanner(reader *bufio.Reader, result *Result) error {
	reply, err := readSMTPResponse(reader)
	if err != nil {
		result.Message = fmt.Sprintf("smtp banner failed: %v", err)
		return err
	}
	if reply.Code != 220 {
		result.Message = fmt.Sprintf("unexpected smtp banner code %d: %s", reply.Code, reply.Text())
		return fmt.Errorf("unexpected smtp banner code %d", reply.Code)
	}
	return nil
}

// smtpEHLO sends EHLO and requires a 250 reply. Every SMTP mode proves
// application-level health this way, including after a STARTTLS upgrade.
func smtpEHLO(conn net.Conn, reader *bufio.Reader, result *Result) (smtpReply, error) {
	if err := writeCRLF(conn, "EHLO "+smtpEHLOIdentity); err != nil {
		result.Message = fmt.Sprintf("smtp ehlo failed: %v", err)
		return smtpReply{}, err
	}
	reply, err := readSMTPResponse(reader)
	if err != nil {
		result.Message = fmt.Sprintf("smtp ehlo response failed: %v", err)
		return smtpReply{}, err
	}
	if reply.Code != 250 {
		result.Message = fmt.Sprintf("unexpected smtp ehlo code %d: %s", reply.Code, reply.Text())
		return reply, fmt.Errorf("unexpected smtp ehlo code %d", reply.Code)
	}
	return reply, nil
}

// smtpReply is one complete (possibly multiline) SMTP reply.
type smtpReply struct {
	Code  int
	Lines []string
}

func (r smtpReply) Text() string {
	return strings.Join(r.Lines, " | ")
}

// Capability reports whether the EHLO reply advertises keyword as an
// extension. Only the keyword position of each line is compared, so free text
// such as "X-STARTTLS-NOT-SUPPORTED" does not count.
func (r smtpReply) Capability(keyword string) bool {
	for _, line := range r.Lines {
		content, ok := smtpReplyContent(line)
		if !ok {
			continue
		}
		fields := strings.Fields(content)
		if len(fields) > 0 && strings.EqualFold(fields[0], keyword) {
			return true
		}
	}
	return false
}

// smtpReplyContent returns the text of a reply line without its code and
// separator.
func smtpReplyContent(line string) (string, bool) {
	if len(line) < 4 {
		return "", false
	}
	return strings.TrimSpace(line[4:]), true
}

// readSMTPResponse reads one complete reply. All lines of a multiline reply
// must carry the same code, and the reply is bounded in line length, line
// count and total size.
func readSMTPResponse(reader *bufio.Reader) (smtpReply, error) {
	lines := newMailLineReader(reader)
	reply := smtpReply{}

	for {
		line, err := lines.ReadLine()
		if err != nil {
			return reply, err
		}
		if len(line) < 4 {
			if hint := detectNonSMTPBanner(line); hint != "" {
				return reply, errors.New(hint)
			}
			return reply, fmt.Errorf("invalid smtp response %q", line)
		}

		code, convErr := strconv.Atoi(line[:3])
		if convErr != nil {
			if hint := detectNonSMTPBanner(line); hint != "" {
				return reply, errors.New(hint)
			}
			return reply, fmt.Errorf("invalid smtp response code %q", line)
		}
		if len(reply.Lines) == 0 {
			reply.Code = code
		}
		mismatched := len(reply.Lines) > 0 && code != reply.Code
		reply.Lines = append(reply.Lines, line)
		if mismatched {
			return reply, fmt.Errorf("inconsistent smtp reply codes %d and %d", reply.Code, code)
		}

		switch line[3] {
		case ' ':
			return reply, nil
		case '-':
			continue
		default:
			return reply, fmt.Errorf("invalid smtp continuation %q", line)
		}
	}
}

func detectNonSMTPBanner(line string) string {
	upper := strings.ToUpper(strings.TrimSpace(line))
	if strings.HasPrefix(upper, "* OK") || strings.Contains(upper, "IMAP4") {
		return fmt.Sprintf("target speaks IMAP instead of SMTP: %q (please use an IMAP monitor)", line)
	}
	return ""
}

func writeCRLF(writer io.Writer, value string) error {
	_, err := io.WriteString(writer, value+"\r\n")
	return err
}
