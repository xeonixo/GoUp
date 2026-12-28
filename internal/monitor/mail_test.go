package monitor

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// --- fake mail servers -----------------------------------------------------

// mailTestListener serves handle on every accepted connection.
type mailTestListener struct {
	listener net.Listener
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	wg       sync.WaitGroup
	stopOnce sync.Once
}

func startMailTestListener(t *testing.T, network, address string, handle func(net.Conn)) *mailTestListener {
	t.Helper()
	listener, err := net.Listen(network, address)
	if err != nil {
		t.Fatalf("listen %s %s: %v", network, address, err)
	}
	return serveMailTestListener(t, listener, handle)
}

func serveMailTestListener(t *testing.T, listener net.Listener, handle func(net.Conn)) *mailTestListener {
	t.Helper()
	server := &mailTestListener{listener: listener, conns: map[net.Conn]struct{}{}}
	server.wg.Add(1)
	go func() {
		defer server.wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			server.mu.Lock()
			server.conns[conn] = struct{}{}
			server.mu.Unlock()
			go func() {
				defer func() {
					_ = conn.Close()
					server.mu.Lock()
					delete(server.conns, conn)
					server.mu.Unlock()
				}()
				handle(conn)
			}()
		}
	}()
	t.Cleanup(server.stop)
	return server
}

func (s *mailTestListener) stop() {
	s.stopOnce.Do(func() {
		_ = s.listener.Close()
		s.mu.Lock()
		for conn := range s.conns {
			_ = conn.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
	})
}

func (s *mailTestListener) address() string {
	return s.listener.Addr().String()
}

// startMailTestDualStack serves handle on 127.0.0.1 and ::1 under the same
// port and returns a "localhost:<port>" target, which resolves to both.
func startMailTestDualStack(t *testing.T, handle func(net.Conn)) string {
	t.Helper()

	listener4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	port := listener4.Addr().(*net.TCPAddr).Port
	listener6, err := net.Listen("tcp6", net.JoinHostPort("::1", strconv.Itoa(port)))
	if err != nil {
		_ = listener4.Close()
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	serveMailTestListener(t, listener4, handle)
	serveMailTestListener(t, listener6, handle)

	hasV4, hasV6 := false, false
	if addrs, err := net.LookupIP("localhost"); err == nil {
		for _, addr := range addrs {
			if addr.To4() != nil {
				hasV4 = true
			} else {
				hasV6 = true
			}
		}
	}
	if !hasV4 || !hasV6 {
		t.Skipf("localhost does not resolve to both families (v4=%v v6=%v)", hasV4, hasV6)
	}
	return net.JoinHostPort("localhost", strconv.Itoa(port))
}

// mailTestClosedTarget returns a localhost target nobody listens on.
func mailTestClosedTarget(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	return net.JoinHostPort("localhost", strconv.Itoa(port))
}

// mailTestConn is a line based view of one fake server connection.
type mailTestConn struct {
	conn   net.Conn
	reader *bufio.Reader
}

func newMailTestConn(conn net.Conn) *mailTestConn {
	return &mailTestConn{conn: conn, reader: bufio.NewReader(conn)}
}

func (c *mailTestConn) write(text string) {
	_, _ = io.WriteString(c.conn, text)
}

func (c *mailTestConn) readLine() string {
	line, err := c.reader.ReadString('\n')
	if err != nil {
		return ""
	}
	return strings.TrimRight(line, "\r\n")
}

func (c *mailTestConn) upgradeTLS(cert tls.Certificate) (*mailTestConn, error) {
	tlsConn := tls.Server(c.conn, &tls.Config{Certificates: []tls.Certificate{cert}})
	if err := tlsConn.Handshake(); err != nil {
		return nil, err
	}
	return newMailTestConn(tlsConn), nil
}

// mailTestCertificate returns a self-signed server certificate. The checkers
// never trust it, so tests either use an insecure mode or expect certificate
// verification to fail.
func mailTestCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "goup mail test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// mailTestCertificateExpiringIn returns a self-signed localhost certificate
// that expires after d, plus its exact NotAfter, so a test can prove that a
// failed attempt still carries its certificate expiry.
func mailTestCertificateExpiringIn(t *testing.T, d time.Duration) (tls.Certificate, time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	notAfter := time.Now().Add(d).UTC().Truncate(time.Second)
	template := x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "goup mail expiry test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, notAfter
}

// mailTestExpiredCertificate returns a self-signed certificate that expired an
// hour ago, to check the messages of insecure modes.
func mailTestExpiredCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "goup expired mail test"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(-time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// mailTestSMTPOptions scripts the standard SMTP dialog of the fake server.
type mailTestSMTPOptions struct {
	implicitTLS bool
	cert        tls.Certificate
	// banner is the raw greeting; empty means a standard 220 line.
	banner string
	// ehlo is the raw reply to EHLO; empty means 250 with STARTTLS when
	// startTLS is set, otherwise 250 with HELP.
	ehlo string
	// startTLS advertises STARTTLS and upgrades the connection on the command.
	startTLS bool
	// starttlsReply is the raw reply to the STARTTLS command.
	starttlsReply string
	// postTLSEHLO is the raw reply to the EHLO after the upgrade.
	postTLSEHLO string
	// bannerDelay delays the greeting, to test that latency covers it.
	bannerDelay time.Duration
}

func serveMailTestSMTP(conn net.Conn, opts mailTestSMTPOptions) {
	c := newMailTestConn(conn)
	if opts.implicitTLS {
		upgraded, err := c.upgradeTLS(opts.cert)
		if err != nil {
			return
		}
		c = upgraded
	}
	if opts.bannerDelay > 0 {
		time.Sleep(opts.bannerDelay)
	}
	banner := opts.banner
	if banner == "" {
		banner = "220 fake.goup.test ESMTP ready\r\n"
	}
	c.write(banner)
	if c.readLine() == "" {
		return
	}

	ehlo := opts.ehlo
	if ehlo == "" {
		if opts.startTLS {
			ehlo = "250-fake.goup.test\r\n250-STARTTLS\r\n250 HELP\r\n"
		} else {
			ehlo = "250-fake.goup.test\r\n250 HELP\r\n"
		}
	}
	c.write(ehlo)
	if !opts.startTLS {
		return
	}

	if c.readLine() == "" {
		return
	}
	reply := opts.starttlsReply
	if reply == "" {
		reply = "220 ready to start TLS\r\n"
	}
	c.write(reply)
	upgraded, err := c.upgradeTLS(opts.cert)
	if err != nil {
		return
	}

	if upgraded.readLine() == "" {
		return
	}
	post := opts.postTLSEHLO
	if post == "" {
		post = "250-fake.goup.test\r\n250 HELP\r\n"
	}
	upgraded.write(post)
}

// mailTestIMAPOptions scripts the standard IMAP dialog of the fake server.
type mailTestIMAPOptions struct {
	implicitTLS bool
	cert        tls.Certificate
	// greeting is the raw server greeting.
	greeting string
	// capability is the raw reply to CAPABILITY; empty advertises STARTTLS
	// when startTLS is set.
	capability string
	// startTLS upgrades the connection on A002 STARTTLS.
	startTLS bool
	// starttlsReply overrides the raw reply to STARTTLS.
	starttlsReply string
	// postTLSCapability is the raw CAPABILITY reply after the upgrade.
	postTLSCapability string
}

func serveMailTestIMAP(conn net.Conn, opts mailTestIMAPOptions) {
	c := newMailTestConn(conn)
	if opts.implicitTLS {
		upgraded, err := c.upgradeTLS(opts.cert)
		if err != nil {
			return
		}
		c = upgraded
	}
	greeting := opts.greeting
	if greeting == "" {
		greeting = "* OK fake.goup.test IMAP4rev1 ready\r\n"
	}
	c.write(greeting)

	capability := opts.capability
	if capability == "" {
		if opts.startTLS {
			capability = "* CAPABILITY IMAP4rev1 STARTTLS\r\n"
		} else {
			capability = "* CAPABILITY IMAP4rev1\r\n"
		}
	}

	for {
		command := c.readLine()
		if command == "" {
			return
		}
		tag, rest, _ := strings.Cut(command, " ")
		switch strings.ToUpper(strings.TrimSpace(rest)) {
		case "CAPABILITY":
			c.write(capability)
			c.write(tag + " OK CAPABILITY completed\r\n")
		case "STARTTLS":
			if !opts.startTLS {
				c.write(tag + " NO STARTTLS disabled\r\n")
				continue
			}
			reply := opts.starttlsReply
			if reply == "" {
				reply = tag + " OK begin TLS\r\n"
			}
			c.write(reply)
			upgraded, err := c.upgradeTLS(opts.cert)
			if err != nil {
				return
			}
			c = upgraded
			capability = opts.postTLSCapability
			if capability == "" {
				capability = "* CAPABILITY IMAP4rev1\r\n"
			}
		default:
			c.write(tag + " BAD unknown command\r\n")
		}
	}
}

// --- SMTP check tests ------------------------------------------------------

func TestSMTPPlainRequiresEHLO(t *testing.T) {
	server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		c := newMailTestConn(conn)
		c.write("220 fake.goup.test ESMTP ready\r\n")
		c.readLine()
		c.write("550 EHLO not allowed here\r\n")
	})

	result := SMTPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: server.address(), TLSMode: TLSModeNone, Timeout: 2 * time.Second,
	})
	if result.Status != StatusDown {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
	}
	if !strings.Contains(result.Message, "ehlo") {
		t.Fatalf("message = %q, want an EHLO failure", result.Message)
	}
}

func TestSMTPPlainRejectsNonBannerCode(t *testing.T) {
	server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		newMailTestConn(conn).write("554 go away\r\n")
	})

	result := SMTPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: server.address(), TLSMode: TLSModeNone, Timeout: 2 * time.Second,
	})
	if result.Status != StatusDown {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
	}
	if !strings.Contains(result.Message, "554") {
		t.Fatalf("message = %q, want the banner code", result.Message)
	}
}

func TestSMTPRejectsInconsistentMultilineCodes(t *testing.T) {
	server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		newMailTestConn(conn).write("220-hello\r\n554 rejected\r\n")
	})

	result := SMTPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: server.address(), TLSMode: TLSModeNone, Timeout: 2 * time.Second,
	})
	if result.Status != StatusDown {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
	}
	if !strings.Contains(result.Message, "inconsistent") {
		t.Fatalf("message = %q, want an inconsistent-code error", result.Message)
	}
}

func TestSMTPMultilineMismatchKeepsLineOnce(t *testing.T) {
	reply, err := readSMTPResponse(bufio.NewReader(strings.NewReader("220-hello\r\n554 rejected\r\n")))
	if err == nil {
		t.Fatal("readSMTPResponse() = nil error for inconsistent codes")
	}
	count := 0
	for _, line := range reply.Lines {
		if strings.Contains(line, "554 rejected") {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("offending line appears %d times in %q, want once", count, reply.Lines)
	}
}

func TestSMTPRejectsMalformedReply(t *testing.T) {
	server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		newMailTestConn(conn).write("HELLO THERE\r\n")
	})

	result := SMTPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: server.address(), TLSMode: TLSModeNone, Timeout: 2 * time.Second,
	})
	if result.Status != StatusDown {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
	}
	if !strings.Contains(result.Message, "invalid smtp response") {
		t.Fatalf("message = %q, want an invalid-response error", result.Message)
	}
}

func TestSMTPReplyLimits(t *testing.T) {
	t.Run("line length", func(t *testing.T) {
		server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
			newMailTestConn(conn).write("220 " + strings.Repeat("x", 16<<10) + "\r\n")
		})
		result := SMTPChecker{}.Check(context.Background(), Monitor{
			ID: 1, Target: server.address(), TLSMode: TLSModeNone, Timeout: 5 * time.Second,
		})
		if result.Status != StatusDown {
			t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
		}
		if !strings.Contains(result.Message, "exceeds") {
			t.Fatalf("message = %q, want a size-limit error", result.Message)
		}
	})

	t.Run("line count", func(t *testing.T) {
		server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
			c := newMailTestConn(conn)
			for i := 0; i < mailMaxResponseLines+10; i++ {
				c.write("220-still going\r\n")
			}
		})
		result := SMTPChecker{}.Check(context.Background(), Monitor{
			ID: 1, Target: server.address(), TLSMode: TLSModeNone, Timeout: 5 * time.Second,
		})
		if result.Status != StatusDown {
			t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
		}
		if !strings.Contains(result.Message, "lines") {
			t.Fatalf("message = %q, want a line-count error", result.Message)
		}
	})
}

func TestSMTPTLSInsecureReportsUnverifiedCertificate(t *testing.T) {
	cert := mailTestCertificate(t)
	server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		serveMailTestSMTP(conn, mailTestSMTPOptions{implicitTLS: true, cert: cert})
	})

	result := SMTPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: server.address(), TLSMode: TLSModeTLSInsecure, Timeout: 2 * time.Second,
	})
	if result.Status != StatusUp {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusUp, result.Message)
	}
	if !strings.Contains(result.Message, "SMTP TLS ok") {
		t.Fatalf("message = %q, want a TLS success message", result.Message)
	}
	if !strings.Contains(result.Message, "certificate not verified") {
		t.Fatalf("message = %q, want the unverified-certificate marker", result.Message)
	}
	if result.TLSValid == nil || *result.TLSValid {
		t.Fatalf("TLSValid = %v, want false when verification is skipped", result.TLSValid)
	}
}

func TestSMTPTLSRejectsUntrustedCertificate(t *testing.T) {
	cert := mailTestCertificate(t)
	server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		serveMailTestSMTP(conn, mailTestSMTPOptions{implicitTLS: true, cert: cert})
	})

	result := SMTPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: server.address(), TLSMode: TLSModeTLS, Timeout: 2 * time.Second,
	})
	if result.Status != StatusDown {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
	}
	if !strings.Contains(result.Message, "handshake failed") {
		t.Fatalf("message = %q, want a handshake failure", result.Message)
	}
}

// An expired certificate in an insecure mode is down, and the message still
// says that nothing was verified.
func TestSMTPTLSInsecureExpiredCertificateKeepsMarker(t *testing.T) {
	cert := mailTestExpiredCertificate(t)
	server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		serveMailTestSMTP(conn, mailTestSMTPOptions{implicitTLS: true, cert: cert})
	})

	result := SMTPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: server.address(), TLSMode: TLSModeTLSInsecure, Timeout: 2 * time.Second,
	})
	if result.Status != StatusDown || !strings.Contains(result.Message, "certificate expired") {
		t.Fatalf("result = %s %q, want an expired certificate", result.Status, result.Message)
	}
	if !strings.Contains(result.Message, "certificate not verified") {
		t.Fatalf("message = %q, want the unverified-certificate marker", result.Message)
	}
}

func TestSMTPSTARTTLSUpgrade(t *testing.T) {
	cert := mailTestCertificate(t)
	server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		serveMailTestSMTP(conn, mailTestSMTPOptions{startTLS: true, cert: cert})
	})

	result := SMTPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: server.address(), TLSMode: TLSModeSTARTTLSInsecure, Timeout: 2 * time.Second,
	})
	if result.Status != StatusUp {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusUp, result.Message)
	}
	if !strings.Contains(result.Message, "SMTP STARTTLS ok") {
		t.Fatalf("message = %q, want a STARTTLS success message", result.Message)
	}
	if !strings.Contains(result.Message, "certificate not verified") {
		t.Fatalf("message = %q, want the unverified-certificate marker", result.Message)
	}
}

func TestSMTPSTARTTLSNotAdvertised(t *testing.T) {
	server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		c := newMailTestConn(conn)
		c.write("220 fake.goup.test ESMTP ready\r\n")
		c.readLine()
		// Substring lookalike, not an advertised extension.
		c.write("250-fake.goup.test\r\n250 X-STARTTLS-NOT-SUPPORTED\r\n")
	})

	result := SMTPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: server.address(), TLSMode: TLSModeSTARTTLSInsecure, Timeout: 2 * time.Second,
	})
	if result.Status != StatusDown {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
	}
	if !strings.Contains(result.Message, "does not advertise STARTTLS") {
		t.Fatalf("message = %q, want a missing-capability error", result.Message)
	}
}

func TestSMTPSTARTTLSRequiresEHLOAfterUpgrade(t *testing.T) {
	cert := mailTestCertificate(t)
	server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		serveMailTestSMTP(conn, mailTestSMTPOptions{
			startTLS:    true,
			cert:        cert,
			postTLSEHLO: "500 not now\r\n",
		})
	})

	result := SMTPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: server.address(), TLSMode: TLSModeSTARTTLSInsecure, Timeout: 2 * time.Second,
	})
	if result.Status != StatusDown {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
	}
	if !strings.Contains(result.Message, "after starttls") {
		t.Fatalf("message = %q, want a post-STARTTLS EHLO failure", result.Message)
	}
}

func TestSMTPInvalidTLSModeFailsClosed(t *testing.T) {
	for _, mode := range []TLSMode{"garbage", "tls_dual", "starttls_typo"} {
		t.Run(string(mode), func(t *testing.T) {
			result := SMTPChecker{}.Check(context.Background(), Monitor{
				ID: 1, Target: "127.0.0.1:25", TLSMode: mode, Timeout: time.Second,
			})
			if result.Status != StatusDown {
				t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
			}
			want := fmt.Sprintf("invalid mail tls mode: %q", string(mode))
			if !strings.Contains(result.Message, want) {
				t.Fatalf("message = %q, want %q", result.Message, want)
			}
		})
	}
}

func TestSMTPLatencyIncludesProtocolTime(t *testing.T) {
	cert := mailTestCertificate(t)
	server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		serveMailTestSMTP(conn, mailTestSMTPOptions{implicitTLS: true, cert: cert, bannerDelay: 120 * time.Millisecond})
	})

	result := SMTPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: server.address(), TLSMode: TLSModeTLSInsecure, Timeout: 3 * time.Second,
	})
	if result.Status != StatusUp {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusUp, result.Message)
	}
	if result.Latency < 100*time.Millisecond {
		t.Fatalf("latency = %s, want the delayed banner included", result.Latency)
	}
}

func TestSMTPZeroTimeoutUsesDefault(t *testing.T) {
	server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		serveMailTestSMTP(conn, mailTestSMTPOptions{})
	})

	result := SMTPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: server.address(), TLSMode: TLSModeNone,
	})
	if result.Status != StatusUp {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusUp, result.Message)
	}
}

func TestSMTPCancellationAbortsCheck(t *testing.T) {
	server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		// Never greet: the check only ends through its context.
		_, _ = io.Copy(io.Discard, conn)
	})

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	defer cancel()

	started := time.Now()
	result := SMTPChecker{}.Check(ctx, Monitor{
		ID: 1, Target: server.address(), TLSMode: TLSModeNone, Timeout: 5 * time.Second,
	})
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("check took %s after cancellation, want it to stop promptly", elapsed)
	}
	if result.Status != StatusDown {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
	}
}

func TestSMTPDualStackHonoursOneDeadline(t *testing.T) {
	target := startMailTestDualStack(t, func(conn net.Conn) {
		// Accept but never greet: both families stall until the deadline.
		_, _ = io.Copy(io.Discard, conn)
	})

	started := time.Now()
	result := SMTPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: target, TLSMode: TLSModeNone, Timeout: 300 * time.Millisecond,
	})
	elapsed := time.Since(started)
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("check took %s, want about one timeout (300ms)", elapsed)
	}
	if result.Status != StatusDown {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
	}
	if !strings.Contains(result.Message, "dual stack failed") || strings.Contains(result.Message, "n/a") {
		t.Fatalf("two resolved families that time out must fail, not be neutral: %q", result.Message)
	}
}

// --- IMAP check tests ------------------------------------------------------

func TestIMAPPlainGreeting(t *testing.T) {
	for _, greeting := range []string{
		"* OK fake.goup.test IMAP4rev1 ready\r\n",
		"* PREAUTH fake.goup.test IMAP4rev1 ready\r\n",
	} {
		t.Run(strings.TrimSpace(greeting), func(t *testing.T) {
			server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
				newMailTestConn(conn).write(greeting)
			})
			result := IMAPChecker{}.Check(context.Background(), Monitor{
				ID: 1, Target: server.address(), TLSMode: TLSModeNone, Timeout: 2 * time.Second,
			})
			if result.Status != StatusUp {
				t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusUp, result.Message)
			}
		})
	}
}

func TestIMAPRejectsGreetingLookalike(t *testing.T) {
	server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		newMailTestConn(conn).write("* OKAY fake.goup.test IMAP4rev1 ready\r\n")
	})

	result := IMAPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: server.address(), TLSMode: TLSModeNone, Timeout: 2 * time.Second,
	})
	if result.Status != StatusDown {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
	}
	if !strings.Contains(result.Message, "unexpected imap greeting") {
		t.Fatalf("message = %q, want a greeting error", result.Message)
	}
}

func TestIMAPTLSInsecureReportsUnverifiedCertificate(t *testing.T) {
	cert := mailTestCertificate(t)
	server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		serveMailTestIMAP(conn, mailTestIMAPOptions{implicitTLS: true, cert: cert})
	})

	result := IMAPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: server.address(), TLSMode: TLSModeTLSInsecure, Timeout: 2 * time.Second,
	})
	if result.Status != StatusUp {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusUp, result.Message)
	}
	if !strings.Contains(result.Message, "IMAP TLS ok") || !strings.Contains(result.Message, "certificate not verified") {
		t.Fatalf("message = %q, want a TLS success message with the unverified marker", result.Message)
	}
	if result.TLSValid == nil || *result.TLSValid {
		t.Fatalf("TLSValid = %v, want false when verification is skipped", result.TLSValid)
	}
}

func TestIMAPTLSInsecureExpiredCertificateKeepsMarker(t *testing.T) {
	cert := mailTestExpiredCertificate(t)
	server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		serveMailTestIMAP(conn, mailTestIMAPOptions{implicitTLS: true, cert: cert})
	})

	result := IMAPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: server.address(), TLSMode: TLSModeTLSInsecure, Timeout: 2 * time.Second,
	})
	if result.Status != StatusDown || !strings.Contains(result.Message, "certificate expired") {
		t.Fatalf("result = %s %q, want an expired certificate", result.Status, result.Message)
	}
	if !strings.Contains(result.Message, "certificate not verified") {
		t.Fatalf("message = %q, want the unverified-certificate marker", result.Message)
	}
}

func TestIMAPSTARTTLSUpgrade(t *testing.T) {
	cert := mailTestCertificate(t)
	server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		serveMailTestIMAP(conn, mailTestIMAPOptions{startTLS: true, cert: cert})
	})

	result := IMAPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: server.address(), TLSMode: TLSModeSTARTTLSInsecure, Timeout: 2 * time.Second,
	})
	if result.Status != StatusUp {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusUp, result.Message)
	}
	if !strings.Contains(result.Message, "IMAP STARTTLS ok") {
		t.Fatalf("message = %q, want a STARTTLS success message", result.Message)
	}
}

func TestIMAPSTARTTLSRejectsPreAuthGreeting(t *testing.T) {
	server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		serveMailTestIMAP(conn, mailTestIMAPOptions{
			greeting: "* PREAUTH fake.goup.test IMAP4rev1 ready\r\n",
			startTLS: true,
			cert:     mailTestCertificate(t),
		})
	})

	result := IMAPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: server.address(), TLSMode: TLSModeSTARTTLSInsecure, Timeout: 2 * time.Second,
	})
	if result.Status != StatusDown {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
	}
	if !strings.Contains(result.Message, "PREAUTH") {
		t.Fatalf("message = %q, want a clear PREAUTH explanation", result.Message)
	}
}

func TestIMAPSTARTTLSCapabilityParsing(t *testing.T) {
	tests := []struct {
		name       string
		greeting   string
		capability string
		wantStatus Status
	}{
		{
			name:       "capability only in greeting does not count",
			greeting:   "* OK [CAPABILITY IMAP4rev1 STARTTLS] fake.goup.test ready\r\n",
			capability: "* CAPABILITY IMAP4rev1\r\n",
			wantStatus: StatusDown,
		},
		{
			name:       "token lookalike does not count",
			greeting:   "* OK fake.goup.test ready\r\n",
			capability: "* CAPABILITY IMAP4rev1 X-STARTTLS-FOO\r\n",
			wantStatus: StatusDown,
		},
		{
			name:       "mixed case capability is accepted",
			greeting:   "* OK fake.goup.test ready\r\n",
			capability: "* CAPABILITY IMAP4rev1 starttls AUTH=PLAIN\r\n",
			wantStatus: StatusUp,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert := mailTestCertificate(t)
			server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
				serveMailTestIMAP(conn, mailTestIMAPOptions{
					greeting:   tt.greeting,
					capability: tt.capability,
					startTLS:   true,
					cert:       cert,
				})
			})
			result := IMAPChecker{}.Check(context.Background(), Monitor{
				ID: 1, Target: server.address(), TLSMode: TLSModeSTARTTLSInsecure, Timeout: 2 * time.Second,
			})
			if result.Status != tt.wantStatus {
				t.Fatalf("status = %q, want %q; message=%q", result.Status, tt.wantStatus, result.Message)
			}
			if tt.wantStatus == StatusDown && !strings.Contains(result.Message, "does not advertise STARTTLS") {
				t.Fatalf("message = %q, want a missing-capability error", result.Message)
			}
		})
	}
}

func TestIMAPSTARTTLSRejected(t *testing.T) {
	server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		serveMailTestIMAP(conn, mailTestIMAPOptions{
			startTLS:      true,
			starttlsReply: "A002 NO STARTTLS is disabled\r\n",
		})
	})

	result := IMAPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: server.address(), TLSMode: TLSModeSTARTTLSInsecure, Timeout: 2 * time.Second,
	})
	if result.Status != StatusDown {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
	}
	if !strings.Contains(result.Message, "starttls rejected") {
		t.Fatalf("message = %q, want a STARTTLS rejection", result.Message)
	}
}

func TestIMAPUntaggedResponseLimit(t *testing.T) {
	server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
		c := newMailTestConn(conn)
		c.write("* OK fake.goup.test IMAP4rev1 ready\r\n")
		c.readLine()
		for i := 0; i < mailMaxResponseLines+10; i++ {
			c.write("* OK still working\r\n")
		}
	})

	result := IMAPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: server.address(), TLSMode: TLSModeSTARTTLSInsecure, Timeout: 5 * time.Second,
	})
	if result.Status != StatusDown {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
	}
	if !strings.Contains(result.Message, "lines") {
		t.Fatalf("message = %q, want a line-count error", result.Message)
	}
}

func TestIMAPInvalidTLSModeFailsClosed(t *testing.T) {
	result := IMAPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: "127.0.0.1:143", TLSMode: TLSMode("garbage"), Timeout: time.Second,
	})
	if result.Status != StatusDown {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
	}
	if !strings.Contains(result.Message, `invalid mail tls mode: "garbage"`) {
		t.Fatalf("message = %q, want a fail-closed mode error", result.Message)
	}
}

func TestIMAPDualStackHonoursOneDeadline(t *testing.T) {
	target := startMailTestDualStack(t, func(conn net.Conn) {
		_, _ = io.Copy(io.Discard, conn)
	})

	started := time.Now()
	result := IMAPChecker{}.Check(context.Background(), Monitor{
		ID: 1, Target: target, TLSMode: TLSModeTLSInsecure, Timeout: 300 * time.Millisecond,
	})
	elapsed := time.Since(started)
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("check took %s, want about one timeout (300ms)", elapsed)
	}
	if result.Status != StatusDown {
		t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
	}
	if !strings.Contains(result.Message, "dual stack failed") || strings.Contains(result.Message, "n/a") {
		t.Fatalf("two resolved families that time out must fail, not be neutral: %q", result.Message)
	}
}

// --- mode, target and aggregation unit tests ------------------------------

func TestParseMailTLSModeTable(t *testing.T) {
	tests := []struct {
		input      TLSMode
		wantMode   TLSMode
		wantVerify bool
		wantFamily TCPAddressFamily
	}{
		{input: "", wantMode: TLSModeTLS, wantVerify: true, wantFamily: TCPAddressFamilyDual},
		{input: "none", wantMode: TLSModeNone, wantVerify: false, wantFamily: TCPAddressFamilyDual},
		{input: "tls", wantMode: TLSModeTLS, wantVerify: true, wantFamily: TCPAddressFamilyDual},
		{input: "starttls", wantMode: TLSModeSTARTTLS, wantVerify: true, wantFamily: TCPAddressFamilyDual},
		{input: "tls_insecure", wantMode: TLSModeTLS, wantVerify: false, wantFamily: TCPAddressFamilyDual},
		{input: "starttls_insecure", wantMode: TLSModeSTARTTLS, wantVerify: false, wantFamily: TCPAddressFamilyDual},
		{input: "tls_insecure_ipv6", wantMode: TLSModeTLS, wantVerify: false, wantFamily: TCPAddressFamilyIPv6},
		{input: "starttls_ipv4", wantMode: TLSModeSTARTTLS, wantVerify: true, wantFamily: TCPAddressFamilyIPv4},
		{input: " TLS_IPv4 ", wantMode: TLSModeTLS, wantVerify: true, wantFamily: TCPAddressFamilyIPv4},
		{input: "garbage", wantMode: TLSMode("garbage"), wantVerify: false, wantFamily: TCPAddressFamilyDual},
	}
	for _, tt := range tests {
		t.Run(string(tt.input), func(t *testing.T) {
			mode, verify, family := ParseMailTLSMode(tt.input)
			if mode != tt.wantMode || verify != tt.wantVerify || family != tt.wantFamily {
				t.Fatalf("ParseMailTLSMode(%q) = (%q, %v, %q), want (%q, %v, %q)",
					tt.input, mode, verify, family, tt.wantMode, tt.wantVerify, tt.wantFamily)
			}
		})
	}
}

func TestIsValidMailTLSModeWhitelist(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{"", true},
		{"none", true},
		{"tls", true},
		{"starttls", true},
		{"tls_insecure", true},
		{"starttls_insecure", true},
		{"tls_ipv4", true},
		{"starttls_insecure_ipv6", true},
		{"TLS", true},
		{"garbage", false},
		{"tls_dual", false},
		{"starttls_typo", false},
		{"tls_insecure_ipv7", false},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			if got := IsValidMailTLSMode(TLSMode(tt.input)); got != tt.want {
				t.Fatalf("IsValidMailTLSMode(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestNormalizeMailTargetHost(t *testing.T) {
	tests := []struct {
		target   string
		wantHost string
		wantDial string
	}{
		{target: "mail.example.com:993", wantHost: "mail.example.com", wantDial: "mail.example.com:993"},
		{target: " mail.example.com.:993 ", wantHost: "mail.example.com", wantDial: "mail.example.com:993"},
		{target: "[::1]:993", wantHost: "::1", wantDial: "[::1]:993"},
		{target: "[fe80::1%en0]:993", wantHost: "fe80::1%en0", wantDial: "[fe80::1%en0]:993"},
	}
	for _, tt := range tests {
		t.Run(tt.target, func(t *testing.T) {
			dialTarget, host, err := normalizeMailTarget(tt.target)
			if err != nil {
				t.Fatalf("normalizeMailTarget(%q): %v", tt.target, err)
			}
			if host != tt.wantHost || dialTarget != tt.wantDial {
				t.Fatalf("normalizeMailTarget(%q) = (%q, %q), want (%q, %q)", tt.target, dialTarget, host, tt.wantDial, tt.wantHost)
			}
		})
	}

	if _, _, err := normalizeMailTarget("missing-port"); err == nil {
		t.Fatal("normalizeMailTarget(\"missing-port\") = nil error, want failure")
	}
}

func TestMailDialNetwork(t *testing.T) {
	tests := []struct {
		host    string
		family  TCPAddressFamily
		want    string
		wantErr bool
	}{
		{host: "mail.example.com", family: TCPAddressFamilyDual, want: "tcp"},
		{host: "mail.example.com", family: TCPAddressFamilyIPv4, want: "tcp4"},
		{host: "mail.example.com", family: TCPAddressFamilyIPv6, want: "tcp6"},
		{host: "127.0.0.1", family: TCPAddressFamilyDual, want: "tcp4"},
		{host: "127.0.0.1", family: TCPAddressFamilyIPv4, want: "tcp4"},
		{host: "127.0.0.1", family: TCPAddressFamilyIPv6, wantErr: true},
		{host: "::1", family: TCPAddressFamilyDual, want: "tcp6"},
		{host: "fe80::1%en0", family: TCPAddressFamilyDual, want: "tcp6"},
		{host: "::1", family: TCPAddressFamilyIPv4, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.host+"/"+string(tt.family), func(t *testing.T) {
			network, err := mailDialNetwork(tt.host, tt.family)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("mailDialNetwork(%q, %q) = %q, want error", tt.host, tt.family, network)
				}
				return
			}
			if err != nil {
				t.Fatalf("mailDialNetwork(%q, %q): %v", tt.host, tt.family, err)
			}
			if network != tt.want {
				t.Fatalf("mailDialNetwork(%q, %q) = %q, want %q", tt.host, tt.family, network, tt.want)
			}
		})
	}
}

func TestMailCheckDeadlineClampsContext(t *testing.T) {
	startedAt := time.Now()
	if deadline := mailCheckDeadline(context.Background(), startedAt, time.Hour); time.Until(deadline) > time.Hour+time.Second {
		t.Fatalf("deadline = %s, want about one hour", time.Until(deadline))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if deadline := mailCheckDeadline(ctx, startedAt, time.Hour); time.Until(deadline) > 300*time.Millisecond {
		t.Fatalf("deadline = %s, want the context deadline", time.Until(deadline))
	}

	if deadline := mailCheckDeadline(context.Background(), startedAt, 0); time.Until(deadline) > mailDefaultTimeout+time.Second {
		t.Fatalf("deadline = %s, want the 10s default", time.Until(deadline))
	}
}

// The deadline is derived from the start of the check, not from the moment a
// family attempt happens to run.
func TestMailCheckDeadlineUsesCheckStart(t *testing.T) {
	startedAt := time.Now().Add(-2 * time.Second)
	deadline := mailCheckDeadline(context.Background(), startedAt, 3*time.Second)
	if want := startedAt.Add(3 * time.Second); !deadline.Equal(want) {
		t.Fatalf("deadline = %s, want the check start plus the timeout (%s)", deadline, want)
	}
	if remaining := time.Until(deadline); remaining > 1100*time.Millisecond {
		t.Fatalf("remaining budget = %s, want the rest of the check budget", remaining)
	}
}

func TestMailFamilyUnavailable(t *testing.T) {
	notFound := &net.OpError{
		Op:  "dial",
		Net: "tcp6",
		Err: &net.DNSError{Err: "no such host", Name: "mail.example.com", IsNotFound: true},
	}
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "no record for family", err: notFound, want: true},
		{name: "resolver family filter", err: &net.AddrError{Err: "no suitable address found", Addr: "mail.example.com"}, want: true},
		{name: "wrapped resolver family filter", err: &net.OpError{Op: "dial", Net: "tcp6", Err: &net.AddrError{Err: "no suitable address found"}}, want: true},
		{name: "unknown network", err: net.UnknownNetworkError("ip9"), want: true},
		{name: "unsupported family", err: &net.OpError{Op: "dial", Net: "tcp6", Err: syscall.EAFNOSUPPORT}, want: true},
		{name: "protocol unsupported", err: fmt.Errorf("dial: %w", syscall.EPROTONOSUPPORT), want: true},
		{name: "connection refused", err: &net.OpError{Op: "dial", Net: "tcp4", Err: syscall.ECONNREFUSED}, want: false},
		{name: "servfail", err: &net.DNSError{Err: "server misbehaving", Name: "mail.example.com"}, want: false},
		{name: "dns timeout", err: &net.DNSError{Err: "timeout", IsTimeout: true, IsNotFound: true}, want: false},
		{name: "nil", err: nil, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := mailFamilyUnavailable(tt.err); got != tt.want {
				t.Fatalf("mailFamilyUnavailable(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

func TestMailLineReaderLimits(t *testing.T) {
	t.Run("line length", func(t *testing.T) {
		reader := newMailLineReader(bufio.NewReader(strings.NewReader("220 " + strings.Repeat("x", mailMaxLineBytes+1) + "\r\n")))
		if _, err := reader.ReadLine(); err == nil {
			t.Fatal("ReadLine() = nil error for an oversized line")
		}
	})

	t.Run("line count", func(t *testing.T) {
		reader := newMailLineReader(bufio.NewReader(strings.NewReader(strings.Repeat("220-ok\r\n", mailMaxResponseLines+1))))
		for i := 0; i < mailMaxResponseLines; i++ {
			if _, err := reader.ReadLine(); err != nil {
				t.Fatalf("line %d: %v", i, err)
			}
		}
		if _, err := reader.ReadLine(); err == nil {
			t.Fatal("ReadLine() = nil error beyond the line limit")
		}
	})

	t.Run("total size", func(t *testing.T) {
		// Many short lines exceed the total byte budget before the line count.
		payload := strings.Repeat("220-"+strings.Repeat("y", 2000)+"\r\n", 40)
		reader := newMailLineReader(bufio.NewReader(strings.NewReader(payload)))
		var err error
		for i := 0; i < 40 && len(payload) > 0; i++ {
			if _, err = reader.ReadLine(); err != nil {
				break
			}
		}
		if err == nil {
			t.Fatal("ReadLine() = nil error beyond the size limit")
		}
	})
}

func TestAggregateMailDualStackTreatsMissingFamilyAsNeutral(t *testing.T) {
	now := time.Now()
	v4Up := mailAttempt{family: TCPAddressFamilyIPv4, result: Result{Status: StatusUp, Latency: 5 * time.Millisecond}}
	v6Missing := newMailAttempt(context.Background(), context.Background(), TCPAddressFamilyIPv6, Result{Status: StatusDown},
		&net.OpError{Op: "dial", Net: "tcp6", Err: &net.DNSError{Err: "no such host", IsNotFound: true}})

	if !v6Missing.neutral {
		t.Fatalf("missing IPv6 family was not classified neutral")
	}

	t.Run("one family up, one missing", func(t *testing.T) {
		result := aggregateMailDualStackResult(1, now, now, "SMTP", v4Up, v6Missing)
		if result.Status != StatusUp {
			t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusUp, result.Message)
		}
		if !strings.Contains(result.Message, "IPv6 n/a") {
			t.Fatalf("message = %q, want the missing family noted", result.Message)
		}
	})

	t.Run("one family up, one failed", func(t *testing.T) {
		v6Refused := mailAttempt{family: TCPAddressFamilyIPv6, result: Result{Status: StatusDown, Message: "connection refused"}}
		result := aggregateMailDualStackResult(1, now, now, "SMTP", v4Up, v6Refused)
		if result.Status != StatusDegraded {
			t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDegraded, result.Message)
		}
	})

	t.Run("no family up, both missing", func(t *testing.T) {
		result := aggregateMailDualStackResult(1, now, now, "SMTP", v6Missing, v6Missing)
		if result.Status != StatusDown {
			t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusDown, result.Message)
		}
		if !strings.Contains(result.Message, "n/a") {
			t.Fatalf("message = %q, want the missing families noted", result.Message)
		}
	})

	t.Run("both up", func(t *testing.T) {
		v6Up := mailAttempt{family: TCPAddressFamilyIPv6, result: Result{Status: StatusUp, Latency: 7 * time.Millisecond}}
		result := aggregateMailDualStackResult(1, now, now, "IMAP", v4Up, v6Up)
		if result.Status != StatusUp {
			t.Fatalf("status = %q, want %q; message=%q", result.Status, StatusUp, result.Message)
		}
		if !strings.Contains(result.Message, "IP dual stack ok") && !strings.Contains(result.Message, "IMAP dual stack ok") {
			t.Fatalf("message = %q, want a dual stack success message", result.Message)
		}
	})
}

func TestNewMailAttemptTreatsExpiredContextAsNeutral(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	attempt := newMailAttempt(ctx, ctx, TCPAddressFamilyIPv6, Result{Status: StatusDown, Message: "timeout"}, context.DeadlineExceeded)
	if !attempt.neutral {
		t.Fatalf("attempt cut short by the context was not neutral: %+v", attempt)
	}
	if !strings.Contains(mailAttemptLabel("IPv6", attempt), "n/a") {
		t.Fatalf("label = %q, want an n/a marker", mailAttemptLabel("IPv6", attempt))
	}
}

func TestAdoptMailAttemptMetadataPrefersExpiringCertificate(t *testing.T) {
	days30, days2 := 30, 2
	v4 := mailAttempt{family: TCPAddressFamilyIPv4, result: Result{Status: StatusUp, TLSDaysRemaining: &days30}}
	v6 := mailAttempt{family: TCPAddressFamilyIPv6, result: Result{Status: StatusUp, TLSDaysRemaining: &days2}}

	result := Result{}
	adoptMailAttemptMetadata(&result, v4, v6)
	if result.TLSDaysRemaining == nil || *result.TLSDaysRemaining != days2 {
		t.Fatalf("adopted days = %v, want the earliest expiry (%d)", result.TLSDaysRemaining, days2)
	}
}

// The metadata describes the earliest expiry of the whole check, comparing the
// actual timestamps, and it survives a failed attempt and an all-down result.
func TestAggregateMailDualStackKeepsEarliestCertificate(t *testing.T) {
	now := time.Now()
	later := now.Add(30 * 24 * time.Hour).UTC()
	earlier := now.Add(-time.Hour).UTC()
	daysLater, daysEarlier := 30, -1
	// Same floored day count for two certificates less than a day apart must
	// still resolve to the earlier timestamp.
	nearlyEqual := later.Add(-time.Minute)
	daysNearlyEqual := daysLater

	v4Up := mailAttempt{family: TCPAddressFamilyIPv4, result: Result{
		Status: StatusUp, TLSNotAfter: &nearlyEqual, TLSDaysRemaining: &daysNearlyEqual,
	}}
	v6Failed := mailAttempt{family: TCPAddressFamilyIPv6, result: Result{
		Status: StatusDown, TLSNotAfter: &earlier, TLSDaysRemaining: &daysEarlier,
	}}
	result := aggregateMailDualStackResult(1, now, now, "SMTP", v4Up, v6Failed)
	if result.Status != StatusDegraded {
		t.Fatalf("status = %q, want %q", result.Status, StatusDegraded)
	}
	if result.TLSNotAfter == nil || !result.TLSNotAfter.Equal(earlier) {
		t.Fatalf("aggregate TLS metadata = %v, want the earliest expiry of the failed attempt", result.TLSNotAfter)
	}
	if result.TLSDaysRemaining == nil || *result.TLSDaysRemaining != daysEarlier {
		t.Fatalf("aggregate days = %v, want %d", result.TLSDaysRemaining, daysEarlier)
	}

	bothDown := aggregateMailDualStackResult(1, now, now, "IMAP", v6Failed, v6Failed)
	if bothDown.Status != StatusDown {
		t.Fatalf("status = %q, want %q", bothDown.Status, StatusDown)
	}
	if bothDown.TLSNotAfter == nil || !bothDown.TLSNotAfter.Equal(earlier) {
		t.Fatalf("both-down result dropped the certificate metadata: %#v", bothDown)
	}
}

func TestAggregateMailDualStackComparesActualExpiry(t *testing.T) {
	now := time.Now()
	first := now.Add(48 * time.Hour).UTC()
	second := first.Add(-time.Minute) // same floored day, earlier expiry
	days := 2
	v4 := mailAttempt{family: TCPAddressFamilyIPv4, result: Result{Status: StatusUp, TLSNotAfter: &first, TLSDaysRemaining: &days}}
	v6 := mailAttempt{family: TCPAddressFamilyIPv6, result: Result{Status: StatusUp, TLSNotAfter: &second, TLSDaysRemaining: &days}}

	result := aggregateMailDualStackResult(1, now, now, "SMTP", v4, v6)
	if result.TLSNotAfter == nil || !result.TLSNotAfter.Equal(second) {
		t.Fatalf("aggregate TLS metadata = %v, want the earlier timestamp %s", result.TLSNotAfter, second)
	}
}

// A failed protocol assertion after a completed handshake must still carry the
// certificate expiry: direct TLS banner, EHLO after STARTTLS and IMAP greeting.
func TestMailFailedAssertionsKeepCertificateExpiry(t *testing.T) {
	cert, notAfter := mailTestCertificateExpiringIn(t, 20*24*time.Hour)

	t.Run("smtp direct tls banner", func(t *testing.T) {
		server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
			serveMailTestSMTP(conn, mailTestSMTPOptions{implicitTLS: true, cert: cert, banner: "554 go away\r\n"})
		})
		result := SMTPChecker{}.Check(context.Background(), Monitor{
			ID: 1, Target: server.address(), TLSMode: TLSModeTLSInsecure, Timeout: 2 * time.Second,
		})
		assertMailFailureKeepsExpiry(t, result, notAfter, "unexpected smtp banner code 554")
	})

	t.Run("smtp ehlo after starttls", func(t *testing.T) {
		server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
			serveMailTestSMTP(conn, mailTestSMTPOptions{
				cert:        cert,
				startTLS:    true,
				postTLSEHLO: "554 no ehlo for you\r\n",
			})
		})
		result := SMTPChecker{}.Check(context.Background(), Monitor{
			ID: 1, Target: server.address(), TLSMode: TLSModeSTARTTLSInsecure, Timeout: 2 * time.Second,
		})
		assertMailFailureKeepsExpiry(t, result, notAfter, "ehlo after starttls failed")
	})

	t.Run("imap greeting", func(t *testing.T) {
		server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
			serveMailTestIMAP(conn, mailTestIMAPOptions{implicitTLS: true, cert: cert, greeting: "* BAD go away\r\n"})
		})
		result := IMAPChecker{}.Check(context.Background(), Monitor{
			ID: 1, Target: server.address(), TLSMode: TLSModeTLSInsecure, Timeout: 2 * time.Second,
		})
		assertMailFailureKeepsExpiry(t, result, notAfter, "unexpected imap greeting")
	})

	t.Run("imap capability after starttls", func(t *testing.T) {
		server := startMailTestListener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
			serveMailTestIMAP(conn, mailTestIMAPOptions{
				cert:              cert,
				startTLS:          true,
				postTLSCapability: "* CAPABILITY IMAP4rev1\r\nA003 NO capability refused\r\n",
			})
		})
		result := IMAPChecker{}.Check(context.Background(), Monitor{
			ID: 1, Target: server.address(), TLSMode: TLSModeSTARTTLSInsecure, Timeout: 2 * time.Second,
		})
		assertMailFailureKeepsExpiry(t, result, notAfter, "capability after starttls failed")
	})
}

func assertMailFailureKeepsExpiry(t *testing.T, result Result, want time.Time, wantMessage string) {
	t.Helper()
	if result.Status != StatusDown || !strings.Contains(result.Message, wantMessage) {
		t.Fatalf("result = %s %q, want down containing %q", result.Status, result.Message, wantMessage)
	}
	if result.TLSNotAfter == nil || !result.TLSNotAfter.Equal(want) {
		t.Fatalf("TLSNotAfter = %v, want the handshake certificate expiry %s", result.TLSNotAfter, want)
	}
}
