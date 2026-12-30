package monitor

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// whoisTestServer is a minimal WHOIS (TCP/43) server for tests.
type whoisTestServer struct {
	listener net.Listener
	mu       sync.Mutex
	queries  []string
}

func newWhoisTestServer(t *testing.T, handler func(query string, call int) string) *whoisTestServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	server := &whoisTestServer{listener: listener}
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				reader := bufio.NewReader(conn)
				line, _ := reader.ReadString('\n')
				query := strings.TrimSpace(line)
				server.mu.Lock()
				server.queries = append(server.queries, query)
				call := len(server.queries)
				server.mu.Unlock()
				if handler != nil {
					_, _ = io.WriteString(conn, handler(query, call))
				}
			}(conn)
		}
	}()
	return server
}

func (s *whoisTestServer) address() string { return s.listener.Addr().String() }

func (s *whoisTestServer) recordedQueries() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.queries...)
}

func newStallingWhoisServer(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan struct{})
	var closeOnce sync.Once
	t.Cleanup(func() {
		closeOnce.Do(func() { close(done) })
		_ = listener.Close()
	})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buffer := make([]byte, 64)
				_, _ = conn.Read(buffer)
				select {
				case <-done:
				case <-time.After(10 * time.Second):
				}
			}(conn)
		}
	}()
	return listener.Addr().String()
}

func stubWhoisDialAddress(t *testing.T, address string) {
	t.Helper()
	previous := whoisDialAddress
	whoisDialAddress = func(string) string { return address }
	t.Cleanup(func() { whoisDialAddress = previous })
}

func stubWhoisReferralFetcher(t *testing.T, fn func(context.Context, string, time.Time) (string, error)) {
	t.Helper()
	previous := whoisReferralFetcher
	whoisReferralFetcher = fn
	t.Cleanup(func() { whoisReferralFetcher = previous })
}

func resetWhoisReferralCache() {
	whoisReferralMu.Lock()
	whoisReferralCache = make(map[string]whoisReferral)
	whoisReferralInflight = make(map[string]*whoisReferralCall)
	whoisReferralMu.Unlock()
}

// prepareWhoisCheck wires the fake WHOIS topology: the TLD referral points at
// 127.0.0.1 and all dials go to the given test server.
func prepareWhoisCheck(t *testing.T, serverAddress string) {
	t.Helper()
	resetWhoisReferralCache()
	t.Cleanup(resetWhoisReferralCache)
	stubWhoisDialAddress(t, serverAddress)
	stubWhoisReferralFetcher(t, func(context.Context, string, time.Time) (string, error) {
		return "127.0.0.1", nil
	})
}

func TestQueryWhoisSuccess(t *testing.T) {
	server := newWhoisTestServer(t, func(string, int) string {
		return "Domain Name: example.com\r\nRegistry Expiry Date: 2027-01-15T00:00:00Z\r\n"
	})
	stubWhoisDialAddress(t, server.address())

	response, err := queryWhois(context.Background(), "127.0.0.1", "example.com", time.Now().Add(2*time.Second))
	if err != nil {
		t.Fatalf("queryWhois: %v", err)
	}
	if !strings.Contains(response, "Registry Expiry Date: 2027-01-15T00:00:00Z") {
		t.Fatalf("unexpected response %q", response)
	}
	queries := server.recordedQueries()
	if len(queries) != 1 || queries[0] != "example.com" {
		t.Fatalf("unexpected query %v", queries)
	}
}

func TestQueryWhoisEmptyReplyIsError(t *testing.T) {
	server := newWhoisTestServer(t, func(string, int) string { return "" })
	stubWhoisDialAddress(t, server.address())

	_, err := queryWhois(context.Background(), "127.0.0.1", "example.com", time.Now().Add(2*time.Second))
	if err == nil {
		t.Fatal("an empty WHOIS reply must be an error")
	}
	if !strings.Contains(err.Error(), "empty WHOIS reply") {
		t.Fatalf("unexpected error %v", err)
	}
}

func TestQueryWhoisResponseSizeLimit(t *testing.T) {
	server := newWhoisTestServer(t, func(string, int) string {
		return strings.Repeat("a\n", whoisMaxResponseBytes)
	})
	stubWhoisDialAddress(t, server.address())

	_, err := queryWhois(context.Background(), "127.0.0.1", "example.com", time.Now().Add(5*time.Second))
	if err == nil {
		t.Fatal("an oversized WHOIS reply must be an error")
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("unexpected error %v", err)
	}
}

func TestQueryWhoisOversizedLineIsError(t *testing.T) {
	server := newWhoisTestServer(t, func(string, int) string {
		return strings.Repeat("a", whoisMaxResponseBytes+64)
	})
	stubWhoisDialAddress(t, server.address())

	_, err := queryWhois(context.Background(), "127.0.0.1", "example.com", time.Now().Add(5*time.Second))
	if err == nil {
		t.Fatal("a scanner error must be surfaced, not treated as a complete reply")
	}
	if !strings.Contains(err.Error(), "read from") {
		t.Fatalf("unexpected error %v", err)
	}
}

func TestQueryWhoisHonorsDeadline(t *testing.T) {
	address := newStallingWhoisServer(t)
	stubWhoisDialAddress(t, address)

	started := time.Now()
	_, err := queryWhois(context.Background(), "127.0.0.1", "example.com", time.Now().Add(200*time.Millisecond))
	if err == nil {
		t.Fatal("a stalled server must produce a deadline error")
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("queryWhois ignored the deadline: %v", elapsed)
	}
}

func TestQueryWhoisHonorsContextCancellation(t *testing.T) {
	address := newStallingWhoisServer(t)
	stubWhoisDialAddress(t, address)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	started := time.Now()
	_, err := queryWhois(ctx, "127.0.0.1", "example.com", time.Now().Add(10*time.Second))
	if err == nil {
		t.Fatal("a canceled context must abort the read")
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("queryWhois ignored the context: %v", elapsed)
	}
}

func TestQueryWhoisExpiredDeadline(t *testing.T) {
	_, err := queryWhois(context.Background(), "127.0.0.1", "example.com", time.Now().Add(-time.Second))
	if err == nil || !strings.Contains(err.Error(), "deadline exceeded") {
		t.Fatalf("unexpected error %v", err)
	}
}

func TestParseWhoisReferral(t *testing.T) {
	tests := []struct {
		name     string
		response string
		want     string
	}{
		{
			name:     "iana whois line",
			response: "domain:       com\nwhois:        whois.verisign-grs.com\nstatus:       ACTIVE\n",
			want:     "whois.verisign-grs.com",
		},
		{
			name:     "refer with port",
			response: "refer: whois.nic.example:43\n",
			want:     "whois.nic.example",
		},
		{
			name:     "referral server with scheme and path",
			response: "ReferralServer: whois://whois.example.net:43/path\n",
			want:     "whois.example.net",
		},
		{
			name:     "registrar whois server upper case",
			response: "Registrar WHOIS Server: whois://Whois.Registrar.TLD\n",
			want:     "whois.registrar.tld",
		},
		{
			name:     "trailing comment is cut",
			response: "whois: whois.denic.de (the DENIC whois)\n",
			want:     "whois.denic.de",
		},
		{
			name:     "ip literal referral",
			response: "refer: 10.0.0.5\n",
			want:     "10.0.0.5",
		},
		{
			name:     "help page mention is not a referral",
			response: "For help, contact whois: whois.example.net\n",
			want:     "",
		},
		{
			name:     "domain value is not a referral",
			response: "Domain: whois: whois.example.net\n",
			want:     "",
		},
		{
			name:     "indented referral field",
			response: "  whois: whois.example.org\n",
			want:     "whois.example.org",
		},
		{
			name:     "no referral",
			response: "Domain Name: example.com\nRegistrar: Example\n",
			want:     "",
		},
		{
			name:     "garbage referral",
			response: "whois: not a host\n",
			want:     "",
		},
		{
			name:     "crlf lines",
			response: "whois: whois.example.org\r\n",
			want:     "whois.example.org",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseWhoisReferral(tc.response); got != tc.want {
				t.Fatalf("parseWhoisReferral = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseWhoisExpiry(t *testing.T) {
	tests := []struct {
		name     string
		response string
		want     time.Time
		wantErr  bool
	}{
		{
			name:     "registry expiry date iso",
			response: "Domain Name: example.com\nRegistry Expiry Date: 2027-01-15T00:00:00Z\n",
			want:     time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC),
		},
		{
			name:     "plain expiry date uses value capture",
			response: "Expiry date: 2027-01-15\n",
			want:     time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC),
		},
		{
			name:     "plain expiration date uses value capture",
			response: "Expiration Date: 2027-01-15\n",
			want:     time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC),
		},
		{
			name:     "registry expiry date uses value capture",
			response: "Registry Expiry Date: 2027-01-15\n",
			want:     time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC),
		},
		{
			name:     "registry expiration date uses value capture",
			response: "Registry Expiration Date: 2027-01-15\n",
			want:     time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC),
		},
		{
			name:     "expiry date with space and note",
			response: "Expiry date: 2027-01-15 (some note)\n",
			want:     time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC),
		},
		{
			name:     "last valid expiry field wins",
			response: "Expiry date: 2027-01-15\nExpiration Time: not-a-date\nRegistry Expiry Date: 2028-02-20\n",
			want:     time.Date(2028, 2, 20, 0, 0, 0, 0, time.UTC),
		},
		{
			name:     "nominet style",
			response: "Expiry date: 15-Jan-2027\n",
			want:     time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC),
		},
		{
			name:     "expiration time space separated",
			response: "Expiration Time: 2026-01-02 15:04:05\n",
			want:     time.Date(2026, 1, 2, 15, 4, 5, 0, time.UTC),
		},
		{
			name:     "record expires on with trailing dot",
			response: "Record expires on 02-Jan-2027.\n",
			want:     time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC),
		},
		{
			name:     "bracketed expires on",
			response: "Domain: example\n[Expires on] 2027-03-04\n",
			want:     time.Date(2027, 3, 4, 0, 0, 0, 0, time.UTC),
		},
		{
			name:     "paid-till",
			response: "paid-till: 2027-05-06\n",
			want:     time.Date(2027, 5, 6, 0, 0, 0, 0, time.UTC),
		},
		{
			name:     "expires with numeric offset without colon",
			response: "expires: 2027-06-07 08:09:10+0000\n",
			want:     time.Date(2027, 6, 7, 8, 9, 10, 0, time.UTC),
		},
		{
			name:     "slash date",
			response: "Renewal date: 2027/07/08\n",
			want:     time.Date(2027, 7, 8, 0, 0, 0, 0, time.UTC),
		},
		{
			name:     "month name with time",
			response: "Expiry Date: Jan 9, 2027 10:11:12\n",
			want:     time.Date(2027, 1, 9, 10, 11, 12, 0, time.UTC),
		},
		{
			name:     "dot separated",
			response: "Expiry date: 2027.11.12\n",
			want:     time.Date(2027, 11, 12, 0, 0, 0, 0, time.UTC),
		},
		{
			name:     "finland dot padded expiry with time",
			response: "domain.............: example.fi\nexpires............: 4.7.2027 10:15:55\n",
			want:     time.Date(2027, 7, 4, 10, 15, 55, 0, time.UTC),
		},
		{
			name:     "finland dot padded expiry date only",
			response: "domain.............: example.fi\nexpires............: 4.7.2027\n",
			want:     time.Date(2027, 7, 4, 0, 0, 0, 0, time.UTC),
		},
		{
			name:     "numeric offset is converted to utc",
			response: "expires: 2027-01-13T14:15:16+0200\n",
			want:     time.Date(2027, 1, 13, 12, 15, 16, 0, time.UTC),
		},
		{
			name:     "rfc1123z",
			response: "Expiry date: Mon, 02 Jan 2027 15:04:05 +0100\n",
			want:     time.Date(2027, 1, 2, 14, 4, 5, 0, time.UTC),
		},
		{
			name:     "brazil compact expiry date",
			response: "expires: 20300518\n",
			want:     time.Date(2030, 5, 18, 0, 0, 0, 0, time.UTC),
		},
		{
			name:     "italy expire date",
			response: "Expire Date: 2030-04-21\n",
			want:     time.Date(2030, 4, 21, 0, 0, 0, 0, time.UTC),
		},
		{
			name:     "poland renewal date with dotted time",
			response: "renewal date: 2030.09.18 13:00:00\n",
			want:     time.Date(2030, 9, 18, 13, 0, 0, 0, time.UTC),
		},
		{
			name:     "compact date rejects impossible day",
			response: "expires: 20300230\n",
			wantErr:  true,
		},
		{
			name:     "compact date rejects impossible month",
			response: "expires: 20301318\n",
			wantErr:  true,
		},
		{
			name:     "compact date rejects non-date digits",
			response: "expires: 12345678\n",
			wantErr:  true,
		},
		{
			name:     "compact date rejects trailing digits",
			response: "expires: 203005180\n",
			wantErr:  true,
		},
		{
			name:     "no expiry field",
			response: "Domain Name: example.com\nRegistrar: Example\n",
			wantErr:  true,
		},
		{
			name:     "unparsable date",
			response: "Expiry date: not-a-date\n",
			wantErr:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseWhoisExpiry(tc.response)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !got.Equal(tc.want) {
				t.Fatalf("got %v, want %v", got.UTC(), tc.want)
			}
		})
	}
}

func TestNormalizeWhoisTarget(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "simple", input: "example.com", want: "example.com"},
		{name: "upper case and trailing dot", input: " Example.COM. ", want: "example.com"},
		{name: "idn to punycode", input: "münchen.de", want: "xn--mnchen-3ya.de"},
		{name: "subdomain", input: "www.example.co.uk", want: "www.example.co.uk"},
		{name: "control characters", input: "example.com\r\nhelp", wantErr: true},
		{name: "wildcard", input: "*.example.com", wantErr: true},
		{name: "ipv4 literal", input: "127.0.0.1", wantErr: true},
		{name: "single label", input: "localhost", wantErr: true},
		{name: "host port", input: "example.com:43", wantErr: true},
		{name: "empty", input: "   ", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := normalizeWhoisTarget(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestWhoisServerForTLDCachesReferral(t *testing.T) {
	resetWhoisReferralCache()
	t.Cleanup(resetWhoisReferralCache)

	calls := 0
	stubWhoisReferralFetcher(t, func(context.Context, string, time.Time) (string, error) {
		calls++
		return "whois.example.net", nil
	})

	deadline := time.Now().Add(5 * time.Second)
	first, err := whoisServerForTLD(context.Background(), "com", deadline)
	if err != nil || first != "whois.example.net" {
		t.Fatalf("first lookup = %q, %v", first, err)
	}
	second, err := whoisServerForTLD(context.Background(), "com", deadline)
	if err != nil || second != "whois.example.net" {
		t.Fatalf("second lookup = %q, %v", second, err)
	}
	if calls != 1 {
		t.Fatalf("referral must be cached, fetcher called %d times", calls)
	}

	stubWhoisReferralFetcher(t, func(context.Context, string, time.Time) (string, error) {
		return "", errors.New("iana unreachable")
	})
	if _, err := whoisServerForTLD(context.Background(), "net", deadline); err == nil {
		t.Fatal("IANA transport errors must be check errors")
	}
	if _, err := whoisServerForTLD(context.Background(), "net", deadline); err == nil {
		t.Fatal("failed lookups must not be cached as success")
	}
}

func TestWhoisServerForTLDSharesConcurrentFetch(t *testing.T) {
	resetWhoisReferralCache()
	t.Cleanup(resetWhoisReferralCache)

	firstQuery := make(chan struct{})
	releaseQuery := make(chan struct{})
	var firstQueryOnce sync.Once
	server := newWhoisTestServer(t, func(string, int) string {
		firstQueryOnce.Do(func() { close(firstQuery) })
		<-releaseQuery
		return "whois: whois.example.net\n"
	})
	stubWhoisDialAddress(t, server.address())
	stubWhoisReferralFetcher(t, func(ctx context.Context, tld string, deadline time.Time) (string, error) {
		response, err := queryWhois(ctx, "127.0.0.1", tld, deadline)
		if err != nil {
			return "", err
		}
		return parseWhoisReferral(response), nil
	})

	const lookups = 12
	start := make(chan struct{})
	type lookupResult struct {
		server string
		err    error
	}
	results := make(chan lookupResult, lookups)
	var wg sync.WaitGroup
	for i := 0; i < lookups; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			server, err := whoisServerForTLD(context.Background(), "com", time.Now().Add(5*time.Second))
			results <- lookupResult{server: server, err: err}
		}()
	}
	close(start)

	select {
	case <-firstQuery:
	case <-time.After(2 * time.Second):
		close(releaseQuery)
		wg.Wait()
		t.Fatal("fake IANA server did not receive a query")
	}
	time.Sleep(100 * time.Millisecond)
	close(releaseQuery)
	wg.Wait()
	close(results)

	for result := range results {
		if result.err != nil {
			t.Errorf("concurrent lookup: %v", result.err)
		}
		if result.server != "whois.example.net" {
			t.Errorf("concurrent lookup server = %q, want whois.example.net", result.server)
		}
	}
	if queries := server.recordedQueries(); len(queries) != 1 {
		t.Fatalf("fake IANA server received %d queries, want 1: %v", len(queries), queries)
	}
}

func TestWhoisServerForTLDCacheIsBounded(t *testing.T) {
	resetWhoisReferralCache()
	t.Cleanup(resetWhoisReferralCache)
	stubWhoisReferralFetcher(t, func(_ context.Context, tld string, _ time.Time) (string, error) {
		return "whois." + tld + ".example", nil
	})

	deadline := time.Now().Add(time.Minute)
	for i := 0; i < whoisMaxReferralEntries+10; i++ {
		tld := "t" + string(rune('a'+i%26)) + time.Duration(i).String()
		if _, err := whoisServerForTLD(context.Background(), tld, deadline); err != nil {
			t.Fatalf("lookup %d: %v", i, err)
		}
	}
	whoisReferralMu.Lock()
	size := len(whoisReferralCache)
	whoisReferralMu.Unlock()
	if size > whoisMaxReferralEntries {
		t.Fatalf("referral cache grew to %d entries (max %d)", size, whoisMaxReferralEntries)
	}
}

func TestWhoisCheckerStatuses(t *testing.T) {
	expiryResponse := func(offset time.Duration) string {
		return "Domain Name: example.com\r\nRegistry Expiry Date: " +
			time.Now().Add(offset).UTC().Format("2006-01-02T15:04:05Z07:00") + "\r\n"
	}
	fiExpiryResponse := func(offset time.Duration) string {
		return "domain.............: example.fi\r\nexpires............: " +
			time.Now().Add(offset).UTC().Format("2.1.2006 15:04:05") + "\r\n"
	}

	tests := []struct {
		name          string
		target        string
		response      string
		warningDays   int
		wantStatus    Status
		wantMessage   string
		wantDaysCheck bool
	}{
		{name: "long before expiry", response: expiryResponse(40 * 24 * time.Hour), wantStatus: StatusUp, wantMessage: "Domain expires", wantDaysCheck: true},
		{name: "finland healthy", target: "example.fi", response: fiExpiryResponse(40 * 24 * time.Hour), wantStatus: StatusUp, wantMessage: "Domain expires", wantDaysCheck: true},
		{name: "finland expired", target: "example.fi", response: fiExpiryResponse(-2 * time.Hour), wantStatus: StatusDown, wantMessage: "Domain expired on"},
		{name: "finland not found", target: "example.fi", response: "No entries found for the given query.\r\n", wantStatus: StatusDown, wantMessage: "domain not registered"},
		{name: "inside warning window", response: expiryResponse(5 * 24 * time.Hour), wantStatus: StatusDegraded, wantMessage: "Domain expires in 5 days", wantDaysCheck: true},
		{name: "custom warning window", response: expiryResponse(5 * 24 * time.Hour), warningDays: 1, wantStatus: StatusUp, wantDaysCheck: true},
		{name: "expired", response: expiryResponse(-2 * time.Hour), wantStatus: StatusDown, wantMessage: "Domain expired on"},
		{name: "no match", response: "No match for \"EXAMPLE.COM\".\r\n", wantStatus: StatusDown, wantMessage: "domain not registered"},
		{name: "rate limited", response: "Query rate limit exceeded; try again later\r\n", wantStatus: StatusDown, wantMessage: "rate limit"},
		{name: "no expiry field", response: "Domain Name: example.com\r\nRegistrar: Example\r\n", wantStatus: StatusDegraded, wantMessage: "expiry date not found"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := newWhoisTestServer(t, func(string, int) string { return tc.response })
			prepareWhoisCheck(t, server.address())

			target := tc.target
			if target == "" {
				target = "example.com"
			}
			result := WhoisChecker{}.Check(context.Background(), Monitor{
				ID:              11,
				Kind:            KindWhois,
				Target:          target,
				Timeout:         3 * time.Second,
				CertWarningDays: tc.warningDays,
			})
			if result.Status != tc.wantStatus {
				t.Fatalf("status = %s, want %s (message %q)", result.Status, tc.wantStatus, result.Message)
			}
			if !strings.Contains(result.Message, tc.wantMessage) {
				t.Fatalf("message %q does not contain %q", result.Message, tc.wantMessage)
			}
			if result.MonitorID != 11 || result.CheckedAt.IsZero() || result.Latency <= 0 {
				t.Fatalf("result fields incomplete: %+v", result)
			}
			if tc.wantDaysCheck && result.TLSDaysRemaining == nil {
				t.Fatal("days remaining must be reported for a parsed expiry")
			}
		})
	}
}

func TestWhoisCheckerExpiryDayRounding(t *testing.T) {
	// A domain expiring in 20 hours is not expired and counts as one day.
	server := newWhoisTestServer(t, func(string, int) string {
		return "Domain Name: example.com\r\nRegistry Expiry Date: " +
			time.Now().Add(20*time.Hour).UTC().Format(time.RFC3339) + "\r\n"
	})
	prepareWhoisCheck(t, server.address())

	result := WhoisChecker{}.Check(context.Background(), Monitor{
		ID:      12,
		Target:  "example.com",
		Timeout: 3 * time.Second,
	})
	if result.Status != StatusDegraded {
		t.Fatalf("status = %s, want degraded (message %q)", result.Status, result.Message)
	}
	if result.TLSDaysRemaining == nil || *result.TLSDaysRemaining != 1 {
		t.Fatalf("days remaining = %v, want 1", result.TLSDaysRemaining)
	}
	if strings.Contains(result.Message, "expired") {
		t.Fatalf("expiry in the future must not be reported as expired: %q", result.Message)
	}
}

func TestWhoisCheckerFollowsOneReferral(t *testing.T) {
	server := newWhoisTestServer(t, func(_ string, call int) string {
		if call == 1 {
			return "Domain Name: example.com\r\nRegistrar WHOIS Server: whois://127.0.0.2:43\r\n"
		}
		return "Domain Name: example.com\r\nRegistry Expiry Date: " +
			time.Now().Add(40*24*time.Hour).UTC().Format(time.RFC3339) + "\r\n"
	})
	prepareWhoisCheck(t, server.address())

	result := WhoisChecker{}.Check(context.Background(), Monitor{
		ID:      13,
		Target:  "example.com",
		Timeout: 3 * time.Second,
	})
	if result.Status != StatusUp {
		t.Fatalf("status = %s, want up (message %q)", result.Status, result.Message)
	}
	queries := server.recordedQueries()
	if len(queries) != 2 {
		t.Fatalf("expected one referral hop (2 queries), got %v", queries)
	}
}

func TestWhoisCheckerIDNUsesPunycode(t *testing.T) {
	server := newWhoisTestServer(t, func(string, int) string {
		return "Domain Name: xn--mnchen-3ya.de\r\nRegistry Expiry Date: " +
			time.Now().Add(40*24*time.Hour).UTC().Format(time.RFC3339) + "\r\n"
	})
	prepareWhoisCheck(t, server.address())

	result := WhoisChecker{}.Check(context.Background(), Monitor{
		ID:      14,
		Target:  "münchen.de",
		Timeout: 3 * time.Second,
	})
	if result.Status != StatusUp {
		t.Fatalf("status = %s, want up (message %q)", result.Status, result.Message)
	}
	queries := server.recordedQueries()
	if len(queries) == 0 || queries[0] != "xn--mnchen-3ya.de" {
		t.Fatalf("WHOIS query must use the A-label, got %v", queries)
	}
}

func TestWhoisCheckerRejectsMismatchedDomain(t *testing.T) {
	tests := []struct {
		name      string
		responses []string
	}{
		{
			name: "initial response",
			responses: []string{
				"Domain Name: other.example\nRegistry Expiry Date: 2035-01-15T00:00:00Z\n",
			},
		},
		{
			name: "referral response",
			responses: []string{
				"Domain Name: example.com\nRegistrar WHOIS Server: whois://127.0.0.2:43\n",
				"Domain Name: other.example\nRegistry Expiry Date: 2035-01-15T00:00:00Z\n",
			},
		},
		{
			name: "target as a prefix of another domain",
			responses: []string{
				"Domain Name: notexample.com\nRegistry Expiry Date: 2035-01-15T00:00:00Z\n",
			},
		},
		{
			name: "target hidden behind a longer suffix",
			responses: []string{
				"Domain Name: example.com.evil.example\nRegistry Expiry Date: 2035-01-15T00:00:00Z\n",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := newWhoisTestServer(t, func(_ string, call int) string {
				return tc.responses[call-1]
			})
			prepareWhoisCheck(t, server.address())

			result := WhoisChecker{}.Check(context.Background(), Monitor{
				ID:      140,
				Target:  "example.com",
				Timeout: 3 * time.Second,
			})
			if result.Status != StatusDown {
				t.Fatalf("status = %s, want down (message %q)", result.Status, result.Message)
			}
			if !strings.Contains(result.Message, "WHOIS response domain mismatch") {
				t.Fatalf("unexpected message %q", result.Message)
			}
			if result.TLSNotAfter != nil || result.TLSDaysRemaining != nil {
				t.Fatalf("mismatched reply supplied trusted expiry metadata: %+v", result)
			}
		})
	}
}

func TestWhoisCheckerDomainBindingAllowsOriginalIDNAndMissingField(t *testing.T) {
	tests := []struct {
		name     string
		target   string
		response string
	}{
		{
			name:     "original IDN",
			target:   "münchen.de",
			response: "Domain Name: MÜNCHEN.DE\nRegistry Expiry Date: 2035-01-15T00:00:00Z\n",
		},
		{
			name:     "no domain field",
			target:   "example.com",
			response: "Registry Expiry Date: 2035-01-15T00:00:00Z\n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := newWhoisTestServer(t, func(string, int) string { return tc.response })
			prepareWhoisCheck(t, server.address())

			result := WhoisChecker{}.Check(context.Background(), Monitor{
				Target:  tc.target,
				Timeout: 3 * time.Second,
			})
			if result.Status != StatusUp {
				t.Fatalf("status = %s, want up (message %q)", result.Status, result.Message)
			}
		})
	}
}

func TestWhoisCheckerDomainBindingReadsNextNonEmptyLine(t *testing.T) {
	tests := []struct {
		name       string
		target     string
		response   string
		wantStatus Status
	}{
		{
			name: "nominet uk", target: "example.uk", wantStatus: StatusUp,
			response: "Domain name:\r\n\r\n\tExample.UK\r\nExpiry date: 15-Jan-2035\r\n",
		},
		{
			name: "guernsey", target: "example.gg", wantStatus: StatusUp,
			response: "Domain:\n\tExample.GG\nExpiry date: 15-Jan-2035\n",
		},
		{
			name: "jersey", target: "example.je", wantStatus: StatusUp,
			response: "Domain:\n\tExample.JE\nExpiry date: 15-Jan-2035\n",
		},
		{
			name: "different domain remains mismatch", target: "example.uk", wantStatus: StatusDown,
			response: "Domain name:\n\tother.uk\nExpiry date: 15-Jan-2035\n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := newWhoisTestServer(t, func(string, int) string { return tc.response })
			prepareWhoisCheck(t, server.address())
			result := WhoisChecker{}.Check(context.Background(), Monitor{Target: tc.target, Timeout: 3 * time.Second})
			if result.Status != tc.wantStatus {
				t.Fatalf("status = %s, want %s (message %q)", result.Status, tc.wantStatus, result.Message)
			}
			if tc.wantStatus == StatusDown {
				if !strings.Contains(result.Message, "WHOIS response domain mismatch") {
					t.Fatalf("unexpected message %q", result.Message)
				}
				if result.TLSNotAfter != nil || result.TLSDaysRemaining != nil {
					t.Fatalf("mismatched reply supplied trusted expiry metadata: %+v", result)
				}
			}
		})
	}
}

func TestWhoisCheckerDENICStatuses(t *testing.T) {
	tests := []struct {
		name        string
		response    string
		wantStatus  Status
		wantMessage string
	}{
		{name: "connect", response: "Domain: example.de\nStatus: connect\n", wantStatus: StatusUp, wantMessage: "Status: connect"},
		{name: "failed", response: "Domain: example.de\nStatus: failed\n", wantStatus: StatusDown, wantMessage: "not delegated"},
		{name: "free", response: "Domain: example.de\nStatus: free\n", wantStatus: StatusDown, wantMessage: "domain not registered"},
		{name: "missing status", response: "Domain: example.de\n", wantStatus: StatusDown, wantMessage: "no Status field"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := newWhoisTestServer(t, func(string, int) string { return tc.response })
			prepareWhoisCheck(t, server.address())

			result := WhoisChecker{}.Check(context.Background(), Monitor{
				ID:      15,
				Target:  "example.de",
				Timeout: 3 * time.Second,
			})
			if result.Status != tc.wantStatus {
				t.Fatalf("status = %s, want %s (message %q)", result.Status, tc.wantStatus, result.Message)
			}
			if !strings.Contains(result.Message, tc.wantMessage) {
				t.Fatalf("message %q does not contain %q", result.Message, tc.wantMessage)
			}
		})
	}
}

func TestWhoisCheckerEmptyReplyIsDown(t *testing.T) {
	server := newWhoisTestServer(t, func(string, int) string { return "" })
	prepareWhoisCheck(t, server.address())

	result := WhoisChecker{}.Check(context.Background(), Monitor{
		ID:      16,
		Target:  "example.com",
		Timeout: 3 * time.Second,
	})
	if result.Status != StatusDown {
		t.Fatalf("status = %s, want down", result.Status)
	}
	if !strings.Contains(result.Message, "empty WHOIS reply") {
		t.Fatalf("unexpected message %q", result.Message)
	}
}

func TestWhoisCheckerInvalidTarget(t *testing.T) {
	result := WhoisChecker{}.Check(context.Background(), Monitor{
		ID:      17,
		Target:  "example.com\r\nhelp",
		Timeout: 3 * time.Second,
	})
	if result.Status != StatusDown || !strings.Contains(result.Message, "invalid WHOIS target") {
		t.Fatalf("unexpected result %+v", result)
	}
}

func TestWhoisCheckerIANAFailureIsDown(t *testing.T) {
	resetWhoisReferralCache()
	t.Cleanup(resetWhoisReferralCache)
	stubWhoisReferralFetcher(t, func(context.Context, string, time.Time) (string, error) {
		return "", errors.New("dial tcp: i/o timeout")
	})

	result := WhoisChecker{}.Check(context.Background(), Monitor{
		ID:      18,
		Target:  "example.com",
		Timeout: 3 * time.Second,
	})
	if result.Status != StatusDown {
		t.Fatalf("status = %s, want down", result.Status)
	}
	if !strings.Contains(result.Message, "WHOIS IANA referral lookup failed") {
		t.Fatalf("unexpected message %q", result.Message)
	}
}

func TestWhoisCheckerCanceledContextIsDown(t *testing.T) {
	server := newWhoisTestServer(t, func(string, int) string { return "Domain Name: example.com\r\n" })
	prepareWhoisCheck(t, server.address())

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	started := time.Now()
	result := WhoisChecker{}.Check(ctx, Monitor{
		ID:      19,
		Target:  "example.com",
		Timeout: 3 * time.Second,
	})
	if result.Status != StatusDown {
		t.Fatalf("status = %s, want down", result.Status)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("a canceled context must abort quickly, took %v", elapsed)
	}
	if result.Latency <= 0 {
		t.Fatalf("latency must be set on the canceled path, got %v", result.Latency)
	}
}

func TestWhoisResponseIndicatesRateLimit(t *testing.T) {
	if !whoisResponseIndicatesRateLimit("Query rate limit exceeded") {
		t.Fatal("rate limit reply must be detected")
	}
	if whoisResponseIndicatesRateLimit("Domain Name: example.com") {
		t.Fatal("a normal reply must not be treated as rate limiting")
	}
}

func TestCleanWhoisServer(t *testing.T) {
	tests := []struct{ input, want string }{
		{"whois.verisign-grs.com", "whois.verisign-grs.com"},
		{"whois://whois.nic.de:43/path", "whois.nic.de"},
		{"Whois.Example.ORG.", "whois.example.org"},
		{"[2001:db8::1]:43", "2001:db8::1"},
		{"not a host", ""},
		{"", ""},
	}
	for _, tc := range tests {
		if got := cleanWhoisServer(tc.input); got != tc.want {
			t.Fatalf("cleanWhoisServer(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

// TestWhoisDomainBindingIsLabelBounded pins the adversarial matching rules: a
// query for example.com must not be satisfied by a longer name that only
// contains it, while a real suffix at a label boundary and case/trailing-dot
// differences stay accepted.
func TestWhoisDomainBindingIsLabelBounded(t *testing.T) {
	tests := []struct {
		name         string
		value        string
		domain       string
		wantMismatch bool
	}{
		{"exact", "example.com", "example.com", false},
		{"exact with dot and case", "EXAMPLE.COM.", "example.com", false},
		{"surrounding whitespace", "  Example.Com  ", "example.com", false},
		{"proper suffix at label boundary", "www.example.com", "example.com", false},
		{"longer suffix is not the target", "example.com.evil.example", "example.com", true},
		{"missing separator is not the target", "notexample.com", "example.com", true},
		{"different domain", "other.example", "example.com", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			response := "Domain Name: " + tc.value + "\n"
			got := whoisResponseDomainMismatch(response, tc.domain)
			if got != tc.wantMismatch {
				t.Fatalf("mismatch(%q, %q) = %v, want %v", tc.value, tc.domain, got, tc.wantMismatch)
			}
		})
	}
}
