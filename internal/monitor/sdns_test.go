package monitor

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func TestDoHWireFormatMatchesRFC8484Example(t *testing.T) {
	query, err := buildSDNSQuery("example.com", mdns.TypeA, 0)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	got := encodeDoHParameter(wire)
	const want = "AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE"
	if got != want {
		t.Fatalf("dns parameter = %s, want %s (wire %x)", got, want, wire)
	}
	if strings.Contains(got, "=") {
		t.Fatalf("dns parameter must not use base64 padding: %s", got)
	}
}

func TestSDNSModeRoundTrip(t *testing.T) {
	cases := []struct {
		transport SDNSTransport
		method    SDNSMethod
		verify    bool
		family    TCPAddressFamily
		stored    TLSMode
	}{
		{SDNSTransportDoH, SDNSMethodPOST, true, TCPAddressFamilyDual, "doh"},
		{SDNSTransportDoH, SDNSMethodGET, true, TCPAddressFamilyIPv6, "doh_get_ipv6"},
		{SDNSTransportDoH, SDNSMethodPOST, false, TCPAddressFamilyIPv4, "doh_insecure_ipv4"},
		{SDNSTransportDoT, SDNSMethodPOST, true, TCPAddressFamilyDual, "dot"},
		{SDNSTransportDoT, SDNSMethodGET, false, TCPAddressFamilyIPv6, "dot_insecure_ipv6"},
		{SDNSTransportDoQ, SDNSMethodPOST, true, TCPAddressFamilyIPv4, "doq_ipv4"},
		{SDNSTransportDoH3, SDNSMethodGET, false, TCPAddressFamilyDual, "doh3_get_insecure"},
	}
	for _, tc := range cases {
		got := ComposeSDNSMode(tc.transport, tc.method, tc.verify, tc.family)
		if got != tc.stored {
			t.Fatalf("compose = %s, want %s", got, tc.stored)
		}
		if !IsValidSDNSMode(got) {
			t.Fatalf("%s should be valid", got)
		}
		parsed, err := ParseSDNSMode(got)
		if err != nil {
			t.Fatalf("parse %s: %v", got, err)
		}
		if parsed.Transport != tc.transport || parsed.Verify != tc.verify || parsed.Family != tc.family {
			t.Fatalf("parse %+v", parsed)
		}
		wantMethod := tc.method
		if !tc.transport.UsesHTTP() {
			wantMethod = SDNSMethodPOST
		}
		if parsed.Method != NormalizeSDNSMethod(string(wantMethod)) {
			t.Fatalf("method = %s, want %s", parsed.Method, wantMethod)
		}
	}
	for _, invalid := range []TLSMode{"", "starttls", "garbage", "doh_garbage"} {
		if IsValidSDNSMode(invalid) {
			t.Fatalf("%q must be rejected", invalid)
		}
		if _, err := ParseSDNSMode(invalid); err == nil {
			t.Fatalf("ParseSDNSMode(%q) must fail like IsValidSDNSMode", invalid)
		}
	}
	// Suffix order is not significant: a non-canonical but complete mode parses.
	if _, err := ParseSDNSMode("doh_insecure_get"); err != nil {
		t.Fatalf("doh_insecure_get should parse: %v", err)
	}
}

func TestNormalizeSDNSTargetKeepsClientID(t *testing.T) {
	got, err := NormalizeSDNSTarget("example.com|a|https://dns.example/dns-query/client-id?dns=old&x=1", SDNSTransportDoH)
	if err != nil {
		t.Fatal(err)
	}
	if got != "example.com|a|https://dns.example/dns-query/client-id?x=1" {
		t.Fatalf("normalized = %s", got)
	}
	// A trailing separator used to be accepted and silently trimmed; it must
	// be rejected, because a '|' can only belong to a field, never end it.
	if _, err := NormalizeSDNSTarget("example.com|a|https://dns.example/dns-query/client-id?x=1|", SDNSTransportDoH); err == nil {
		t.Fatal("a trailing pipe must be rejected")
	}
	plain, err := NormalizeSDNSTarget("example.com|mixed|https://dns.example", SDNSTransportDoH3)
	if err != nil {
		t.Fatal(err)
	}
	if plain != "example.com|mixed|https://dns.example/dns-query" {
		t.Fatalf("default path = %s", plain)
	}
	if _, err := NormalizeSDNSTarget("example.com|a|http://dns.example/dns-query", SDNSTransportDoH); err == nil {
		t.Fatal("http endpoint should be rejected")
	}
	dot, err := NormalizeSDNSTarget("example.com|aaaa|dns.google|dns.google", SDNSTransportDoT)
	if err != nil {
		t.Fatal(err)
	}
	if dot != "example.com|aaaa|dns.google:853|dns.google" {
		t.Fatalf("dot = %s", dot)
	}
	v6, err := NormalizeSDNSTarget("example.com|a|2001:db8::53", SDNSTransportDoQ)
	if err != nil {
		t.Fatal(err)
	}
	if v6 != "example.com|a|[2001:db8::53]:853" {
		t.Fatalf("doq v6 = %s", v6)
	}
}

func TestSDNSDialNetwork(t *testing.T) {
	network, err := sdnsDialNetwork("127.0.0.1", TCPAddressFamilyDual, false)
	if err != nil || network != "tcp4" {
		t.Fatalf("v4 literal = %s %v", network, err)
	}
	if _, err := sdnsDialNetwork("127.0.0.1", TCPAddressFamilyIPv6, false); err == nil {
		t.Fatal("ipv6 family on an ipv4 address should fail")
	}
	network, err = sdnsDialNetwork("dns.example", TCPAddressFamilyIPv6, true)
	if err != nil || network != "udp6" {
		t.Fatalf("hostname ipv6 udp = %s %v", network, err)
	}
}

func TestAggregateSDNSDualStack(t *testing.T) {
	up := func(message string, records ...string) sdnsAttempt {
		return sdnsAttempt{result: Result{Status: StatusUp, Latency: 10 * time.Millisecond, Message: message}, records: records}
	}
	down := sdnsAttempt{result: Result{Status: StatusDown, Message: "connection refused"}}
	doh, _ := ParseSDNSMode("doh")
	dot, _ := ParseSDNSMode("dot")
	doq, _ := ParseSDNSMode("doq")

	both := aggregateSDNSDualStack(1, time.Now(), time.Now(), doh, up("ok", "192.0.2.1"), up("ok", "192.0.2.1"), true, true)
	if both.Status != StatusUp || !strings.Contains(both.Message, "DoH POST dual stack ok") || !strings.Contains(both.Message, "192.0.2.1") {
		t.Fatalf("both up: %+v", both)
	}
	one := aggregateSDNSDualStack(1, time.Now(), time.Now(), dot, up("ok", "192.0.2.1"), down, true, true)
	if one.Status != StatusDegraded || !strings.Contains(one.Message, "DoT dual stack degraded") {
		t.Fatalf("one up: %+v", one)
	}
	none := aggregateSDNSDualStack(1, time.Now(), time.Now(), doq, down, down, true, true)
	if none.Status != StatusDown || !strings.Contains(none.Message, "DoQ dual stack failed") {
		t.Fatalf("none up: %+v", none)
	}

	// A family without addresses is neutral: a single-family resolver is not
	// degraded, and the missing family is reported as n/a.
	v4Only := aggregateSDNSDualStack(1, time.Now(), time.Now(), doh, up("ok", "192.0.2.1"), sdnsAttempt{}, true, false)
	if v4Only.Status != StatusUp {
		t.Fatalf("v4-only resolver must be up: %+v", v4Only)
	}
	if !strings.Contains(v4Only.Message, "IPv6 n/a") {
		t.Fatalf("v4-only message should note the missing family: %s", v4Only.Message)
	}
	v6Only := aggregateSDNSDualStack(1, time.Now(), time.Now(), doh, sdnsAttempt{}, up("ok", "192.0.2.1"), false, true)
	if v6Only.Status != StatusUp || !strings.Contains(v6Only.Message, "IPv4 n/a") {
		t.Fatalf("v6-only resolver must be up with IPv4 n/a: %+v", v6Only)
	}
	// The only available family failing is a real failure.
	v4Down := aggregateSDNSDualStack(1, time.Now(), time.Now(), doh, down, sdnsAttempt{}, true, false)
	if v4Down.Status != StatusDown || !strings.Contains(v4Down.Message, "IPv6 n/a") {
		t.Fatalf("single-family failure must be down: %+v", v4Down)
	}
	// Failure metadata is kept.
	code := 503
	downWithCode := sdnsAttempt{result: Result{Status: StatusDown, Message: "HTTP 503", HTTPStatusCode: &code}}
	failed := aggregateSDNSDualStack(1, time.Now(), time.Now(), doh, downWithCode, down, true, true)
	if failed.Status != StatusDown || failed.HTTPStatusCode == nil || *failed.HTTPStatusCode != 503 {
		t.Fatalf("down result must keep the HTTP status: %+v", failed)
	}
}

func TestDoHPostAndGetAgainstLocalResolver(t *testing.T) {
	var postBody []byte
	var getParam string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dns-query/client-1" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Accept") != dnsMessageMediaType {
			http.Error(w, "missing accept", http.StatusBadRequest)
			return
		}
		var wire []byte
		switch r.Method {
		case http.MethodPost:
			if r.Header.Get("Content-Type") != dnsMessageMediaType {
				http.Error(w, "missing content type", http.StatusBadRequest)
				return
			}
			body, _ := io.ReadAll(r.Body)
			postBody = append([]byte(nil), body...)
			wire = body
		case http.MethodGet:
			getParam = r.URL.Query().Get("dns")
			decoded, err := base64.RawURLEncoding.DecodeString(getParam)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			wire = decoded
		default:
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", dnsMessageMediaType)
		_, _ = w.Write(sdnsTestReply(t, wire, "192.0.2.10"))
	}))
	defer server.Close()

	endpoint := server.URL + "/dns-query/client-1"
	post := SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 7, Kind: KindSDNS, Timeout: 3 * time.Second,
		Target:  "example.com|a|" + endpoint,
		TLSMode: "doh_insecure",
	})
	if post.Status != StatusUp {
		t.Fatalf("POST status %s: %s", post.Status, post.Message)
	}
	if !strings.Contains(post.Message, "192.0.2.10") || !strings.Contains(post.Message, "client-1") {
		t.Fatalf("POST message = %s", post.Message)
	}
	if post.HTTPStatusCode == nil || *post.HTTPStatusCode != 200 {
		t.Fatalf("POST http status = %v", post.HTTPStatusCode)
	}
	if post.TLSDaysRemaining == nil {
		t.Fatalf("POST should record the resolver certificate lifetime: %+v", post)
	}
	wantParam := "AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE"
	if encodeDoHParameter(postBody) != wantParam {
		t.Fatalf("POST body parameter = %s, want %s", encodeDoHParameter(postBody), wantParam)
	}

	get := SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 8, Kind: KindSDNS, Timeout: 3 * time.Second,
		Target:       "example.com|a|" + endpoint,
		TLSMode:      "doh_get_insecure",
		ExpectedText: "192.0.2.10",
	})
	if get.Status != StatusUp {
		t.Fatalf("GET status %s: %s", get.Status, get.Message)
	}
	if getParam != wantParam {
		t.Fatalf("GET dns parameter = %s, want %s", getParam, wantParam)
	}

	missing := SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 9, Kind: KindSDNS, Timeout: 3 * time.Second,
		Target: "example.com|a|" + endpoint, TLSMode: "doh_insecure", ExpectedText: "203.0.113.5",
	})
	if missing.Status != StatusDown || !strings.Contains(missing.Message, "203.0.113.5") {
		t.Fatalf("keyword miss = %+v", missing)
	}
}

func TestDoHRejectsRedirectAndWrongType(t *testing.T) {
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.com/elsewhere", http.StatusFound)
	}))
	defer redirect.Close()
	result := SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 1, Timeout: 3 * time.Second, TLSMode: "doh_insecure",
		Target: "example.com|a|" + redirect.URL + "/dns-query",
	})
	if result.Status != StatusDown || !strings.Contains(strings.ToLower(result.Message), "redirect") {
		t.Fatalf("redirect result = %+v", result)
	}

	html := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html></html>"))
	}))
	defer html.Close()
	result = SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 1, Timeout: 3 * time.Second, TLSMode: "doh_insecure",
		Target: "example.com|a|" + html.URL + "/dns-query",
	})
	if result.Status != StatusDown || !strings.Contains(result.Message, "content type") {
		t.Fatalf("html result = %+v", result)
	}
}

func TestDoTAgainstLocalResolver(t *testing.T) {
	cert := sdnsTestCertificate(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go serveDoT(listener)

	result := SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 3, Timeout: 3 * time.Second, TLSMode: "dot_insecure",
		Target: "example.com|a|" + listener.Addr().String(),
	})
	if result.Status != StatusUp || !strings.Contains(result.Message, "192.0.2.20") {
		t.Fatalf("DoT result = %+v", result)
	}
	if result.TLSDaysRemaining == nil {
		t.Fatal("DoT should record certificate lifetime")
	}

	mismatch := SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 3, Timeout: 3 * time.Second, TLSMode: "dot_insecure_ipv6",
		Target: "example.com|a|" + listener.Addr().String(),
	})
	if mismatch.Status != StatusDown || !strings.Contains(mismatch.Message, "IPv6") {
		t.Fatalf("family mismatch = %+v", mismatch)
	}
}

func TestSDNSDualStackOwnTimeoutAfterResolutionIsDegraded(t *testing.T) {
	listener4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener4.Addr().(*net.TCPAddr).Port
	listener6, err := net.Listen("tcp6", net.JoinHostPort("::1", strconv.Itoa(port)))
	if err != nil {
		_ = listener4.Close()
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	t.Cleanup(func() {
		_ = listener4.Close()
		_ = listener6.Close()
	})

	hasV4, hasV6 := false, false
	if addresses, lookupErr := net.LookupIP("localhost"); lookupErr == nil {
		for _, address := range addresses {
			hasV4 = hasV4 || address.To4() != nil
			hasV6 = hasV6 || address.To4() == nil
		}
	}
	if !hasV4 || !hasV6 {
		t.Skip("localhost does not resolve to both families")
	}

	cert := sdnsTestCertificate(t)
	go serveDoT(tls.NewListener(listener4, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}))
	go func() {
		for {
			conn, acceptErr := listener6.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()

	result := SDNSChecker{}.Check(context.Background(), Monitor{
		ID: 1, Timeout: 150 * time.Millisecond, TLSMode: "dot_insecure",
		Target: "example.com|a|" + net.JoinHostPort("localhost", strconv.Itoa(port)),
	})
	if result.Status != StatusDegraded || !strings.Contains(result.Message, "IPv6 down") || strings.Contains(result.Message, "IPv6 n/a") {
		t.Fatalf("resolved IPv6 resolver that stalled until the monitor timeout must fail: %s %q", result.Status, result.Message)
	}
}

func TestDoQAgainstLocalResolver(t *testing.T) {
	cert := sdnsTestCertificate(t)
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"doq"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go serveDoQ(listener)

	result := SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 4, Timeout: 3 * time.Second, TLSMode: "doq_insecure",
		Target: "example.com|txt|" + listener.Addr().String(),
	})
	if result.Status != StatusUp || !strings.Contains(result.Message, "hello-doq") {
		t.Fatalf("DoQ result = %+v", result)
	}
}

func TestDoH3AgainstLocalResolver(t *testing.T) {
	cert := sdnsTestCertificate(t)
	packet, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	server := &http3.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/dns-query/client-h3" {
				http.NotFound(w, r)
				return
			}
			var wire []byte
			if r.Method == http.MethodGet {
				decoded, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				wire = decoded
			} else {
				wire, _ = io.ReadAll(io.LimitReader(r.Body, sdnsMaxMessageBytes))
			}
			w.Header().Set("Content-Type", dnsMessageMediaType)
			_, _ = w.Write(sdnsTestReply(t, wire, "192.0.2.30"))
		}),
	}
	defer server.Close()
	defer packet.Close()
	go func() { _ = server.Serve(packet) }()

	endpoint := "https://" + packet.LocalAddr().String() + "/dns-query/client-h3"
	result := SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 5, Timeout: 3 * time.Second, TLSMode: "doh3_insecure",
		Target: "example.com|a|" + endpoint,
	})
	if result.Status != StatusUp || !strings.Contains(result.Message, "192.0.2.30") || !strings.Contains(result.Message, "client-h3") {
		t.Fatalf("DoH3 result = %+v", result)
	}
}

func TestSDNSQueryIDDoQIsZero(t *testing.T) {
	for _, qtype := range []uint16{mdns.TypeA, mdns.TypeAAAA, mdns.TypeTXT} {
		query, err := buildSDNSQuery("example.com", qtype, sdnsQueryID(SDNSTransportDoQ, qtype))
		if err != nil {
			t.Fatal(err)
		}
		wire, err := query.Pack()
		if err != nil {
			t.Fatal(err)
		}
		var unpacked mdns.Msg
		if err := unpacked.Unpack(wire); err != nil {
			t.Fatal(err)
		}
		if unpacked.Id != 0 {
			t.Fatalf("DoQ query for type %d has id %d, RFC 9250 requires 0", qtype, unpacked.Id)
		}
	}
	// DoT multiplexes on one stream and keeps distinct non-zero ids.
	if got := sdnsQueryID(SDNSTransportDoT, mdns.TypeA); got == 0 {
		t.Fatal("DoT queries must keep a non-zero id")
	}
}

func TestSDNSRejectsMismatchedQuestion(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response := new(mdns.Msg)
		response.SetQuestion("other.example.", mdns.TypeA)
		response.Response = true
		response.Answer = []mdns.RR{&mdns.A{
			Hdr: mdns.RR_Header{Name: "other.example.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
			A:   net.ParseIP("198.51.100.9"),
		}}
		w.Header().Set("Content-Type", dnsMessageMediaType)
		_, _ = w.Write(mustPack(response))
	}))
	defer server.Close()

	result := SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 11, Timeout: 3 * time.Second, TLSMode: "doh_insecure",
		Target: "example.com|a|" + server.URL + "/dns-query",
	})
	if result.Status != StatusDown || !strings.Contains(result.Message, "question") {
		t.Fatalf("a response for another name must be rejected: %+v", result)
	}
}

func TestSDNSRejectsNonResponseMessage(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, _ := io.ReadAll(io.LimitReader(r.Body, sdnsMaxMessageBytes))
		request := new(mdns.Msg)
		if err := request.Unpack(wire); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", dnsMessageMediaType)
		_, _ = w.Write(wire) // the query echoed back: QR bit is not set
	}))
	defer server.Close()

	result := SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 12, Timeout: 3 * time.Second, TLSMode: "doh_insecure",
		Target: "example.com|a|" + server.URL + "/dns-query",
	})
	if result.Status != StatusDown || !strings.Contains(result.Message, "not a response") {
		t.Fatalf("a non-response message must be rejected: %+v", result)
	}
}

func TestDoHFailureKeepsHTTPStatusCode(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", dnsMessageMediaType)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom"))
	}))
	defer server.Close()

	result := SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 13, Timeout: 3 * time.Second, TLSMode: "doh_insecure",
		Target: "example.com|a|" + server.URL + "/dns-query",
	})
	if result.Status != StatusDown {
		t.Fatalf("HTTP 500 must be down: %+v", result)
	}
	if result.HTTPStatusCode == nil || *result.HTTPStatusCode != 500 {
		t.Fatalf("HTTP status must be recorded on failure: %+v", result)
	}
}

func TestSDNSDualStackNeutralFamily(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, _ := io.ReadAll(io.LimitReader(r.Body, sdnsMaxMessageBytes))
		w.Header().Set("Content-Type", dnsMessageMediaType)
		_, _ = w.Write(sdnsTestReply(t, wire, "192.0.2.10"))
	}))
	defer server.Close()

	orig := sdnsLookupIPFn
	t.Cleanup(func() { sdnsLookupIPFn = orig })

	// v4 only: the resolver has no IPv6 address, so IPv6 is neutral (n/a).
	sdnsLookupIPFn = func(ctx context.Context, network, host string) ([]net.IP, error) {
		if network == "ip4" {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	endpoint := strings.Replace(server.URL, "127.0.0.1", "localhost", 1) + "/dns-query"
	result := SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 14, Timeout: 3 * time.Second, TLSMode: "doh_insecure",
		Target: "example.com|a|" + endpoint,
	})
	if result.Status != StatusUp {
		t.Fatalf("single-family resolver must be up: %+v", result)
	}
	if !strings.Contains(result.Message, "IPv6 n/a") || !strings.Contains(result.Message, "dual stack ok") {
		t.Fatalf("message should note the neutral family: %s", result.Message)
	}

	// Both families resolve, IPv6 has no listener: the healthy family still
	// matters, but the failed one makes the check degraded.
	sdnsLookupIPFn = func(ctx context.Context, network, host string) ([]net.IP, error) {
		if network == "ip4" {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
		return []net.IP{net.ParseIP("::1")}, nil
	}
	result = SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 15, Timeout: 3 * time.Second, TLSMode: "doh_insecure",
		Target: "example.com|a|" + endpoint,
	})
	if result.Status != StatusDegraded {
		t.Fatalf("one failed family must be degraded: %+v", result)
	}

	// No address at all: hard failure.
	sdnsLookupIPFn = func(ctx context.Context, network, host string) ([]net.IP, error) {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	result = SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 16, Timeout: 3 * time.Second, TLSMode: "doh_insecure",
		Target: "example.com|a|" + endpoint,
	})
	if result.Status != StatusDown || !strings.Contains(result.Message, "no addresses found") {
		t.Fatalf("unresolvable resolver host must be down: %+v", result)
	}
}

func TestDoTVerifiedTLSWithLocalCA(t *testing.T) {
	cert, pool := sdnsTestCA(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go serveDoT(listener)

	origRoots := sdnsRootCAs
	sdnsRootCAs = pool
	t.Cleanup(func() { sdnsRootCAs = origRoots })

	verified := SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 20, Timeout: 3 * time.Second, TLSMode: "dot",
		Target: "example.com|a|" + listener.Addr().String() + "|sdns.test",
	})
	if verified.Status != StatusUp {
		t.Fatalf("verified DoT with SNI must be up: %+v", verified)
	}
	if verified.TLSValid == nil || !*verified.TLSValid {
		t.Fatalf("a verified connection must report a valid certificate: %+v", verified)
	}

	wrongSNI := SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 21, Timeout: 3 * time.Second, TLSMode: "dot",
		Target: "example.com|a|" + listener.Addr().String() + "|wrong.test",
	})
	if wrongSNI.Status != StatusDown {
		t.Fatalf("a certificate for another name must fail: %+v", wrongSNI)
	}

	// Without SNI the IP SAN verifier is used.
	ipVerified := SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 22, Timeout: 3 * time.Second, TLSMode: "dot",
		Target: "example.com|a|" + listener.Addr().String(),
	})
	if ipVerified.Status != StatusUp {
		t.Fatalf("verified DoT with IP SAN must be up: %+v", ipVerified)
	}
	// The IP-SAN path verifies through VerifyPeerCertificate, which leaves
	// VerifiedChains empty: the result must still report a valid certificate.
	if ipVerified.TLSValid == nil || !*ipVerified.TLSValid {
		t.Fatalf("an IP-SAN verified connection must report a valid certificate: %+v", ipVerified)
	}
}

func TestDoQVerifiedTLSWithLocalCA(t *testing.T) {
	cert, pool := sdnsTestCA(t)
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"doq"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go serveDoQ(listener)

	origRoots := sdnsRootCAs
	sdnsRootCAs = pool
	t.Cleanup(func() { sdnsRootCAs = origRoots })

	result := SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 23, Timeout: 3 * time.Second, TLSMode: "doq",
		Target: "example.com|txt|" + listener.Addr().String(),
	})
	if result.Status != StatusUp || !strings.Contains(result.Message, "hello-doq") {
		t.Fatalf("verified DoQ with an IP SAN must be up: %+v", result)
	}
	if result.TLSValid == nil || !*result.TLSValid {
		t.Fatalf("a verified DoQ IP-SAN connection must report a valid certificate: %+v", result)
	}
}

func TestSDNSTargetValidationFailClosed(t *testing.T) {
	if _, err := NormalizeSDNSTarget("example.com|typo|https://dns.example/dns-query", SDNSTransportDoH); err == nil {
		t.Fatal("unknown record type must be rejected")
	}
	if _, err := normalizeSDNSEndpoint(SDNSTransportDoH, "https://dns.example/dns-query|2"); err == nil {
		t.Fatal("a pipe in the endpoint must be rejected")
	}
	if _, err := NormalizeSDNSTarget("example.com|a|https://dns.example/dns-query|bad|sni", SDNSTransportDoH); err == nil {
		t.Fatal("a pipe in the SNI must be rejected")
	}

	result := SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 24, Timeout: time.Second, TLSMode: "doh",
		Target: "example.com|typo|https://dns.example/dns-query",
	})
	if result.Status != StatusDown || !strings.Contains(result.Message, "invalid dns record type") {
		t.Fatalf("invalid record type result = %+v", result)
	}
	result = SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 25, Timeout: time.Second, TLSMode: "garbage",
		Target: "example.com|a|https://dns.example/dns-query",
	})
	if result.Status != StatusDown || !strings.Contains(result.Message, "invalid secure dns transport") {
		t.Fatalf("invalid transport result = %+v", result)
	}
}

func sdnsTestCA(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "GoUp test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(101),
		Subject:      pkix.Name{CommonName: "sdns.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"sdns.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

func serveDoT(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			raw, err := readDNSFrame(conn)
			if err != nil {
				return
			}
			_ = writeDNSFrame(conn, sdnsTestReply(nil, raw, "192.0.2.20"))
		}(conn)
	}
}

func serveDoQ(listener *quic.Listener) {
	for {
		conn, err := listener.Accept(context.Background())
		if err != nil {
			return
		}
		go func(conn *quic.Conn) {
			defer conn.CloseWithError(quic.ApplicationErrorCode(0), "done")
			stream, err := conn.AcceptStream(context.Background())
			if err != nil {
				return
			}
			raw, err := readDNSFrame(stream)
			if err != nil {
				_ = stream.Close()
				return
			}
			if err := writeDNSFrame(stream, sdnsTestReply(nil, raw, "")); err != nil {
				_ = stream.Close()
				return
			}
			_ = stream.Close()
			// Keep the connection until the client finishes reading the response.
			// Closing immediately aborts the stream with an application error.
			select {
			case <-conn.Context().Done():
			case <-time.After(2 * time.Second):
			}
		}(conn)
	}
}

func sdnsTestReply(t *testing.T, wire []byte, ipv4 string) []byte {
	request := new(mdns.Msg)
	if err := request.Unpack(wire); err != nil {
		if t != nil {
			t.Errorf("server unpack: %v", err)
		}
		return nil
	}
	response := new(mdns.Msg)
	response.SetReply(request)
	if len(request.Question) == 0 {
		return mustPack(response)
	}
	question := request.Question[0]
	header := mdns.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: mdns.ClassINET, Ttl: 60}
	switch question.Qtype {
	case mdns.TypeA:
		response.Answer = []mdns.RR{&mdns.A{Hdr: header, A: net.ParseIP(ipv4)}}
	case mdns.TypeAAAA:
		response.Answer = []mdns.RR{&mdns.AAAA{Hdr: header, AAAA: net.ParseIP("2001:db8::10")}}
	case mdns.TypeTXT:
		response.Answer = []mdns.RR{&mdns.TXT{Hdr: header, Txt: []string{"hello-doq"}}}
	default:
		response.Rcode = mdns.RcodeNameError
	}
	return mustPack(response)
}

func mustPack(msg *mdns.Msg) []byte {
	packed, err := msg.Pack()
	if err != nil {
		return nil
	}
	return packed
}

func sdnsTestCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "sdns.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"sdns.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestSDNSRejectsPipeTargets covers the raw-target check that must run before
// the target is split: an endpoint-embedded pipe used to become the SNI.
func TestSDNSRejectsPipeTargets(t *testing.T) {
	rejected := []struct {
		name   string
		target string
	}{
		{"pipe in endpoint query", "example.com|a|https://dns.example/dns-query?a=1|2"},
		{"trailing pipe", "example.com|a|https://dns.example/dns-query|"},
		{"pipe in sni", "example.com|a|https://dns.example/dns-query|bad|sni"},
		{"pipe in query name", "exa|mple.com|a|https://dns.example/dns-query"},
		{"pipe in endpoint becomes sni", "example.com|a|https://dns.example/dns-query?id=abc|dns.example"},
		{"pipe in endpoint with matching sni", "example.com|a|https://dns.example/dns-query|dns.example"},
	}
	for _, tt := range rejected {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NormalizeSDNSTarget(tt.target, SDNSTransportDoH); err == nil {
				t.Fatalf("NormalizeSDNSTarget(%q) must be rejected", tt.target)
			}
		})
	}

	result := SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 40, Timeout: time.Second, TLSMode: "doh",
		Target: "example.com|a|https://dns.example/dns-query?a=1|2",
	})
	if result.Status != StatusDown || !strings.Contains(result.Message, "TLS server name") {
		t.Fatalf("pip target must be down with a pipe/SNI message: %+v", result)
	}

	// The canonical three-field form still normalizes.
	if _, err := NormalizeSDNSTarget("example.com|a|https://dns.example/dns-query", SDNSTransportDoH); err != nil {
		t.Fatalf("canonical target must stay valid: %v", err)
	}

	// An IP endpoint may still name its certificate: the SNI is required there.
	if _, err := NormalizeSDNSTarget("example.com|a|https://1.1.1.1/dns-query|cloudflare-dns.com", SDNSTransportDoH); err != nil {
		t.Fatalf("an IP endpoint with an SNI must stay valid: %v", err)
	}
	if _, err := NormalizeSDNSTarget("example.com|a|1.1.1.1:853|cloudflare-dns.com", SDNSTransportDoT); err != nil {
		t.Fatalf("a DoT IP endpoint with an SNI must stay valid: %v", err)
	}
}

// TestSDNSExpectedIPNumericMatching pins the numeric comparison: an expected
// address must not match a longer address that merely starts with it.
func TestSDNSExpectedIPNumericMatching(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, _ := io.ReadAll(io.LimitReader(r.Body, sdnsMaxMessageBytes))
		w.Header().Set("Content-Type", dnsMessageMediaType)
		_, _ = w.Write(sdnsTestReply(t, wire, "192.0.2.40"))
	}))
	defer server.Close()

	target := "example.com|a|" + server.URL + "/dns-query"
	cases := []struct {
		name     string
		expected string
		want     Status
	}{
		{"prefix must not match", "192.0.2.4", StatusDown},
		{"exact address matches", "192.0.2.40", StatusUp},
		{"keyword still matches", "192.0.2", StatusUp},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			result := SDNSChecker{}.Check(t.Context(), Monitor{
				ID: 41, Timeout: 3 * time.Second, TLSMode: "doh_insecure",
				Target: target, ExpectedText: tt.expected,
			})
			if result.Status != tt.want {
				t.Fatalf("expected %q against 192.0.2.40: %+v", tt.expected, result)
			}
		})
	}
}

// TestSDNSDualStackOperationalFamilyError ensures that a real resolver failure
// in one family is a failed family, not a silent "n/a".
func TestSDNSDualStackOperationalFamilyError(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, _ := io.ReadAll(io.LimitReader(r.Body, sdnsMaxMessageBytes))
		w.Header().Set("Content-Type", dnsMessageMediaType)
		_, _ = w.Write(sdnsTestReply(t, wire, "192.0.2.10"))
	}))
	defer server.Close()
	endpoint := strings.Replace(server.URL, "127.0.0.1", "localhost", 1) + "/dns-query"

	orig := sdnsLookupIPFn
	t.Cleanup(func() { sdnsLookupIPFn = orig })

	// IPv6 times out operationally: the family failed.
	sdnsLookupIPFn = func(ctx context.Context, network, host string) ([]net.IP, error) {
		if network == "ip4" {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
		return nil, &net.DNSError{Err: "i/o timeout", Name: host, IsTimeout: true}
	}
	result := SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 42, Timeout: 3 * time.Second, TLSMode: "doh_insecure",
		Target: "example.com|a|" + endpoint,
	})
	if result.Status != StatusDegraded {
		t.Fatalf("an operational family error must degrade, not pass as n/a: %+v", result)
	}
	if !strings.Contains(result.Message, "IPv6 down") {
		t.Fatalf("message should name the failed family: %s", result.Message)
	}

	// A plain SERVFAIL is operational as well.
	sdnsLookupIPFn = func(ctx context.Context, network, host string) ([]net.IP, error) {
		if network == "ip4" {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
		return nil, &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}
	}
	result = SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 43, Timeout: 3 * time.Second, TLSMode: "doh_insecure",
		Target: "example.com|a|" + endpoint,
	})
	if result.Status != StatusDegraded {
		t.Fatalf("SERVFAIL must degrade: %+v", result)
	}

	// Zero addresses for the other family stays neutral: the resolver is Up.
	sdnsLookupIPFn = func(ctx context.Context, network, host string) ([]net.IP, error) {
		if network == "ip4" {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
		return nil, nil
	}
	result = SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 44, Timeout: 3 * time.Second, TLSMode: "doh_insecure",
		Target: "example.com|a|" + endpoint,
	})
	if result.Status != StatusUp || !strings.Contains(result.Message, "IPv6 n/a") {
		t.Fatalf("an empty family must be neutral (up): %+v", result)
	}

	// The same is true for Go's AddrError "no suitable address found".
	sdnsLookupIPFn = func(ctx context.Context, network, host string) ([]net.IP, error) {
		if network == "ip4" {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
		return nil, &net.AddrError{Err: "no suitable address found", Addr: host}
	}
	result = SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 45, Timeout: 3 * time.Second, TLSMode: "doh_insecure",
		Target: "example.com|a|" + endpoint,
	})
	if result.Status != StatusUp {
		t.Fatalf("no suitable address must be neutral: %+v", result)
	}

	// A resolver host that resolves nowhere on either family is a hard failure.
	sdnsLookupIPFn = func(ctx context.Context, network, host string) ([]net.IP, error) {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	result = SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 46, Timeout: 3 * time.Second, TLSMode: "doh_insecure",
		Target: "example.com|a|" + endpoint,
	})
	if result.Status != StatusDown || !strings.Contains(result.Message, "no addresses found") {
		t.Fatalf("both families absent must be down: %+v", result)
	}

	// Partial addresses plus an operational error is still a failed family:
	// the resolver answered SERVFAIL for that family, it is not healthy.
	sdnsLookupIPFn = func(ctx context.Context, network, host string) ([]net.IP, error) {
		if network == "ip4" {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
		return []net.IP{net.ParseIP("::1")}, &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}
	}
	result = SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 47, Timeout: 3 * time.Second, TLSMode: "doh_insecure",
		Target: "example.com|a|" + endpoint,
	})
	if result.Status != StatusDegraded || !strings.Contains(result.Message, "IPv6 down") {
		t.Fatalf("partial addresses plus SERVFAIL must be degraded, not up: %+v", result)
	}

	// A timeout that also returned addresses is equally failed.
	sdnsLookupIPFn = func(ctx context.Context, network, host string) ([]net.IP, error) {
		if network == "ip4" {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
		return []net.IP{net.ParseIP("::1")}, &net.DNSError{Err: "i/o timeout", Name: host, IsTimeout: true}
	}
	result = SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 48, Timeout: 3 * time.Second, TLSMode: "doh_insecure",
		Target: "example.com|a|" + endpoint,
	})
	if result.Status != StatusDegraded || !strings.Contains(result.Message, "IPv6 down") {
		t.Fatalf("partial addresses plus timeout must be degraded, not up: %+v", result)
	}
}

// TestAggregateSDNSNeutralContracts pins the aggregation rules for neutral
// families and the budget-cut message.
func TestAggregateSDNSNeutralContracts(t *testing.T) {
	doh, _ := ParseSDNSMode("doh")
	up := sdnsAttempt{result: Result{Status: StatusUp, Latency: 5 * time.Millisecond, Message: "ok"}, records: []string{"2001:db8::10"}}
	cut := sdnsAttempt{neutral: true, reason: "check budget exhausted"}

	// Only the second family answered: no spurious empty "IPv4" record suffix.
	v6Only := aggregateSDNSDualStack(1, time.Now(), time.Now(), doh, sdnsAttempt{}, up, false, true)
	if v6Only.Status != StatusUp {
		t.Fatalf("v6-only must be up: %+v", v6Only)
	}
	if strings.Contains(v6Only.Message, "· IPv4  ·") || strings.Contains(v6Only.Message, "IPv4  ") {
		t.Fatalf("a neutral family must not leave an empty record segment: %s", v6Only.Message)
	}
	if !strings.Contains(v6Only.Message, "2001:db8::10") {
		t.Fatalf("records must still be listed: %s", v6Only.Message)
	}

	// One family up, the other cut short by the budget: Up, not Degraded.
	oneCut := aggregateSDNSDualStack(1, time.Now(), time.Now(), doh, up, cut, true, true)
	if oneCut.Status != StatusUp {
		t.Fatalf("a budget-cut family must stay neutral: %+v", oneCut)
	}
	if !strings.Contains(oneCut.Message, "IPv6 n/a (check budget exhausted)") {
		t.Fatalf("a cut family must say why it is n/a: %s", oneCut.Message)
	}

	// Nothing judged at all: Down with the budget message.
	allCut := aggregateSDNSDualStack(1, time.Now(), time.Now(), doh, cut, cut, true, true)
	if allCut.Status != StatusDown || !strings.Contains(allCut.Message, "check budget exhausted") {
		t.Fatalf("all-neutral must be down with a budget message: %+v", allCut)
	}
	if strings.Contains(allCut.Message, "failed:") {
		t.Fatalf("an all-cut check must not read as failed: %q", allCut.Message)
	}

	// Two absent families are Down with the missing-address reason, not with
	// the budget wording.
	absent := aggregateSDNSDualStack(1, time.Now(), time.Now(), doh, sdnsAttempt{}, sdnsAttempt{}, false, false)
	if absent.Status != StatusDown || !strings.Contains(absent.Message, "no addresses found") {
		t.Fatalf("two absent families must name the missing addresses: %+v", absent)
	}
	if strings.Contains(absent.Message, "check budget exhausted") {
		t.Fatalf("two absent families must not name the budget: %q", absent.Message)
	}

	// One failed family next to a cut one is a real failure, not "canceled".
	down := sdnsAttempt{result: Result{Status: StatusDown, Message: "resolver refused"}}
	failedCut := aggregateSDNSDualStack(1, time.Now(), time.Now(), doh, down, cut, true, true)
	if failedCut.Status != StatusDown || !strings.Contains(failedCut.Message, "dual stack failed") {
		t.Fatalf("a failed family must report failed: %+v", failedCut)
	}
}

// TestUnpackSDNSResponseRequiresZeroID keeps the DoQ/DoH zero-ID rule strict:
// a response id must always equal the query id, including 0 == 0.
func TestUnpackSDNSResponseRequiresZeroID(t *testing.T) {
	query, err := buildSDNSQuery("example.com", mdns.TypeA, sdnsQueryID(SDNSTransportDoQ, mdns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if query.Id != 0 {
		t.Fatalf("DoQ query id = %d, want 0", query.Id)
	}
	makeResponse := func(id uint16) []byte {
		response := new(mdns.Msg)
		response.SetReply(query)
		response.Id = id
		response.Answer = []mdns.RR{&mdns.A{
			Hdr: mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.1"),
		}}
		return mustPack(response)
	}
	if _, err := unpackSDNSResponse(makeResponse(0), query); err != nil {
		t.Fatalf("zero id answer must be accepted: %v", err)
	}
	if _, err := unpackSDNSResponse(makeResponse(4242), query); err == nil || !strings.Contains(err.Error(), "id mismatch") {
		t.Fatalf("a nonzero DoQ response id must be rejected, got %v", err)
	}

	// DoT keeps its non-zero id and still echoes it.
	dotQuery, err := buildSDNSQuery("example.com", mdns.TypeA, sdnsQueryID(SDNSTransportDoT, mdns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if dotQuery.Id == 0 {
		t.Fatal("DoT query id must be non-zero")
	}
	dotResponse := new(mdns.Msg)
	dotResponse.SetReply(dotQuery)
	if _, err := unpackSDNSResponse(mustPack(dotResponse), dotQuery); err != nil {
		t.Fatalf("matching DoT id must be accepted: %v", err)
	}
	dotResponse.Id = dotQuery.Id + 1
	if _, err := unpackSDNSResponse(mustPack(dotResponse), dotQuery); err == nil {
		t.Fatal("a mismatched DoT id must be rejected")
	}
}

// TestDoQMultiAddressSkipsBlackholedFirst proves a blackholed first candidate
// cannot consume the whole deadline and hide a healthy later address.
func TestDoQMultiAddressSkipsBlackholedFirst(t *testing.T) {
	cert, pool := sdnsTestCA(t)
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"doq"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go serveDoQ(listener)

	origRoots := sdnsRootCAs
	sdnsRootCAs = pool
	t.Cleanup(func() { sdnsRootCAs = origRoots })

	origResolve := sdnsResolveQUICFn
	sdnsResolveQUICFn = func(ctx context.Context, host, network string) ([]net.IP, error) {
		// TEST-NET-1 first: nothing ever answers there.
		return []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("127.0.0.1")}, nil
	}
	t.Cleanup(func() { sdnsResolveQUICFn = origResolve })

	port := listener.Addr().(*net.UDPAddr).Port
	const budget = 2 * time.Second
	ctx, cancel := context.WithTimeout(t.Context(), budget)
	defer cancel()
	started := time.Now()
	conn, pc, _, err := dialSDNSQUIC(ctx, "udp", "doq.example.test", strconv.Itoa(port), "sdns.test", true, []string{"doq"}, budget)
	elapsed := time.Since(started)
	if err != nil {
		t.Fatalf("a healthy second address must be reachable: %v (after %s)", err, elapsed)
	}
	if pc != nil {
		defer pc.Close()
	}
	defer conn.CloseWithError(quic.ApplicationErrorCode(0), "done")
	if elapsed >= budget {
		t.Fatalf("the blackholed first address consumed the whole budget (%s)", elapsed)
	}
}

// TestDoHRedirectKeepsHTTPStatus keeps the 3xx status of a rejected redirect.
func TestDoHRedirectKeepsHTTPStatus(t *testing.T) {
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.com/elsewhere", http.StatusFound)
	}))
	defer redirect.Close()

	result := SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 47, Timeout: 3 * time.Second, TLSMode: "doh_insecure",
		Target: "example.com|a|" + redirect.URL + "/dns-query",
	})
	if result.Status != StatusDown {
		t.Fatalf("redirect must be down: %+v", result)
	}
	if result.HTTPStatusCode == nil || *result.HTTPStatusCode != http.StatusFound {
		t.Fatalf("the rejected redirect status must be recorded: %+v", result)
	}
}

// TestSDNSAbsenceAttemptClassification pins the family-contract table: zero
// addresses are neutral, operational errors fail, and a cut lookup is n/a.
func TestSDNSAbsenceAttemptClassification(t *testing.T) {
	expired, cancel := context.WithCancel(t.Context())
	cancel()
	now := time.Now()
	tests := []struct {
		name        string
		ctx         context.Context
		family      sdnsFamily
		wantJudged  bool
		wantStatus  Status
		wantNeutral bool
	}{
		{"zero addresses are neutral", t.Context(), sdnsFamily{}, false, "", false},
		{"not-found is neutral", t.Context(), sdnsFamily{err: &net.DNSError{Err: "no such host", IsNotFound: true}}, false, "", false},
		{"no suitable address is neutral", t.Context(), sdnsFamily{err: &net.AddrError{Err: "no suitable address found"}}, false, "", false},
		{"timeout is a failed family", t.Context(), sdnsFamily{err: &net.DNSError{Err: "i/o timeout", IsTimeout: true}}, true, StatusDown, false},
		{"refused is a failed family", t.Context(), sdnsFamily{err: errors.New("connection refused")}, true, StatusDown, false},
		{"a cut lookup is neutral", expired, sdnsFamily{err: context.DeadlineExceeded}, true, StatusDown, true},
		{"unknown network is neutral", t.Context(), sdnsFamily{err: net.UnknownNetworkError("ip7")}, false, "", false},
		{"partial addresses plus timeout is a failed family", t.Context(), sdnsFamily{present: true, err: &net.DNSError{Err: "i/o timeout", IsTimeout: true}}, true, StatusDown, false},
		{"partial addresses plus servfail is a failed family", t.Context(), sdnsFamily{present: true, err: &net.DNSError{Err: "server misbehaving", IsTemporary: true}}, true, StatusDown, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attempt, judged := sdnsAbsenceAttempt(tt.ctx, 1, now, "IPv4", tt.family)
			if judged != tt.wantJudged {
				t.Fatalf("judged = %v, want %v", judged, tt.wantJudged)
			}
			if !judged {
				return
			}
			if attempt.neutral != tt.wantNeutral {
				t.Fatalf("neutral = %v, want %v", attempt.neutral, tt.wantNeutral)
			}
			if attempt.result.Status != tt.wantStatus {
				t.Fatalf("status = %v, want %v", attempt.result.Status, tt.wantStatus)
			}
			if tt.wantNeutral && !strings.Contains(attempt.reason, "budget") {
				t.Fatalf("a cut family must say why: %q", attempt.reason)
			}
			if !tt.wantNeutral && !strings.Contains(attempt.result.Message, "lookup failed") {
				t.Fatalf("a failed family must explain the lookup error: %q", attempt.result.Message)
			}
		})
	}
}

// TestAggregateSDNSEarliestExpiry keeps the earliest certificate expiry across
// both family attempts.
func TestAggregateSDNSEarliestExpiry(t *testing.T) {
	doh, _ := ParseSDNSMode("doh")
	now := time.Now()
	soon := now.Add(24 * time.Hour)
	later := now.Add(240 * time.Hour)
	soonDays, laterDays := 1, 10
	valid := true
	v4 := sdnsAttempt{result: Result{
		Status: StatusUp, Message: "ok", TLSValid: &valid,
		TLSNotAfter: &later, TLSDaysRemaining: &laterDays,
	}}
	v6 := sdnsAttempt{result: Result{
		Status: StatusUp, Message: "ok", TLSValid: &valid,
		TLSNotAfter: &soon, TLSDaysRemaining: &soonDays,
	}}
	aggregated := aggregateSDNSDualStack(1, now, now, doh, v4, v6, true, true)
	if aggregated.TLSNotAfter == nil || !aggregated.TLSNotAfter.Equal(soon) {
		t.Fatalf("aggregate must keep the earliest expiry, got %v", aggregated.TLSNotAfter)
	}
	if aggregated.TLSDaysRemaining == nil || *aggregated.TLSDaysRemaining != soonDays {
		t.Fatalf("days remaining must follow the earliest expiry: %+v", aggregated.TLSDaysRemaining)
	}
	if aggregated.Latency <= 0 {
		t.Fatalf("aggregate latency must be the wall clock: %v", aggregated.Latency)
	}
}

// TestSDNSCNAMERequiresOwnerRecord mirrors the raw DNS check: an unrelated-owner
// CNAME must not satisfy a CNAME monitor.
func TestSDNSCNAMERequiresOwnerRecord(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, _ := io.ReadAll(io.LimitReader(r.Body, sdnsMaxMessageBytes))
		query := new(mdns.Msg)
		if err := query.Unpack(wire); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		response := new(mdns.Msg)
		response.SetReply(query)
		response.Answer = []mdns.RR{&mdns.CNAME{
			Hdr:    mdns.RR_Header{Name: "other.example.", Rrtype: mdns.TypeCNAME, Class: mdns.ClassINET, Ttl: 60},
			Target: "elsewhere.example.",
		}}
		w.Header().Set("Content-Type", dnsMessageMediaType)
		_, _ = w.Write(mustPack(response))
	}))
	defer server.Close()

	result := SDNSChecker{}.Check(t.Context(), Monitor{
		ID: 48, Timeout: 3 * time.Second, TLSMode: "doh_insecure",
		Target: "example.com|cname|" + server.URL + "/dns-query",
	})
	if result.Status != StatusDown || !strings.Contains(result.Message, "no CNAME records") {
		t.Fatalf("an unrelated CNAME owner must not count: %+v", result)
	}
}

// TestSDNSResolveFamiliesKeepsOperationalErrorWithPartialAddresses pins the
// rule that a family returning some addresses plus SERVFAIL/timeout/refused is
// not usable: the operational error must not be cleared by the partial answer.
func TestSDNSResolveFamiliesKeepsOperationalErrorWithPartialAddresses(t *testing.T) {
	orig := sdnsLookupIPFn
	t.Cleanup(func() { sdnsLookupIPFn = orig })

	sdnsLookupIPFn = func(_ context.Context, network, host string) ([]net.IP, error) {
		if network == "ip4" {
			return []net.IP{net.ParseIP("127.0.0.1")}, &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}
		}
		return nil, nil
	}
	v4, v6 := sdnsResolveFamilies(t.Context(), "dns.example")
	if !v4.present || v4.err == nil {
		t.Fatalf("the partial A answer and its error must both survive: %+v", v4)
	}
	if v4.usable() {
		t.Fatalf("a family with an operational lookup error must not be usable: %+v", v4)
	}
	if v6.usable() || v6.err != nil {
		t.Fatalf("an empty family stays neutral: %+v", v6)
	}
}
