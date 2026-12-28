package monitor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

func TestHTTPSCheckerDualStackAttemptsRunConcurrently(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	started := make(chan string, 2)
	release := make(chan struct{})
	checker := HTTPSChecker{
		lookupIP: func(context.Context, string, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")}, nil
		},
		dialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			started <- network
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			var dialer net.Dialer
			return dialer.DialContext(ctx, "tcp4", strings.TrimPrefix(srv.URL, "http://"))
		},
	}

	resultCh := make(chan Result, 1)
	go func() {
		resultCh <- checker.Check(context.Background(), Monitor{
			Target: "http://family.test/", Timeout: 2 * time.Second, TLSMode: "none_dual",
		})
	}()
	for range 2 {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("dual-stack attempts did not start concurrently")
		}
	}
	close(release)
	select {
	case result := <-resultCh:
		if result.Status != StatusUp {
			t.Fatalf("status=%s message=%q", result.Status, result.Message)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dual-stack check did not finish")
	}
}

func TestHTTPSCheckerDualStackAggregation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	tests := []struct {
		name        string
		ips         []net.IP
		dial        func(context.Context, string, string) (net.Conn, error)
		want        Status
		wantMessage string
	}{
		{
			name: "IPv4 only up is degraded",
			ips:  []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")},
			dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				if network == "tcp6" {
					return nil, errors.New("IPv6 dial failed")
				}
				var dialer net.Dialer
				return dialer.DialContext(ctx, "tcp4", addr)
			},
			want: StatusDegraded,
		},
		{
			name: "missing AAAA is neutral",
			ips:  []net.IP{net.ParseIP("192.0.2.1")},
			dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				if network == "tcp6" {
					return nil, errors.New("IPv6 must not be dialed")
				}
				var dialer net.Dialer
				return dialer.DialContext(ctx, "tcp4", addr)
			},
			want:        StatusUp,
			wantMessage: "IPv6 n/a",
		},
		{
			name: "both down",
			ips:  []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")},
			dial: func(context.Context, string, string) (net.Conn, error) {
				return nil, errors.New("dial failed")
			},
			want: StatusDown,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checker := HTTPSChecker{
				lookupIP:    func(context.Context, string, string) ([]net.IP, error) { return tt.ips, nil },
				dialContext: tt.dial,
			}
			result := checker.Check(context.Background(), Monitor{
				Target: "http://family.test/", Timeout: time.Second, TLSMode: "none_dual",
			})
			if result.Status != tt.want {
				t.Fatalf("status=%s, want %s; message=%q", result.Status, tt.want, result.Message)
			}
			if tt.wantMessage != "" && !strings.Contains(result.Message, tt.wantMessage) {
				t.Fatalf("message=%q, want substring %q", result.Message, tt.wantMessage)
			}
		})
	}
}

func TestHTTPSCheckerDualStackTimeoutClassification(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	checker := HTTPSChecker{
		lookupIP: func(context.Context, string, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")}, nil
		},
		dialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if network == "tcp6" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			var dialer net.Dialer
			return dialer.DialContext(ctx, "tcp4", addr)
		},
	}
	tests := []struct {
		name           string
		parentTimeout  time.Duration
		monitorTimeout time.Duration
		want           Status
		wantNeutral    bool
	}{
		{name: "caller deadline stays neutral", parentTimeout: 100 * time.Millisecond, monitorTimeout: 2 * time.Second, want: StatusUp, wantNeutral: true},
		{name: "monitor timeout after resolution fails", monitorTimeout: 100 * time.Millisecond, want: StatusDegraded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if tt.parentTimeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tt.parentTimeout)
				defer cancel()
			}
			result := checker.Check(ctx, Monitor{
				Target: "http://family.test/", Timeout: tt.monitorTimeout, TLSMode: "none_dual",
			})
			if result.Status != tt.want {
				t.Fatalf("status=%s, want %s; message=%q", result.Status, tt.want, result.Message)
			}
			if got := strings.Contains(result.Message, "IPv6 n/a"); got != tt.wantNeutral {
				t.Fatalf("IPv6 neutral=%v, want %v; message=%q", got, tt.wantNeutral, result.Message)
			}
		})
	}
}

func TestHTTPSCheckerRedirectPolicy(t *testing.T) {
	t.Run("HTTPS to HTTP downgrade refused", func(t *testing.T) {
		var downgradeHits atomic.Int32
		plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			downgradeHits.Add(1)
			_, _ = w.Write([]byte("insecure"))
		}))
		defer plain.Close()
		tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plain.URL, http.StatusFound)
		}))
		defer tlsServer.Close()

		result := HTTPSChecker{}.Check(context.Background(), Monitor{
			Target: tlsServer.URL, Timeout: time.Second, TLSMode: TLSModeSTARTTLS,
		})
		if result.Status != StatusDown || !strings.Contains(result.Message, "downgrade") {
			t.Fatalf("expected refused downgrade, got %s %q", result.Status, result.Message)
		}
		if downgradeHits.Load() != 0 {
			t.Fatal("downgrade target was contacted")
		}
	})

	t.Run("Referer stripped on every hop", func(t *testing.T) {
		initialReferer := make(chan string, 1)
		finalReferer := make(chan string, 1)
		var final *httptest.Server
		final = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			finalReferer <- r.Header.Get("Referer")
			_, _ = w.Write([]byte("ok"))
		}))
		defer final.Close()
		initial := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			initialReferer <- r.Header.Get("Referer")
			http.Redirect(w, r, final.URL+"/final", http.StatusFound)
		}))
		defer initial.Close()

		result := HTTPSChecker{}.Check(context.Background(), Monitor{
			Target: initial.URL + "/start?token=SECRET", Timeout: time.Second, TLSMode: TLSModeNone,
			RequestHeaders: "Referer: https://referrer.example/private?token=SECRET",
		})
		if result.Status != StatusUp {
			t.Fatalf("status=%s message=%q", result.Status, result.Message)
		}
		if got := <-initialReferer; got != "" {
			t.Fatalf("initial Referer=%q", got)
		}
		if got := <-finalReferer; got != "" {
			t.Fatalf("redirect Referer=%q", got)
		}
	})

	for _, hops := range []int{5, 6} {
		t.Run(fmt.Sprintf("%d redirect hops", hops), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				current, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
				if current == hops {
					_, _ = w.Write([]byte("ok"))
					return
				}
				http.Redirect(w, r, fmt.Sprintf("/%d", current+1), http.StatusFound)
			}))
			defer srv.Close()
			result := HTTPSChecker{}.Check(context.Background(), Monitor{
				Target: srv.URL + "/0", Timeout: 2 * time.Second, TLSMode: TLSModeNone,
			})
			if hops == 5 && result.Status != StatusUp {
				t.Fatalf("five hops should succeed: %s %q", result.Status, result.Message)
			}
			if hops == 6 && (result.Status != StatusDown || !strings.Contains(result.Message, "5")) {
				t.Fatalf("six hops should hit the five-hop cap: %s %q", result.Status, result.Message)
			}
		})
	}
}

func TestHTTPSCheckerFinalResponseStatusSemantics(t *testing.T) {
	var finalHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			finalHits.Add(1)
		case "/not-modified":
			w.WriteHeader(http.StatusNotModified)
		case "/broken-redirect":
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(http.StatusFound)
			_, _ = w.Write([]byte("short"))
		case "/malformed-redirect":
			w.Header().Set("Location", "://bad")
			w.WriteHeader(http.StatusFound)
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer srv.Close()

	expected := http.StatusFound
	redirected := HTTPSChecker{}.Check(context.Background(), Monitor{
		Target: srv.URL + "/redirect", Timeout: time.Second, TLSMode: TLSModeNone,
		ExpectedStatusCode: &expected,
	})
	if redirected.Status != StatusUp || redirected.HTTPStatusCode == nil || *redirected.HTTPStatusCode != http.StatusFound {
		t.Fatalf("expected redirect status must be returned without following it: %s %q", redirected.Status, redirected.Message)
	}
	if finalHits.Load() != 0 {
		t.Fatal("an explicitly expected redirect must not be followed")
	}

	notModified := HTTPSChecker{}.Check(context.Background(), Monitor{
		Target: srv.URL + "/not-modified", Timeout: time.Second, TLSMode: TLSModeNone,
	})
	if notModified.Status != StatusDown || !strings.Contains(notModified.Message, "unexpected redirect status") {
		t.Fatalf("unexpected 304 should fail: %s %q", notModified.Status, notModified.Message)
	}
	expected = http.StatusNotModified
	expected304 := HTTPSChecker{}.Check(context.Background(), Monitor{
		Target: srv.URL + "/not-modified", Timeout: time.Second, TLSMode: TLSModeNone,
		ExpectedStatusCode: &expected,
	})
	if expected304.Status != StatusUp {
		t.Fatalf("explicitly expected 304 should succeed: %s %q", expected304.Status, expected304.Message)
	}

	brokenRedirect := HTTPSChecker{}.Check(context.Background(), Monitor{
		Target: srv.URL + "/broken-redirect", Timeout: time.Second, TLSMode: TLSModeNone,
	})
	if brokenRedirect.Status != StatusDown || !strings.Contains(brokenRedirect.Message, "unexpected redirect status") {
		t.Fatalf("final 3xx should be classified before body reading: %s %q", brokenRedirect.Status, brokenRedirect.Message)
	}
	malformedRedirect := HTTPSChecker{}.Check(context.Background(), Monitor{
		Target: srv.URL + "/malformed-redirect", Timeout: time.Second, TLSMode: TLSModeNone,
	})
	if malformedRedirect.Status != StatusDown || !strings.Contains(malformedRedirect.Message, "unexpected redirect status") {
		t.Fatalf("malformed Location should be an unexpected redirect: %s %q", malformedRedirect.Status, malformedRedirect.Message)
	}
}

func TestHTTPSCheckerExpectedErrorStatusStillRunsAssertions(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"status":"degraded"}`))
	}))
	defer srv.Close()

	expected := http.StatusServiceUnavailable
	item := Monitor{
		Target: srv.URL, Timeout: time.Second, TLSMode: TLSModeNone,
		ExpectedStatusCode: &expected, ExpectedText: "degraded",
		JSONPath: "$.status", JSONPathExpected: "degraded",
	}
	result := HTTPSChecker{}.Check(context.Background(), item)
	if result.Status != StatusUp {
		t.Fatalf("an exactly expected 503 with passing assertions must be up: %s %q", result.Status, result.Message)
	}

	item.ExpectedText = "missing"
	result = HTTPSChecker{}.Check(context.Background(), item)
	if result.Status != StatusDown || !strings.Contains(result.Message, "keyword not found") {
		t.Fatalf("assertions must still run after an expected error status: %s %q", result.Status, result.Message)
	}

	item.ExpectedStatusCode = nil
	item.ExpectedText = "degraded"
	result = HTTPSChecker{}.Check(context.Background(), item)
	if result.Status != StatusDown || !strings.Contains(result.Message, "unexpected HTTP status 503") {
		t.Fatalf("status semantics without an expectation must not change: %s %q", result.Status, result.Message)
	}
}

func TestHTTPSCheckerErrorRedaction(t *testing.T) {
	checker := HTTPSChecker{dialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("dial failed")
	}}
	result := checker.Check(context.Background(), Monitor{
		Target:  "http://user:password@127.0.0.1:80/private?token=SECRET#fragment",
		Timeout: time.Second, TLSMode: TLSModeNone,
	})
	for _, secret := range []string{"SECRET", "password", "user@", "fragment"} {
		if strings.Contains(result.Message, secret) {
			t.Fatalf("message leaked %q: %q", secret, result.Message)
		}
	}
	if !strings.Contains(result.Message, "http://127.0.0.1:80/private") {
		t.Fatalf("expected redacted URL context, got %q", result.Message)
	}
}

func TestHTTPSCheckerBodyLimitsAndReadErrors(t *testing.T) {
	t.Run("over one MiB", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(bytes.Repeat([]byte("x"), maxHTTPSBodyBytes+1))
		}))
		defer srv.Close()
		result := HTTPSChecker{}.Check(context.Background(), Monitor{
			Target: srv.URL, Timeout: 2 * time.Second, TLSMode: TLSModeNone,
		})
		if result.Status != StatusDown || !strings.Contains(result.Message, "response body exceeds 1 MiB") {
			t.Fatalf("oversize body should be explicit: %s %q", result.Status, result.Message)
		}
	})

	t.Run("discard read error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100")
			_, _ = w.Write([]byte("short"))
		}))
		defer srv.Close()
		result := HTTPSChecker{}.Check(context.Background(), Monitor{
			Target: srv.URL, Timeout: time.Second, TLSMode: TLSModeNone,
		})
		if result.Status != StatusDown || !strings.Contains(result.Message, "response read failed") {
			t.Fatalf("body read error should fail without assertions: %s %q", result.Status, result.Message)
		}
	})
}

func TestHTTPSCheckerAssertionMessagesAreBounded(t *testing.T) {
	longValue := strings.Repeat("x", 600)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":"` + longValue + `"}`))
	}))
	defer srv.Close()
	result := HTTPSChecker{}.Check(context.Background(), Monitor{
		Target: srv.URL, Timeout: time.Second, TLSMode: TLSModeNone,
		JSONPath: "$.data", JSONPathExpected: "different",
	})
	if result.Status != StatusDown || strings.Contains(result.Message, longValue) || !strings.Contains(result.Message, "…") {
		t.Fatalf("JSONPath value was not bounded: %q", result.Message)
	}
	if got := formatJSONPathValue(longValue); utf8.RuneCountInString(got) != 256 || !strings.HasSuffix(got, "…") {
		t.Fatalf("formatted value length=%d suffix=%q", utf8.RuneCountInString(got), got)
	}
}

func TestHTTPSCheckerVerifiedTLSFailureAndInsecureNote(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	verified := HTTPSChecker{}.Check(context.Background(), Monitor{
		Target: srv.URL, Timeout: time.Second, TLSMode: TLSModeTLS,
	})
	if verified.Status != StatusDown {
		t.Fatalf("untrusted certificate should fail verified TLS: %s %q", verified.Status, verified.Message)
	}
	insecure := HTTPSChecker{}.Check(context.Background(), Monitor{
		Target: srv.URL, Timeout: time.Second, TLSMode: TLSModeTLSInsecure,
	})
	if (insecure.Status != StatusUp && insecure.Status != StatusDegraded) || !strings.Contains(insecure.Message, "(certificate not verified)") {
		t.Fatalf("insecure success must be labelled: %s %q", insecure.Status, insecure.Message)
	}
	if insecure.TLSValid == nil || *insecure.TLSValid {
		t.Fatalf("insecure TLSValid=%v, want false", insecure.TLSValid)
	}
}

func TestHTTPSCheckerLocalInputValidation(t *testing.T) {
	for _, code := range []int{0, 99, 100, 199, 600, 999} {
		result := HTTPSChecker{}.Check(context.Background(), Monitor{
			Target: "http://127.0.0.1/", TLSMode: TLSModeNone, ExpectedStatusCode: &code,
		})
		if result.Status != StatusDown || !strings.Contains(result.Message, "between 200 and 599") {
			t.Fatalf("status %d: %s %q", code, result.Status, result.Message)
		}
	}
	head := HTTPSChecker{}.Check(context.Background(), Monitor{
		Target: "http://127.0.0.1/", TLSMode: TLSModeNone, HTTPMethod: http.MethodHead,
		ExpectedText: "ok",
	})
	if head.Status != StatusDown || !strings.Contains(head.Message, "HEAD") {
		t.Fatalf("HEAD with assertions should be rejected: %s %q", head.Status, head.Message)
	}
}

func TestHTTPSTLSModeRawValidation(t *testing.T) {
	valid := []TLSMode{"", "none", "tls_dual", "tls_insecure_ipv4", "starttls_ipv6", "starttls_insecure_dual", "TLS", " TLS_IPV6 "}
	for _, mode := range valid {
		if !IsValidHTTPSTLSMode(mode) {
			t.Errorf("valid mode %q rejected", mode)
		}
	}
	invalid := []TLSMode{"garbage", "starttls_insecure_ipv7", "tlss", "tls_insecure_ipv4_extra"}
	for _, mode := range invalid {
		if IsValidHTTPSTLSMode(mode) {
			t.Errorf("invalid raw mode %q accepted", mode)
		}
	}
	security, verify, family := ParseHTTPSTLSMode("starttls_insecure_ipv6")
	if security != TLSModeSTARTTLS || verify || family != TCPAddressFamilyIPv6 {
		t.Fatalf("starttls_insecure parsed as %q %v %q", security, verify, family)
	}
	_, _, family = ParseHTTPSTLSMode("garbage_ipv6")
	if family != TCPAddressFamilyIPv6 {
		t.Fatalf("parsed family dropped: %q", family)
	}
}

func TestHTTPSCheckerFinding16LocalValidation(t *testing.T) {
	t.Run("escaped literal comma keyword", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("hello, world"))
		}))
		defer srv.Close()
		result := HTTPSChecker{}.Check(context.Background(), Monitor{
			Target: srv.URL, Timeout: time.Second, TLSMode: TLSModeNone,
			ExpectedText: `hello\, world`,
		})
		if result.Status != StatusUp {
			t.Fatalf("escaped comma should be literal: %s %q", result.Status, result.Message)
		}
	})

	t.Run("Host header rejected clearly", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
		}))
		defer srv.Close()
		result := HTTPSChecker{}.Check(context.Background(), Monitor{
			Target: srv.URL, Timeout: time.Second, TLSMode: TLSModeNone,
			RequestHeaders: "Host: other.example",
		})
		if result.Status != StatusDown || !strings.Contains(result.Message, "Host") || hits.Load() != 0 {
			t.Fatalf("Host header should be rejected locally: %s %q hits=%d", result.Status, result.Message, hits.Load())
		}
	})

	t.Run("JSON null exists", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"value":null}`))
		}))
		defer srv.Close()
		result := HTTPSChecker{}.Check(context.Background(), Monitor{
			Target: srv.URL, Timeout: time.Second, TLSMode: TLSModeNone, JSONPath: "$.value",
		})
		if result.Status != StatusUp {
			t.Fatalf("an existing null path should satisfy existence: %s %q", result.Status, result.Message)
		}
	})

	t.Run("large JSON number keeps precision", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"id":9007199254740993}`))
		}))
		defer srv.Close()
		result := HTTPSChecker{}.Check(context.Background(), Monitor{
			Target: srv.URL, Timeout: time.Second, TLSMode: TLSModeNone,
			JSONPath: "$.id", JSONPathExpected: "9007199254740993",
		})
		if result.Status != StatusUp {
			t.Fatalf("large JSON number lost precision: %s %q", result.Status, result.Message)
		}
		adjacent := HTTPSChecker{}.Check(context.Background(), Monitor{
			Target: srv.URL, Timeout: time.Second, TLSMode: TLSModeNone,
			JSONPath: "$.id", JSONPathExpected: "9007199254740992",
		})
		if adjacent.Status != StatusDown {
			t.Fatalf("adjacent large integers must not compare equal: %s %q", adjacent.Status, adjacent.Message)
		}
	})
}

func TestHTTPMonitorDefaultTimeoutAndWallClockLatency(t *testing.T) {
	for _, configured := range []time.Duration{0, -time.Second} {
		if got := effectiveHTTPMonitorTimeout(configured); got != 10*time.Second {
			t.Fatalf("effective timeout for %s = %s", configured, got)
		}
	}
	invalid := HTTPSChecker{}.Check(context.Background(), Monitor{Target: "://bad"})
	if invalid.Latency <= 0 {
		t.Fatal("early validation failure has zero latency")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "2")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		time.Sleep(50 * time.Millisecond)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	result := HTTPSChecker{}.Check(context.Background(), Monitor{
		Target: srv.URL, Timeout: 0, TLSMode: TLSModeNone,
	})
	if result.Status != StatusUp {
		t.Fatalf("zero timeout should use the working default: %s %q", result.Status, result.Message)
	}
	if result.Latency < 40*time.Millisecond {
		t.Fatalf("latency excludes body transfer: %s", result.Latency)
	}
}

func TestHTTPSCheckerDualStackFamilyLookupContract(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	tests := []struct {
		name       string
		lookupErr  error
		empty      bool
		wantStatus Status
	}{
		{name: "AddrError absence is neutral", lookupErr: &net.AddrError{Err: "no suitable address found", Addr: "family.test"}, wantStatus: StatusUp},
		{name: "DNS not-found absence is neutral", lookupErr: &net.DNSError{Err: "no such host", Name: "family.test", IsNotFound: true}, wantStatus: StatusUp},
		{name: "empty family is neutral", empty: true, wantStatus: StatusUp},
		{name: "DNS timeout is operational failure", lookupErr: &net.DNSError{Err: "timeout", Name: "family.test", IsTimeout: true, IsNotFound: true}, wantStatus: StatusDegraded},
		{name: "resolver refusal is operational failure", lookupErr: &net.DNSError{Err: "refused", Name: "family.test", IsTemporary: true}, wantStatus: StatusDegraded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checker := HTTPSChecker{
				lookupIP: func(_ context.Context, network, _ string) ([]net.IP, error) {
					if network == "ip6" {
						if tt.empty {
							return nil, nil
						}
						return nil, tt.lookupErr
					}
					return []net.IP{net.ParseIP("192.0.2.1")}, nil
				},
				dialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					if network != "tcp4" {
						return nil, errors.New("IPv6 must not be dialed")
					}
					var dialer net.Dialer
					return dialer.DialContext(ctx, "tcp4", addr)
				},
			}
			result := checker.Check(context.Background(), Monitor{Target: "http://family.test/", Timeout: time.Second, TLSMode: "none_dual"})
			if result.Status != tt.wantStatus {
				t.Fatalf("status=%s, want %s; message=%q", result.Status, tt.wantStatus, result.Message)
			}
			if tt.wantStatus == StatusUp && !strings.Contains(result.Message, "IPv6 n/a") {
				t.Fatalf("absent family must be neutral: %q", result.Message)
			}
		})
	}
}

func TestHTTPSCheckerDualStackAttemptTimeoutIsFamilyFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	checker := HTTPSChecker{
		lookupIP: func(_ context.Context, network, _ string) ([]net.IP, error) {
			if network == "ip4" {
				return []net.IP{net.ParseIP("192.0.2.1")}, nil
			}
			return []net.IP{net.ParseIP("2001:db8::1")}, nil
		},
		dialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if network == "tcp6" {
				return nil, &net.OpError{Op: "read", Net: "tcp6", Err: &net.DNSError{Err: "i/o timeout", IsTimeout: true}}
			}
			var dialer net.Dialer
			return dialer.DialContext(ctx, "tcp4", addr)
		},
	}
	result := checker.Check(context.Background(), Monitor{Target: "http://family.test/", Timeout: time.Second, TLSMode: "none_dual"})
	if result.Status != StatusDegraded || strings.Contains(result.Message, "IPv6 n/a") {
		t.Fatalf("plain attempt timeout must fail only IPv6: %s %q", result.Status, result.Message)
	}
}

func TestHTTPSCheckerDualStackAllContextCutsUseBudgetWording(t *testing.T) {
	checker := HTTPSChecker{
		lookupIP: func(_ context.Context, network, _ string) ([]net.IP, error) {
			if network == "ip4" {
				return []net.IP{net.ParseIP("192.0.2.1")}, nil
			}
			return []net.IP{net.ParseIP("2001:db8::1")}, nil
		},
		dialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	result := checker.Check(ctx, Monitor{Target: "http://family.test/", Timeout: 2 * time.Second, TLSMode: "none_dual"})
	if result.Status != StatusDown || !strings.Contains(result.Message, "check budget exhausted") || strings.Contains(result.Message, "dual stack failed") {
		t.Fatalf("all-cut result must be Down with budget wording: %s %q", result.Status, result.Message)
	}
	if !strings.Contains(result.Message, "IPv4 n/a (check budget exhausted)") || !strings.Contains(result.Message, "IPv6 n/a (check budget exhausted)") {
		t.Fatalf("all-cut families must be neutral: %q", result.Message)
	}
}

func TestHTTPSDualStackWallClockAndEarliestTLSMetadata(t *testing.T) {
	startedAt := time.Now().Add(-80 * time.Millisecond)
	later := time.Now().Add(47 * time.Hour).UTC()
	earlier := time.Now().Add(25 * time.Hour).UTC()
	laterDays, earlierDays := 1, 1
	laterValid, earlierValid := true, false
	v4 := httpFamilyAttempt{result: Result{Status: StatusUp, Latency: 5 * time.Millisecond, TLSNotAfter: &later, TLSDaysRemaining: &laterDays, TLSValid: &laterValid}}
	v6 := httpFamilyAttempt{result: Result{Status: StatusDown, Latency: 10 * time.Millisecond, TLSNotAfter: &earlier, TLSDaysRemaining: &earlierDays, TLSValid: &earlierValid}}
	result := aggregateHTTPDualStack(1, time.Now().UTC(), startedAt, "HTTP", v4, v6)
	if result.Latency < 70*time.Millisecond {
		t.Fatalf("aggregate latency=%s, want whole-check wall time", result.Latency)
	}
	if result.TLSNotAfter == nil || !result.TLSNotAfter.Equal(earlier) {
		t.Fatalf("TLSNotAfter=%v, want earliest actual timestamp %v", result.TLSNotAfter, earlier)
	}
	if result.TLSValid == nil || *result.TLSValid {
		t.Fatalf("TLSValid must come from the earliest-expiry attempt")
	}

	bothDown := aggregateHTTPDualStack(1, time.Now().UTC(), startedAt, "HTTP",
		httpFamilyAttempt{result: v6.result}, httpFamilyAttempt{result: v4.result})
	if bothDown.TLSNotAfter == nil || !bothDown.TLSNotAfter.Equal(earlier) {
		t.Fatalf("failed attempts must participate in earliest expiry: %v", bothDown.TLSNotAfter)
	}
}

func TestHTTPSExpectedStatusCodeBoundaries(t *testing.T) {
	for _, code := range []int{200, 599} {
		item := Monitor{ExpectedStatusCode: &code}
		if err := validateHTTPSMonitorRequest(item, TLSModeNone); err != nil {
			t.Fatalf("status %d should be valid: %v", code, err)
		}
	}
	for _, code := range []int{100, 199} {
		item := Monitor{ExpectedStatusCode: &code}
		if err := validateHTTPSMonitorRequest(item, TLSModeNone); err == nil {
			t.Fatalf("status %d should be rejected", code)
		}
	}
}

// TestHTTPSDualStackAbsentFamiliesNameTheMissingAddresses pins the all-neutral
// truth table: two absent families are Down with the missing-address wording,
// never with the budget wording (which would blame a timeout that never ran).
func TestHTTPSDualStackAbsentFamiliesNameTheMissingAddresses(t *testing.T) {
	checker := HTTPSChecker{
		lookupIP: func(context.Context, string, string) ([]net.IP, error) {
			return nil, nil
		},
		dialContext: func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("an absent family must not be dialed")
			return nil, nil
		},
	}
	result := checker.Check(context.Background(), Monitor{Target: "http://family.test/", Timeout: time.Second, TLSMode: "none_dual"})
	if result.Status != StatusDown || !strings.Contains(result.Message, "no addresses found") {
		t.Fatalf("two absent families must be down with the missing-address reason: %s %q", result.Status, result.Message)
	}
	if strings.Contains(result.Message, "check budget exhausted") {
		t.Fatalf("an absent family must not name the budget: %q", result.Message)
	}
}

// TestHTTPSRedirectFailureKeepsTLSMetadata proves the certificate metadata is
// captured before the redirect early-return: the family that fails its
// assertion still contributes the earliest expiry to the dual aggregate.
func TestHTTPSRedirectFailureKeepsTLSMetadata(t *testing.T) {
	laterCert, _ := mailTestCertificateExpiringIn(t, 30*24*time.Hour)
	earlierCert, earlierExpiry := mailTestCertificateExpiringIn(t, 5*24*time.Hour)

	upAddr := startHTTPSTestTLSListener(t, laterCert, http.StatusOK)
	redirectAddr := startHTTPSTestTLSListener(t, earlierCert, http.StatusMultipleChoices)

	checker := HTTPSChecker{
		lookupIP: func(context.Context, string, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")}, nil
		},
		dialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			addr := upAddr
			if network == "tcp6" {
				addr = redirectAddr
			}
			var dialer net.Dialer
			return dialer.DialContext(ctx, "tcp4", addr.String())
		},
	}
	result := checker.Check(context.Background(), Monitor{
		Target: "https://family.test/", Timeout: 2 * time.Second, TLSMode: "tls_insecure_dual",
	})
	if result.Status != StatusDegraded {
		t.Fatalf("one failed family next to a healthy one must be degraded: %s %q", result.Status, result.Message)
	}
	if !strings.Contains(result.Message, "unexpected redirect status 300") {
		t.Fatalf("message must keep the redirect failure: %q", result.Message)
	}
	if result.TLSNotAfter == nil || !result.TLSNotAfter.Equal(earlierExpiry) {
		t.Fatalf("TLSNotAfter = %v, want the failed family's earlier expiry %s", result.TLSNotAfter, earlierExpiry)
	}
}

// startHTTPSTestTLSListener serves one bare HTTP/1.1 response per connection
// with the given certificate and status code, without redirect handling.
func startHTTPSTestTLSListener(t *testing.T, cert tls.Certificate, status int) net.Addr {
	t.Helper()
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				reader := bufio.NewReader(conn)
				for {
					line, readErr := reader.ReadString('\n')
					if readErr != nil {
						return
					}
					if line == "\r\n" || line == "\n" {
						break
					}
				}
				_, _ = fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status, http.StatusText(status))
			}(conn)
		}
	}()
	return listener.Addr()
}

// TestHTTPDualStackTruthTable pins the shared dual-stack contract:
// U+any-N -> Up, U+F -> Degraded, F+anything -> Down "failed",
// N0+N0 -> Down "failed: no addresses found", Nb+Nb -> Down "budget".
func TestHTTPDualStackTruthTable(t *testing.T) {
	now := time.Now().UTC()
	up := httpFamilyAttempt{result: Result{Status: StatusUp, Latency: 5 * time.Millisecond}}
	degraded := httpFamilyAttempt{result: Result{Status: StatusDegraded, Latency: 5 * time.Millisecond}}
	failed := httpFamilyAttempt{result: Result{Status: StatusDown, Latency: 5 * time.Millisecond, Message: "dial failed"}}
	absent := httpFamilyAttempt{
		neutral:     true,
		noAddresses: true,
		result:      Result{Status: StatusUnknown, Message: "no resolved addresses for this family"},
	}
	cut := httpFamilyAttempt{
		neutral:    true,
		contextCut: true,
		result:     Result{Status: StatusUnknown, Message: neutralReasonBudget},
	}

	tests := []struct {
		name    string
		v4, v6  httpFamilyAttempt
		want    Status
		message string
		absent  string
	}{
		{"up plus absent", up, absent, StatusUp, "dual stack ok", ""},
		{"up plus cut", up, cut, StatusUp, "dual stack ok", ""},
		{"up plus failed", up, failed, StatusDegraded, "dual stack degraded", ""},
		{"degraded plus absent", degraded, absent, StatusDegraded, "dual stack degraded", ""},
		{"degraded plus failed", degraded, failed, StatusDegraded, "dual stack degraded", ""},
		{"failed plus absent", failed, absent, StatusDown, "dual stack failed", ""},
		{"failed plus cut", failed, cut, StatusDown, "dual stack failed", ""},
		{"failed plus failed", failed, failed, StatusDown, "dual stack failed", ""},
		{"absent plus absent", absent, absent, StatusDown, "failed: no addresses found", "check budget exhausted"},
		{"cut plus cut", cut, cut, StatusDown, "dual stack check budget exhausted", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := aggregateHTTPDualStack(1, now, now, "HTTP", tc.v4, tc.v6)
			if result.Status != tc.want {
				t.Fatalf("status = %s, want %s (message %q)", result.Status, tc.want, result.Message)
			}
			if !strings.Contains(result.Message, tc.message) {
				t.Fatalf("message %q does not contain %q", result.Message, tc.message)
			}
			if tc.absent != "" && strings.Contains(result.Message, tc.absent) {
				t.Fatalf("message %q must not contain %q", result.Message, tc.absent)
			}
		})
	}
}

// TestHTTPSRedirectPolicyViolationKeepsTLSMetadata proves a refused redirect hop keeps its
// certificate: Go returns the previous response together with the CheckRedirect error, and a
// https->http downgrade or a too long chain must still contribute the expiry to the aggregate.
func TestHTTPSRedirectPolicyViolationKeepsTLSMetadata(t *testing.T) {
	t.Run("downgrade refused", func(t *testing.T) {
		var downgradeHits atomic.Int32
		plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			downgradeHits.Add(1)
			_, _ = w.Write([]byte("insecure"))
		}))
		defer plain.Close()
		tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plain.URL, http.StatusFound)
		}))
		defer tlsServer.Close()

		result := HTTPSChecker{}.Check(context.Background(), Monitor{
			Target: tlsServer.URL, Timeout: 2 * time.Second, TLSMode: TLSModeSTARTTLS,
		})
		if result.Status != StatusDown || !strings.Contains(result.Message, "downgrade") {
			t.Fatalf("expected refused downgrade, got %s %q", result.Status, result.Message)
		}
		if downgradeHits.Load() != 0 {
			t.Fatal("downgrade target was contacted")
		}
		if result.TLSNotAfter == nil || result.TLSDaysRemaining == nil {
			t.Fatalf("refused downgrade lost its certificate: %#v", result)
		}
		if result.HTTPStatusCode == nil || *result.HTTPStatusCode != http.StatusFound {
			t.Fatalf("refused downgrade lost its status: %v", result.HTTPStatusCode)
		}
	})

	t.Run("hop cap keeps the last certificate", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			current, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
			http.Redirect(w, r, fmt.Sprintf("/%d", current+1), http.StatusFound)
		}))
		defer srv.Close()

		result := HTTPSChecker{}.Check(context.Background(), Monitor{
			Target: srv.URL + "/0", Timeout: 2 * time.Second, TLSMode: TLSModeSTARTTLS,
		})
		if result.Status != StatusDown || !strings.Contains(result.Message, "redirect hops") {
			t.Fatalf("expected the five-hop cap, got %s %q", result.Status, result.Message)
		}
		if result.TLSNotAfter == nil || result.TLSDaysRemaining == nil {
			t.Fatalf("hop-capped chain lost its certificate: %#v", result)
		}
	})
}

func TestHTTPSCheckerRedirectUsesEarliestCertificate(t *testing.T) {
	earlyCert, earlyExpiry := mailTestCertificateExpiringIn(t, 5*24*time.Hour)
	lateCert, _ := mailTestCertificateExpiringIn(t, 30*24*time.Hour)
	start := func(cert tls.Certificate, handler http.Handler) *httptest.Server {
		t.Helper()
		srv := httptest.NewUnstartedServer(handler)
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv
	}

	final := start(lateCert, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	initial := start(earlyCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, final.URL, http.StatusFound)
	}))

	result := HTTPSChecker{}.Check(context.Background(), Monitor{
		Target: initial.URL, Timeout: 2 * time.Second, TLSMode: TLSModeTLSInsecure,
		CertWarningDays: 7,
	})
	if result.Status != StatusDegraded || !strings.Contains(result.Message, "certificate expires") {
		t.Fatalf("the earliest redirect certificate must control the warning: %s %q", result.Status, result.Message)
	}
	if result.TLSNotAfter == nil || !result.TLSNotAfter.Equal(earlyExpiry) {
		t.Fatalf("TLSNotAfter = %v, want initial hop expiry %s", result.TLSNotAfter, earlyExpiry)
	}
}

func TestHTTPSTLSOnlyDoesNotFollowRedirects(t *testing.T) {
	start := func(cert tls.Certificate, handler http.Handler) *httptest.Server {
		t.Helper()
		srv := httptest.NewUnstartedServer(handler)
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv
	}

	t.Run("HTTPS redirect", func(t *testing.T) {
		initialCert, initialExpiry := mailTestCertificateExpiringIn(t, 30*24*time.Hour)
		finalCert, _ := mailTestCertificateExpiringIn(t, 60*24*time.Hour)
		var finalHits atomic.Int32
		final := start(finalCert, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			finalHits.Add(1)
			_, _ = w.Write([]byte("final"))
		}))
		initial := start(initialCert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, final.URL, http.StatusFound)
		}))

		result := HTTPSChecker{}.Check(context.Background(), Monitor{
			Target: initial.URL, Timeout: 2 * time.Second,
			TLSMode: TLSModeTLSInsecure, CheckMode: CheckModeTLS,
		})
		if result.Status != StatusUp || !strings.Contains(result.Message, "TLS ok") {
			t.Fatalf("TLS-only must evaluate the configured host: %s %q", result.Status, result.Message)
		}
		if finalHits.Load() != 0 {
			t.Fatal("TLS-only followed an HTTPS redirect")
		}
		if result.TLSNotAfter == nil || !result.TLSNotAfter.Equal(initialExpiry) {
			t.Fatalf("TLSNotAfter = %v, want configured host expiry %s", result.TLSNotAfter, initialExpiry)
		}
	})

	t.Run("HTTP downgrade", func(t *testing.T) {
		cert, expiry := mailTestCertificateExpiringIn(t, 30*24*time.Hour)
		plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("plain"))
		}))
		defer plain.Close()
		initial := start(cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plain.URL, http.StatusFound)
		}))

		result := HTTPSChecker{}.Check(context.Background(), Monitor{
			Target: initial.URL, Timeout: 2 * time.Second,
			TLSMode: TLSModeTLSInsecure, CheckMode: CheckModeTLS,
		})
		if result.Status != StatusUp || !strings.Contains(result.Message, "TLS ok") {
			t.Fatalf("a redirect must not invalidate the configured host certificate: %s %q", result.Status, result.Message)
		}
		if result.TLSNotAfter == nil || !result.TLSNotAfter.Equal(expiry) {
			t.Fatalf("TLSNotAfter = %v, want configured host expiry %s", result.TLSNotAfter, expiry)
		}
	})
}

// TestHTTPSTLSOnlyIgnoresHTTPFailures pins the CheckMode tls contract (https_assert.go): HTTP
// status and body semantics are ignored, so a final 3xx, an oversized body or a failing body read
// still report the certificate's health. The same servers stay Down in HTTP mode.
func TestHTTPSTLSOnlyIgnoresHTTPFailures(t *testing.T) {
	t.Run("final redirect without location", func(t *testing.T) {
		cert, notAfter := mailTestCertificateExpiringIn(t, 30*24*time.Hour)
		addr := startHTTPSTestTLSListener(t, cert, http.StatusFound)
		expected := http.StatusOK
		result := HTTPSChecker{}.Check(context.Background(), Monitor{
			Target: "https://" + addr.String() + "/", Timeout: 2 * time.Second,
			TLSMode: TLSModeTLSInsecure, CheckMode: CheckModeTLS,
			CertWarningDays: 7, ExpectedStatusCode: &expected,
		})
		if result.Status != StatusUp {
			t.Fatalf("TLS-only must ignore a 302 without Location: %s %q", result.Status, result.Message)
		}
		if result.TLSNotAfter == nil || !result.TLSNotAfter.Equal(notAfter) {
			t.Fatalf("TLSNotAfter = %v, want %s", result.TLSNotAfter, notAfter)
		}
		if !strings.Contains(result.Message, "TLS ok") {
			t.Fatalf("TLS-only message = %q", result.Message)
		}
		if result.HTTPStatusCode == nil || *result.HTTPStatusCode != http.StatusFound {
			t.Fatalf("TLS-only must keep the observed status: %v", result.HTTPStatusCode)
		}
	})

	oversized := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("x"), maxHTTPSBodyBytes+1))
	}))
	defer oversized.Close()
	truncated := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("short"))
	}))
	defer truncated.Close()

	for _, tt := range []struct {
		name    string
		url     string
		wantMsg string
	}{
		{name: "oversized body", url: oversized.URL, wantMsg: "response body exceeds 1 MiB"},
		{name: "body read error", url: truncated.URL, wantMsg: "response read failed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tlsOnly := HTTPSChecker{}.Check(context.Background(), Monitor{
				Target: tt.url, Timeout: 2 * time.Second,
				TLSMode: TLSModeTLSInsecure, CheckMode: CheckModeTLS,
			})
			if tlsOnly.Status != StatusUp {
				t.Fatalf("TLS-only must ignore the body: %s %q", tlsOnly.Status, tlsOnly.Message)
			}
			if tlsOnly.TLSNotAfter == nil || tlsOnly.TLSDaysRemaining == nil {
				t.Fatalf("TLS-only lost its certificate metadata: %#v", tlsOnly)
			}
			if !strings.Contains(tlsOnly.Message, "TLS ok") {
				t.Fatalf("TLS-only message = %q", tlsOnly.Message)
			}

			// The same response still fails the full HTTP check.
			full := HTTPSChecker{}.Check(context.Background(), Monitor{
				Target: tt.url, Timeout: 2 * time.Second, TLSMode: TLSModeTLSInsecure,
			})
			if full.Status != StatusDown || !strings.Contains(full.Message, tt.wantMsg) {
				t.Fatalf("HTTP mode must still fail: %s %q", full.Status, full.Message)
			}
		})
	}
}
