package monitor

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

func TestBuildPrometheusQueryURL(t *testing.T) {
	got, err := buildPrometheusQueryURL("http://prom.example:9090", "up")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "/api/v1/query?") || !strings.Contains(got, "query=up") {
		t.Fatalf("unexpected URL %q", got)
	}

	got, err = buildPrometheusQueryURL("http://prom.example:9090/api/v1/query?query=old", "up{job=\"api\"}")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "query=up") || strings.Contains(got, "query=old") {
		t.Fatalf("expected query override, got %q", got)
	}

	if _, err := buildPrometheusQueryURL("http://prom.example:9090", ""); err == nil {
		t.Fatal("expected missing query error")
	}
	if _, err := buildPrometheusQueryURL("http://:9090", "up"); err == nil {
		t.Fatal("expected empty hostname error")
	}
	if err := validateHTTPSMonitorScheme("http://:9090", TLSModeNone); err == nil {
		t.Fatal("expected shared validation to reject an empty hostname")
	}
}

func TestPrometheusCheckerVectorThreshold(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/query" {
			http.NotFound(w, r)
			return
		}
		if got := r.URL.Query().Get("query"); got != `up{job="api"}` {
			t.Errorf("query=%q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"job":"api"},"value":[1,"1"]}]}}`))
	}))
	defer srv.Close()

	ok := (PrometheusChecker{}).Check(context.Background(), Monitor{
		ID:                1,
		Kind:              KindPrometheus,
		Target:            srv.URL,
		Timeout:           2 * time.Second,
		TLSMode:           TLSModeNone,
		PromQuery:         `up{job="api"}`,
		PromExpectedValue: "1",
		PromComparison:    "eq",
	})
	if ok.Status != StatusUp {
		t.Fatalf("expected up, got %s %q", ok.Status, ok.Message)
	}

	fail := (PrometheusChecker{}).Check(context.Background(), Monitor{
		ID:                1,
		Kind:              KindPrometheus,
		Target:            srv.URL,
		Timeout:           2 * time.Second,
		TLSMode:           TLSModeNone,
		PromQuery:         `up{job="api"}`,
		PromExpectedValue: "0",
		PromComparison:    "eq",
	})
	if fail.Status != StatusDown || !strings.Contains(fail.Message, "not eq") {
		t.Fatalf("expected threshold failure, got %s %q", fail.Status, fail.Message)
	}
}

func TestPrometheusCheckerScalarAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("query") {
		case "scalar_ok":
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"scalar","result":[1,"42.5"]}}`))
		case "empty":
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
		default:
			_, _ = w.Write([]byte(`{"status":"error","errorType":"bad_data","error":"invalid query"}`))
		}
	}))
	defer srv.Close()

	ok := (PrometheusChecker{}).Check(context.Background(), Monitor{
		Kind: KindPrometheus, Target: srv.URL, Timeout: time.Second, TLSMode: TLSModeNone,
		PromQuery: "scalar_ok", PromExpectedValue: "40", PromComparison: "gt",
	})
	if ok.Status != StatusUp {
		t.Fatalf("scalar: %s %q", ok.Status, ok.Message)
	}

	empty := (PrometheusChecker{}).Check(context.Background(), Monitor{
		Kind: KindPrometheus, Target: srv.URL, Timeout: time.Second, TLSMode: TLSModeNone,
		PromQuery: "empty", PromExpectedValue: "1", PromComparison: "eq",
	})
	if empty.Status != StatusDown || !strings.Contains(empty.Message, "returned 0 samples, expected exactly one") {
		t.Fatalf("empty: %s %q", empty.Status, empty.Message)
	}

	apiErr := (PrometheusChecker{}).Check(context.Background(), Monitor{
		Kind: KindPrometheus, Target: srv.URL, Timeout: time.Second, TLSMode: TLSModeNone,
		PromQuery: "boom", PromExpectedValue: "1", PromComparison: "eq",
	})
	if apiErr.Status != StatusDown || !strings.Contains(apiErr.Message, "bad_data") {
		t.Fatalf("api error: %s %q", apiErr.Status, apiErr.Message)
	}
}

func TestPrometheusCheckerRejectsInvalidSamples(t *testing.T) {
	tests := []struct {
		name     string
		body     string
		expected string
		want     string
	}{
		{
			name:     "multiple vector samples",
			body:     `{"status":"success","data":{"resultType":"vector","result":[{"value":[1,"1"]},{"value":[2,"0"]}]}}`,
			expected: "1",
			want:     "prometheus query returned 2 samples, expected exactly one",
		},
		{
			name:     "NaN sample",
			body:     `{"status":"success","data":{"resultType":"scalar","result":[1,"NaN"]}}`,
			expected: "1",
			want:     "finite",
		},
		{
			name:     "positive infinite sample",
			body:     `{"status":"success","data":{"resultType":"scalar","result":[1,"+Inf"]}}`,
			expected: "1",
			want:     "finite",
		},
		{
			name:     "negative infinite sample",
			body:     `{"status":"success","data":{"resultType":"scalar","result":[1,"-Inf"]}}`,
			expected: "1",
			want:     "finite",
		},
		{
			name:     "string result",
			body:     `{"status":"success","data":{"resultType":"string","result":[1,"1"]}}`,
			expected: "1",
			want:     "string results are not supported",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tt.body))
			}))
			defer srv.Close()
			result := (PrometheusChecker{}).Check(context.Background(), Monitor{
				Target: srv.URL, Timeout: time.Second, TLSMode: TLSModeNone,
				PromQuery: "up", PromExpectedValue: tt.expected, PromComparison: "ne",
			})
			if result.Status != StatusDown || !strings.Contains(result.Message, tt.want) {
				t.Fatalf("status=%s message=%q, want substring %q", result.Status, result.Message, tt.want)
			}
		})
	}

	for _, expected := range []string{"NaN", "+Inf", "-Inf"} {
		t.Run("non-finite expected "+expected, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"scalar","result":[1,"1"]}}`))
			}))
			defer srv.Close()
			result := (PrometheusChecker{}).Check(context.Background(), Monitor{
				Target: srv.URL, Timeout: time.Second, TLSMode: TLSModeNone,
				PromQuery: "up", PromExpectedValue: expected, PromComparison: "ne",
			})
			if result.Status != StatusDown || !strings.Contains(result.Message, "finite") {
				t.Fatalf("status=%s message=%q", result.Status, result.Message)
			}
		})
	}
}

func TestPrometheusCheckerRedirectAndStrictStatus(t *testing.T) {
	var finalHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("query") {
		case "redirect":
			http.Redirect(w, r, "/api/v1/query?query=final", http.StatusFound)
		case "malformed":
			w.Header().Set("Location", "://bad?token=SECRET")
			w.WriteHeader(http.StatusFound)
		case "final":
			finalHits.Add(1)
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"scalar","result":[1,"1"]}}`))
		case "partial":
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"scalar","result":[1,"1"]}}`))
		default:
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"scalar","result":[1,"1"]}}`))
		}
	}))
	defer srv.Close()

	redirected := (PrometheusChecker{}).Check(context.Background(), Monitor{
		Target: srv.URL, Timeout: time.Second, TLSMode: TLSModeNone, PromQuery: "redirect",
	})
	if redirected.Status != StatusDown || !strings.Contains(redirected.Message, "prometheus query redirected") {
		t.Fatalf("redirect should fail: %s %q", redirected.Status, redirected.Message)
	}
	if finalHits.Load() != 0 {
		t.Fatal("redirect target was contacted")
	}
	malformed := (PrometheusChecker{}).Check(context.Background(), Monitor{
		Target: srv.URL, Timeout: time.Second, TLSMode: TLSModeNone, PromQuery: "malformed",
	})
	if malformed.Status != StatusDown || !strings.Contains(malformed.Message, "prometheus query redirected") || strings.Contains(malformed.Message, "SECRET") {
		t.Fatalf("malformed redirect should fail without leaking Location: %s %q", malformed.Status, malformed.Message)
	}
	partial := (PrometheusChecker{}).Check(context.Background(), Monitor{
		Target: srv.URL, Timeout: time.Second, TLSMode: TLSModeNone, PromQuery: "partial",
	})
	if partial.Status != StatusDown || !strings.Contains(partial.Message, "prometheus HTTP 206") {
		t.Fatalf("non-200 response should fail: %s %q", partial.Status, partial.Message)
	}
}

func TestPrometheusCheckerErrorRedactionAndAPITextBounds(t *testing.T) {
	checker := PrometheusChecker{dialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("dial failed")
	}}
	result := checker.Check(context.Background(), Monitor{
		Target:  "http://user:password@127.0.0.1:9090?access_token=SECRET#fragment",
		Timeout: time.Second, TLSMode: TLSModeNone, PromQuery: "up",
	})
	for _, secret := range []string{"SECRET", "password", "user@", "fragment"} {
		if strings.Contains(result.Message, secret) {
			t.Fatalf("message leaked %q: %q", secret, result.Message)
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"error","errorType":"bad_data\n","error":"Get \"http://example.test/api/v1/query?access_token=SECRET#fragment\": ` + strings.Repeat("x", 600) + `"}`))
	}))
	defer srv.Close()
	apiErr := (PrometheusChecker{}).Check(context.Background(), Monitor{
		Target: srv.URL, Timeout: time.Second, TLSMode: TLSModeNone, PromQuery: "up",
	})
	if strings.Contains(apiErr.Message, "SECRET") || strings.Contains(apiErr.Message, "fragment") || strings.ContainsAny(apiErr.Message, "\n\r\x00") {
		t.Fatalf("unsafe API error message: %q", apiErr.Message)
	}
	if utf8.RuneCountInString(apiErr.Message) > 256 || !strings.Contains(apiErr.Message, "…") {
		t.Fatalf("API error message was not bounded to 256 characters: %d %q", utf8.RuneCountInString(apiErr.Message), apiErr.Message)
	}
}

func TestPrometheusCheckerBodyLimitAndReadError(t *testing.T) {
	t.Run("over one MiB", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(bytes.Repeat([]byte("x"), maxPrometheusBodyBytes+1))
		}))
		defer srv.Close()
		result := (PrometheusChecker{}).Check(context.Background(), Monitor{
			Target: srv.URL, Timeout: 2 * time.Second, TLSMode: TLSModeNone, PromQuery: "up",
		})
		if result.Status != StatusDown || !strings.Contains(result.Message, "response body exceeds 1 MiB") {
			t.Fatalf("status=%s message=%q", result.Status, result.Message)
		}
	})
	t.Run("read error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100")
			_, _ = w.Write([]byte("short"))
		}))
		defer srv.Close()
		result := (PrometheusChecker{}).Check(context.Background(), Monitor{
			Target: srv.URL, Timeout: time.Second, TLSMode: TLSModeNone, PromQuery: "up",
		})
		if result.Status != StatusDown || !strings.Contains(result.Message, "prometheus response read failed") {
			t.Fatalf("status=%s message=%q", result.Status, result.Message)
		}
	})
}

func TestPrometheusCheckerHonorsAddressFamily(t *testing.T) {
	var dialedNetwork atomic.Value
	checker := PrometheusChecker{dialContext: func(_ context.Context, network, _ string) (net.Conn, error) {
		dialedNetwork.Store(network)
		return nil, errors.New("dial failed")
	}}
	result := checker.Check(context.Background(), Monitor{
		Target: "http://family.test", Timeout: time.Second, TLSMode: "none_ipv6", PromQuery: "up",
	})
	if result.Status != StatusDown || dialedNetwork.Load() != "tcp6" {
		t.Fatalf("IPv6 mode dialed %v: %s %q", dialedNetwork.Load(), result.Status, result.Message)
	}

	var literalDials atomic.Int32
	literalChecker := PrometheusChecker{dialContext: func(context.Context, string, string) (net.Conn, error) {
		literalDials.Add(1)
		return nil, errors.New("must not dial")
	}}
	literal := literalChecker.Check(context.Background(), Monitor{
		Target: "http://127.0.0.1", Timeout: time.Second, TLSMode: "none_ipv6", PromQuery: "up",
	})
	if literal.Status != StatusDown || !strings.Contains(literal.Message, "family") || literalDials.Load() != 0 {
		t.Fatalf("literal family mismatch should fail locally: %s %q dials=%d", literal.Status, literal.Message, literalDials.Load())
	}
}

func TestPrometheusCheckerDualStackMissingFamilyIsNeutral(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"scalar","result":[1,"1"]}}`))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	checker := PrometheusChecker{
		lookupIP: func(context.Context, string, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("192.0.2.1")}, nil
		},
		dialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if network != "tcp4" {
				return nil, errors.New("missing family must not be dialed")
			}
			var dialer net.Dialer
			return dialer.DialContext(ctx, "tcp4", addr)
		},
	}
	result := checker.Check(context.Background(), Monitor{
		Target: "http://family.test", Timeout: time.Second, TLSMode: "none_dual", PromQuery: "up",
	})
	if result.Status != StatusUp || !strings.Contains(result.Message, "IPv6 n/a") {
		t.Fatalf("status=%s message=%q", result.Status, result.Message)
	}
}

func TestPrometheusCheckerDualStackOwnTimeoutIsFamilyFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"scalar","result":[1,"1"]}}`))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	checker := PrometheusChecker{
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
	result := checker.Check(context.Background(), Monitor{
		Target: "http://family.test", Timeout: 100 * time.Millisecond, TLSMode: "none_dual", PromQuery: "up",
	})
	if result.Status != StatusDegraded || strings.Contains(result.Message, "IPv6 n/a") {
		t.Fatalf("resolved family that used the monitor timeout must fail: %s %q", result.Status, result.Message)
	}
}

func TestNormalizePromComparison(t *testing.T) {
	if got := NormalizePromComparison(""); got != PromComparisonEQ {
		t.Fatalf("default = %q", got)
	}
	if got := NormalizePromComparison(">="); got != PromComparisonGTE {
		t.Fatalf("gte = %q", got)
	}
	if IsValidPromComparison("nope") {
		t.Fatal("expected invalid")
	}
}
