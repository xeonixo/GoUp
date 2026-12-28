package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"goup/internal/monitor"
	"goup/internal/notify/route"
	store "goup/internal/store/sqlite"
)

type stubStore struct {
	endpoints []store.WebhookEndpoint
}

func (s stubStore) ListWebhookEndpoints(context.Context) ([]store.WebhookEndpoint, error) {
	return s.endpoints, nil
}

type stubSecrets struct {
	secret   string
	previous string
	expires  *time.Time
}

func (s stubSecrets) GetTenantNotificationEndpointSigningSecrets(context.Context, int64, int64, string) (store.TenantNotificationEndpointSigningSecrets, error) {
	out := store.TenantNotificationEndpointSigningSecrets{Current: s.secret}
	if strings.TrimSpace(s.previous) != "" {
		out.Previous = s.previous
		out.PreviousExpiresAt = s.expires
		out.PreviousGraceActive = s.expires == nil || !s.expires.Before(time.Now().UTC())
	}
	return out, nil
}

func TestValidateTargetURL(t *testing.T) {
	t.Setenv("GOUP_ALLOW_PRIVATE_INTEGRATIONS", "false")

	if _, err := ValidateTargetURL("http://example.com/hook"); err == nil {
		t.Fatalf("expected http url to be rejected")
	}
	if _, err := ValidateTargetURL("https://user:pass@example.com/hook"); err == nil {
		t.Fatalf("expected credentialed url to be rejected")
	}

	blocked := []string{
		"https://127.0.0.1/hook",
		"https://[::1]/hook",
		"https://10.0.0.5/hook",
		"https://192.168.1.10/hook",
		"https://169.254.169.254/hook",
		"https://100.100.100.200/hook",
		"https://localhost/hook",
		"https://foo.localhost/hook",
	}
	for _, raw := range blocked {
		if _, err := ValidateTargetURL(raw); err == nil {
			t.Fatalf("expected %q to be rejected", raw)
		}
	}

	if _, err := ValidateTargetURL("https://example.com/hook"); err != nil {
		t.Fatalf("expected public https url to be accepted: %v", err)
	}
}

func TestValidateTargetURLPrivateIntegrationsOptIn(t *testing.T) {
	t.Setenv("GOUP_ALLOW_PRIVATE_INTEGRATIONS", "true")

	if _, err := ValidateTargetURL("https://10.0.0.5/hook"); err != nil {
		t.Fatalf("private literal should be allowed when opted in: %v", err)
	}
	if _, err := ValidateTargetURL("https://localhost/hook"); err != nil {
		t.Fatalf("localhost should be allowed when opted in: %v", err)
	}
	// Metadata / AlwaysBlocked stays refused even with the opt-in.
	for _, raw := range []string{
		"https://169.254.169.254/hook",
		"https://100.100.100.200/hook",
		"https://[fd00:ec2::254]/hook",
	} {
		if _, err := ValidateTargetURL(raw); err == nil {
			t.Fatalf("expected metadata %q to stay blocked", raw)
		}
	}
}

func TestSignPayload(t *testing.T) {
	secret := "secret"
	timestamp := "2026-05-05T12:00:00Z"
	body := []byte(`{"ok":true}`)
	got := signPayload(secret, timestamp, body)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	want := "v1=" + hex.EncodeToString(mac.Sum(nil))
	if got != want {
		t.Fatalf("signature mismatch: got %q want %q", got, want)
	}
}

func TestNotifyAllDeliversSignedPayload(t *testing.T) {
	requests := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if got := r.Header.Get("X-GoUp-Event"); got != EventType {
			t.Fatalf("unexpected event header %q", got)
		}
		if got := r.Header.Get("X-GoUp-Signature"); !strings.HasPrefix(got, "v1=") {
			t.Fatalf("missing signature header: %q", got)
		}
		var payload payload
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		if payload.Monitor.Name != "API" {
			t.Fatalf("unexpected payload monitor: %+v", payload.Monitor)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	notifier := NewNotifier(
		stubStore{endpoints: []store.WebhookEndpoint{{
			ID:             7,
			Name:           "Primary",
			Enabled:        true,
			URL:            server.URL,
			TimeoutSeconds: 5,
		}}},
		stubSecrets{secret: "secret"},
		3,
	)
	notifier.now = func() time.Time { return time.Date(2026, 5, 5, 12, 0, 0, 0, time.UTC) }
	notifier.validateURL = func(raw string) (*url.URL, error) {
		return url.Parse(raw)
	}
	notifier.newHTTPClient = func(timeout time.Duration) *http.Client {
		client := server.Client()
		client.Timeout = timeout
		return client
	}

	results, err := notifier.NotifyAll(context.Background(), monitor.Transition{
		Monitor:      monitor.Monitor{ID: 11, Name: "API", Kind: monitor.KindHTTPS, Target: "https://api.example.com/health"},
		Previous:     monitor.StatusDown,
		Current:      monitor.StatusUp,
		CheckedAt:    time.Date(2026, 5, 5, 11, 59, 0, 0, time.UTC),
		ResultDetail: "ok",
	})
	if err != nil {
		t.Fatalf("notify all: %v", err)
	}
	if len(results) != 1 || results[0].Error != nil {
		t.Fatalf("unexpected results: %+v", results)
	}
	if requests != 1 {
		t.Fatalf("expected one request, got %d", requests)
	}
}

func TestSendTestUsesTestEventType(t *testing.T) {
	requests := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if got := r.Header.Get("X-GoUp-Event"); got != TestEventType {
			t.Fatalf("unexpected event header %q", got)
		}
		var payload payload
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		if payload.EventType != TestEventType {
			t.Fatalf("unexpected payload event type %q", payload.EventType)
		}
		if payload.Monitor.Name != "GoUp Webhook Test" {
			t.Fatalf("unexpected test payload monitor: %+v", payload.Monitor)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	notifier := NewNotifier(
		stubStore{endpoints: []store.WebhookEndpoint{{
			ID:             9,
			Name:           "Primary",
			Enabled:        true,
			URL:            server.URL,
			TimeoutSeconds: 5,
		}}},
		stubSecrets{secret: "secret"},
		44,
	)
	notifier.now = func() time.Time { return time.Date(2026, 5, 5, 13, 0, 0, 0, time.UTC) }
	notifier.validateURL = func(raw string) (*url.URL, error) {
		return url.Parse(raw)
	}
	notifier.newHTTPClient = func(timeout time.Duration) *http.Client {
		client := server.Client()
		client.Timeout = timeout
		return client
	}

	if err := notifier.SendTest(context.Background(), 9, "prod"); err != nil {
		t.Fatalf("send test: %v", err)
	}
	if requests != 1 {
		t.Fatalf("expected one request, got %d", requests)
	}
}

func TestNotifyAllSkipsUnmatchedRoutes(t *testing.T) {
	requests := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	mustRoute := func(configJSON string) route.Route {
		t.Helper()
		rt, err := route.Parse([]byte(configJSON))
		if err != nil {
			t.Fatal(err)
		}
		return rt
	}

	notifier := NewNotifier(
		stubStore{endpoints: []store.WebhookEndpoint{
			{
				ID: 1, Enabled: true, URL: server.URL,
				Route: mustRoute(`{"route":{"groups":["prod"],"severities":["down"]}}`),
			},
			{
				ID: 2, Enabled: true, URL: server.URL,
				Route: mustRoute(`{"route":{"groups":["edge"]}}`),
			},
			{ID: 3, Enabled: false, URL: server.URL},
		}},
		stubSecrets{secret: "secret"},
		3,
	)
	notifier.validateURL = func(raw string) (*url.URL, error) { return url.Parse(raw) }
	notifier.newHTTPClient = func(time.Duration) *http.Client { return server.Client() }

	results, err := notifier.NotifyAll(context.Background(), monitor.Transition{
		Monitor:  monitor.Monitor{ID: 11, Name: "API", Group: "prod"},
		Previous: monitor.StatusUp, Current: monitor.StatusDown,
		CheckedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("notify all: %v", err)
	}
	if len(results) != 1 || results[0].EndpointID != 1 || results[0].Error != nil {
		t.Fatalf("unexpected results: %+v", results)
	}
	if requests != 1 {
		t.Fatalf("expected one delivery, got %d", requests)
	}

	results, err = notifier.NotifyAll(context.Background(), monitor.Transition{
		Monitor:  monitor.Monitor{ID: 11, Name: "API", Group: "other"},
		Previous: monitor.StatusUp, Current: monitor.StatusDown,
		CheckedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("filtered notify: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected all routes filtered, got %+v", results)
	}
}

func TestVerifySignatureAcceptsCurrentOrPreviousDuringGrace(t *testing.T) {
	timestamp := "2026-05-05T12:00:00Z"
	body := []byte(`{"ok":true}`)
	current := "current-secret-value"
	previous := "previous-secret-value"
	expires := time.Now().UTC().Add(time.Hour)

	secrets := store.TenantNotificationEndpointSigningSecrets{
		Current:             current,
		Previous:            previous,
		PreviousExpiresAt:   &expires,
		PreviousGraceActive: true,
	}
	if err := VerifySignature(secrets, timestamp, body, signPayload(current, timestamp, body)); err != nil {
		t.Fatalf("current secret should verify: %v", err)
	}
	if err := VerifySignature(secrets, timestamp, body, signPayload(previous, timestamp, body)); err != nil {
		t.Fatalf("previous secret should verify during grace: %v", err)
	}
	if err := VerifySignature(secrets, timestamp, body, signPayload("other", timestamp, body)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("unexpected secret err=%v", err)
	}

	expired := time.Now().UTC().Add(-time.Minute)
	expiredSecrets := store.TenantNotificationEndpointSigningSecrets{
		Current:             current,
		Previous:            previous,
		PreviousExpiresAt:   &expired,
		PreviousGraceActive: false,
	}
	if err := VerifySignature(expiredSecrets, timestamp, body, signPayload(previous, timestamp, body)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expired previous should be rejected, err=%v", err)
	}
}

func TestGenerateAndValidateSigningSecret(t *testing.T) {
	secret, err := GenerateSigningSecret()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if !strings.HasPrefix(secret, signingSecretPrefix) {
		t.Fatalf("unexpected prefix: %q", secret)
	}
	if err := ValidateSigningSecret(secret); err != nil {
		t.Fatalf("generated secret should validate: %v", err)
	}
	if err := ValidateSigningSecret("short"); err == nil {
		t.Fatalf("expected short secret to be rejected")
	}
	if err := ValidateSigningSecret("1234567890123456"); err != nil {
		t.Fatalf("16-char secret should pass: %v", err)
	}
}

func TestReminderUsesReminderEventAndOutageFields(t *testing.T) {
	var gotEvent string
	var got payload
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotEvent = r.Header.Get("X-GoUp-Event")
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	notifier := NewNotifier(stubStore{endpoints: []store.WebhookEndpoint{{ID: 7, Enabled: true, URL: server.URL}}}, stubSecrets{secret: "s"}, 3)
	notifier.validateURL = func(raw string) (*url.URL, error) { return url.Parse(raw) }
	notifier.newHTTPClient = func(time.Duration) *http.Client { return server.Client() }

	transition := monitor.Transition{
		Monitor:  monitor.Monitor{ID: 11, Name: "API"},
		Previous: monitor.StatusDown, Current: monitor.StatusDown,
		CheckedAt: time.Now(), Reminder: true, OutageDuration: 135 * time.Minute,
	}
	if _, err := notifier.NotifyAll(context.Background(), transition); err != nil {
		t.Fatal(err)
	}
	if gotEvent != ReminderEvent || got.EventType != ReminderEvent {
		t.Fatalf("event header/body = %q/%q, want %q", gotEvent, got.EventType, ReminderEvent)
	}
	if !got.Transition.Reminder || got.Transition.OutageSeconds != 135*60 {
		t.Fatalf("reminder fields = %+v", got.Transition)
	}
	// A queued retry goes through NotifyEndpoint and must keep the reminder event type.
	gotEvent = ""
	if err := notifier.NotifyEndpoint(context.Background(), 7, transition); err != nil || gotEvent != ReminderEvent {
		t.Fatalf("retry event = %q err=%v", gotEvent, err)
	}
}

// An alert queued for a webhook that was disabled since must end instead of being retried for hours.
func TestNotifyEndpointHasNoRecipientForDisabledWebhook(t *testing.T) {
	notifier := NewNotifier(stubStore{endpoints: []store.WebhookEndpoint{{ID: 7, URL: "https://example.com"}, {ID: 8, Enabled: true, URL: "https://example.com"}}}, stubSecrets{secret: "s"}, 3)
	if err := notifier.NotifyEndpoint(context.Background(), 7, monitor.Transition{}); !errors.Is(err, monitor.ErrNoRecipients) {
		t.Fatalf("disabled webhook: err = %v, want ErrNoRecipients", err)
	}
}

// A rate limited webhook must ask for the wait the server named instead of retrying at once.
func TestDeliverReportsRateLimitWait(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "42")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()

	notifier := NewNotifier(
		stubStore{endpoints: []store.WebhookEndpoint{{
			ID:             7,
			Name:           "Primary",
			Enabled:        true,
			URL:            server.URL,
			TimeoutSeconds: 5,
		}}},
		stubSecrets{secret: "secret"},
		3,
	)
	notifier.validateURL = func(raw string) (*url.URL, error) { return url.Parse(raw) }
	notifier.newHTTPClient = func(timeout time.Duration) *http.Client {
		client := server.Client()
		client.Timeout = timeout
		return client
	}

	results, err := notifier.NotifyAll(context.Background(), monitor.Transition{
		Monitor:   monitor.Monitor{ID: 11, Name: "API", Kind: monitor.KindHTTPS, Target: "https://api.example.com/health"},
		Previous:  monitor.StatusUp,
		Current:   monitor.StatusDown,
		CheckedAt: time.Now(),
	})
	if err != nil || len(results) != 1 {
		t.Fatalf("results = %+v, err = %v", results, err)
	}
	var later interface{ RetryAfter() time.Duration }
	if !errors.As(results[0].Error, &later) || later.RetryAfter() != 42*time.Second {
		t.Fatalf("err = %v, want a 42s wait", results[0].Error)
	}
}
