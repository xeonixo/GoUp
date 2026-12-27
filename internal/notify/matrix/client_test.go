package matrix

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newMatrixTestClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	return &Client{
		httpClient:    &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}},
		homeserverURL: server.URL,
		accessToken:   "token",
		roomID:        "!room:example.org",
	}
}

func TestSendFormattedPayload(t *testing.T) {
	t.Setenv("GOUP_ALLOW_PRIVATE_INTEGRATIONS", "true")

	var payloads []map[string]any
	client := newMatrixTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		payloads = append(payloads, payload)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"event_id":"$new"}`)
	})

	if err := client.SendMessage(context.Background(), "plain only"); err != nil {
		t.Fatalf("plain send: %v", err)
	}
	if eventID, err := client.SendFormatted(context.Background(), "plain body", "<b>plain body</b>"); err != nil {
		t.Fatalf("formatted send: %v", err)
	} else if eventID != "$new" {
		t.Fatalf("event id = %q, want $new", eventID)
	}

	if len(payloads) != 2 {
		t.Fatalf("payloads = %d, want 2", len(payloads))
	}
	if payloads[0]["format"] != nil || payloads[0]["formatted_body"] != nil {
		t.Fatalf("plain message must not set format fields: %v", payloads[0])
	}
	if payloads[0]["msgtype"] != "m.text" || payloads[0]["body"] != "plain only" {
		t.Fatalf("unexpected plain payload: %v", payloads[0])
	}
	if payloads[1]["format"] != "org.matrix.custom.html" {
		t.Fatalf("format = %v", payloads[1]["format"])
	}
	if payloads[1]["formatted_body"] != "<b>plain body</b>" || payloads[1]["body"] != "plain body" {
		t.Fatalf("unexpected formatted payload: %v", payloads[1])
	}
}

func TestEditFormattedPayload(t *testing.T) {
	t.Setenv("GOUP_ALLOW_PRIVATE_INTEGRATIONS", "true")

	var payload map[string]any
	client := newMatrixTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		fmt.Fprint(w, `{"event_id":"$edit"}`)
	})

	if err := client.EditFormatted(context.Background(), "$original", "recovered", "<b>recovered</b>"); err != nil {
		t.Fatalf("edit send: %v", err)
	}

	relates, ok := payload["m.relates_to"].(map[string]any)
	if !ok || relates["rel_type"] != "m.replace" || relates["event_id"] != "$original" {
		t.Fatalf("m.relates_to = %v", payload["m.relates_to"])
	}
	newContent, ok := payload["m.new_content"].(map[string]any)
	if !ok || newContent["body"] != "recovered" || newContent["formatted_body"] != "<b>recovered</b>" {
		t.Fatalf("m.new_content = %v", payload["m.new_content"])
	}
	if payload["body"] != "* recovered" {
		t.Fatalf("fallback body must carry the edit marker: %v", payload["body"])
	}

	if err := client.EditFormatted(context.Background(), "", "x", ""); err == nil {
		t.Fatal("edit without event id must fail")
	}
}

// The room ID must arrive exactly as configured. Encoded twice, the homeserver sees another room
// and answers 403.
func TestSendAddressesConfiguredRoom(t *testing.T) {
	t.Setenv("GOUP_ALLOW_PRIVATE_INTEGRATIONS", "true")
	for _, base := range []string{"", "/base"} {
		var path string
		client := newMatrixTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			path = r.URL.Path
			_, _ = fmt.Fprint(w, `{"event_id":"$1"}`)
		})
		client.homeserverURL += base
		if err := client.SendMessage(context.Background(), "hi"); err != nil {
			t.Fatal(err)
		}
		if want := base + "/_matrix/client/v3/rooms/!room:example.org/send/m.room.message/"; !strings.HasPrefix(path, want) {
			t.Fatalf("path = %q, want prefix %q", path, want)
		}
	}
}

// Synapse answers 429 with retry_after_ms; the dispatcher needs to know how long to wait.
func TestSendReportsRateLimitWait(t *testing.T) {
	t.Setenv("GOUP_ALLOW_PRIVATE_INTEGRATIONS", "true")
	for _, tc := range []struct {
		name string
		body string
		want time.Duration
	}{
		{"body", `{"errcode":"M_LIMIT_EXCEEDED","retry_after_ms":2500}`, 2500 * time.Millisecond},
		{"header", `{"errcode":"M_LIMIT_EXCEEDED"}`, 7 * time.Second},
	} {
		client := newMatrixTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, tc.body)
		})
		err := client.SendMessage(context.Background(), "hi")
		var later interface{ RetryAfter() time.Duration }
		if !errors.As(err, &later) || later.RetryAfter() != tc.want {
			t.Errorf("%s: err = %v, want a wait of %v", tc.name, err, tc.want)
		}
	}
}
