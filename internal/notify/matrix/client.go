package matrix

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"goup/internal/netguard"
	"goup/internal/notify/delivery"
)

type Client struct {
	httpClient    *http.Client
	homeserverURL string
	accessToken   string
	roomID        string
}

// newGuardedHTTPClient returns an SSRF-guarded client: connections to private,
// loopback and metadata addresses are refused unless
// GOUP_ALLOW_PRIVATE_INTEGRATIONS=true (metadata addresses are always refused).
// Redirects are not followed.
func newGuardedHTTPClient() *http.Client {
	return netguard.NewHTTPClient(netguard.Options{
		Timeout:      10 * time.Second,
		AllowPrivate: netguard.AllowPrivateIntegrationsFromEnv(),
		UseEnvProxy:  true,
	})
}

func New(homeserverURL, accessToken, roomID string) *Client {
	return &Client{
		httpClient:    newGuardedHTTPClient(),
		homeserverURL: strings.TrimRight(homeserverURL, "/"),
		accessToken:   accessToken,
		roomID:        roomID,
	}
}

func (c *Client) Enabled() bool {
	return c.homeserverURL != "" && c.accessToken != "" && c.roomID != ""
}

func (c *Client) SendMessage(ctx context.Context, body string) error {
	_, err := c.SendFormatted(ctx, body, "")
	return err
}

// SendFormatted sends a message and returns the event ID the homeserver assigned.
// When html is non-empty the message is sent as "org.matrix.custom.html" with body
// as the plain-text fallback for clients that do not render formatted messages.
func (c *Client) SendFormatted(ctx context.Context, body, html string) (string, error) {
	payload := map[string]any{
		"msgtype": "m.text",
		"body":    body,
	}
	if strings.TrimSpace(html) != "" {
		payload["format"] = "org.matrix.custom.html"
		payload["formatted_body"] = html
	}
	return c.sendEvent(ctx, payload)
}

// EditFormatted replaces the content of a previously sent message (spec: event
// replacement via m.relates_to/m.replace with the new content in m.new_content).
// Clients like Element render this as the original message being edited, which
// keeps one message per outage instead of a new message per update. Subsequent
// edits keep referencing the original event ID.
func (c *Client) EditFormatted(ctx context.Context, eventID, body, html string) error {
	eventID = strings.TrimSpace(eventID)
	if eventID == "" {
		return errors.New("matrix edit requires an event id")
	}
	newContent := map[string]any{
		"msgtype": "m.text",
		"body":    body,
	}
	if strings.TrimSpace(html) != "" {
		newContent["format"] = "org.matrix.custom.html"
		newContent["formatted_body"] = html
	}
	payload := map[string]any{
		"msgtype":       "m.text",
		"body":          "* " + body,
		"m.new_content": newContent,
		"m.relates_to": map[string]string{
			"rel_type": "m.replace",
			"event_id": eventID,
		},
	}
	if strings.TrimSpace(html) != "" {
		payload["format"] = "org.matrix.custom.html"
		payload["formatted_body"] = "* " + html
	}
	_, err := c.sendEvent(ctx, payload)
	return err
}

// sendEvent PUTs a room message event with a fresh transaction ID and returns the
// event ID the homeserver assigned.
func (c *Client) sendEvent(ctx context.Context, payload map[string]any) (string, error) {
	if !c.Enabled() {
		return "", errors.New("matrix client is not configured")
	}

	allowPrivate := netguard.AllowPrivateIntegrationsFromEnv()
	// IsValidRedirectURL matches CodeQL's RedirectCheckBarrier (isValidRedirectURL)
	// so a successful check sanitizes homeserverURL for subsequent request use.
	if !netguard.IsValidRedirectURL(c.homeserverURL, allowPrivate) {
		_, err := netguard.ValidateURL(c.homeserverURL, allowPrivate)
		if err == nil {
			err = netguard.ErrBlockedAddress
		}
		return "", fmt.Errorf("matrix homeserver url rejected: %w", err)
	}

	parsed, err := url.Parse(c.homeserverURL)
	if err != nil {
		return "", fmt.Errorf("matrix homeserver url rejected: %w", err)
	}

	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	// Rebuild from validated scheme/host (and any existing base path) — never
	// concatenate the raw homeserver string into a URL that could shift authority.
	// JoinPath takes escaped elements; setting URL.Path would escape the room ID twice.
	endpointURL := (&url.URL{Scheme: parsed.Scheme, Host: parsed.Host, Path: parsed.Path, RawPath: parsed.RawPath}).
		JoinPath("_matrix/client/v3/rooms", url.PathEscape(c.roomID), "send/m.room.message", strconv.FormatInt(time.Now().UnixNano(), 10))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpointURL.String(), bytes.NewReader(payloadBytes))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.accessToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var limit struct {
			RetryAfterMS int64 `json:"retry_after_ms"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&limit)
		return "", delivery.RateLimited(resp, time.Duration(min(limit.RetryAfterMS, 1<<32))*time.Millisecond, fmt.Errorf("matrix send failed with status %s", resp.Status))
	}

	var out struct {
		EventID string `json:"event_id"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&out); err != nil {
		return "", fmt.Errorf("decode matrix send response: %w", err)
	}
	return out.EventID, nil
}
