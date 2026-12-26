package httpserver

import (
	"net/http/httptest"
	"testing"
	"time"
)

func TestRemoteNodeSecretFlashOneTimeRedemption(t *testing.T) {
	token, err := stashRemoteNodeSecretFlash("REMOTE_NODE_BOOTSTRAP_KEY=secret")
	if err != nil {
		t.Fatalf("stash: %v", err)
	}
	if token == "" {
		t.Fatal("expected token")
	}

	r := httptest.NewRequest("GET", "/settings/remote-nodes?flash="+token, nil)
	if got := remoteNodeNoticeFromQuery(r); got != "REMOTE_NODE_BOOTSTRAP_KEY=secret" {
		t.Fatalf("first redemption = %q", got)
	}

	// Second redemption must fail: the token is gone.
	if got := remoteNodeNoticeFromQuery(r); got != "" {
		t.Fatalf("second redemption = %q, want empty", got)
	}
}

func TestRemoteNodeSecretFlashUnknownToken(t *testing.T) {
	r := httptest.NewRequest("GET", "/settings/remote-nodes?flash=deadbeef", nil)
	if got := remoteNodeNoticeFromQuery(r); got != "" {
		t.Fatalf("unknown token = %q, want empty", got)
	}
}

func TestRemoteNodeSecretFlashExpiry(t *testing.T) {
	f := &remoteNodeSecretFlashStore{entries: make(map[string]remoteNodeSecretFlashEntry)}
	f.entries["tok"] = remoteNodeSecretFlashEntry{
		message:   "m",
		expiresAt: time.Now().Add(-time.Second),
	}
	f.mu.Lock()
	f.sweepLocked(time.Now())
	f.mu.Unlock()
	if len(f.entries) != 0 {
		t.Fatalf("expired entry not swept: %d", len(f.entries))
	}
}

func TestRemoteNodeNoticeFromQueryPrefersPlainNotice(t *testing.T) {
	r := httptest.NewRequest("GET", "/settings/remote-nodes?notice=plain", nil)
	if got := remoteNodeNoticeFromQuery(r); got != "plain" {
		t.Fatalf("notice = %q", got)
	}
}
