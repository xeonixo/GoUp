package httpserver

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// remoteNodeSecretFlashTTL bounds how long a stashed secret-bearing notice
// can be redeemed after the redirect.
const remoteNodeSecretFlashTTL = 5 * time.Minute

// remoteNodeSecretFlashes holds bootstrap-key notices that must not travel
// through the redirect URL: query strings end up in browser history and
// reverse-proxy access logs. The redirect carries only a random redemption
// token; the notice itself is handed out exactly once.
var remoteNodeSecretFlashes = &remoteNodeSecretFlashStore{
	entries: make(map[string]remoteNodeSecretFlashEntry),
}

type remoteNodeSecretFlashStore struct {
	mu      sync.Mutex
	entries map[string]remoteNodeSecretFlashEntry
}

type remoteNodeSecretFlashEntry struct {
	message   string
	expiresAt time.Time
}

// stashRemoteNodeSecretFlash stores the notice server side and returns the
// one-time redemption token for the redirect URL.
func stashRemoteNodeSecretFlash(message string) (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	token := hex.EncodeToString(buf)
	now := time.Now()
	f := remoteNodeSecretFlashes
	f.mu.Lock()
	f.sweepLocked(now)
	f.entries[token] = remoteNodeSecretFlashEntry{message: message, expiresAt: now.Add(remoteNodeSecretFlashTTL)}
	f.mu.Unlock()
	return token, nil
}

// takeRemoteNodeSecretFlash redeems a token once and returns its message, or
// an empty string for unknown, already redeemed or expired tokens.
func takeRemoteNodeSecretFlash(token string) string {
	token = strings.TrimSpace(token)
	if token == "" {
		return ""
	}
	now := time.Now()
	f := remoteNodeSecretFlashes
	f.mu.Lock()
	entry, ok := f.entries[token]
	delete(f.entries, token)
	f.sweepLocked(now)
	f.mu.Unlock()
	if !ok || now.After(entry.expiresAt) {
		return ""
	}
	return entry.message
}

// sweepLocked drops expired entries. Callers hold the store mutex.
func (f *remoteNodeSecretFlashStore) sweepLocked(now time.Time) {
	for token, entry := range f.entries {
		if now.After(entry.expiresAt) {
			delete(f.entries, token)
		}
	}
}

// redirectWithSecretFlash redirects to target with a one-time flash token
// instead of embedding the secret-bearing notice in the URL.
func (s *Server) redirectWithSecretFlash(w http.ResponseWriter, r *http.Request, target, notice string) {
	token, err := stashRemoteNodeSecretFlash(notice)
	if err != nil {
		s.logger.Warn("stash remote node secret flash failed", "error", err)
		http.Redirect(w, r, target+"?error="+url.QueryEscape("Hinweis konnte nicht angezeigt werden"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, target+"?flash="+url.QueryEscape(token), http.StatusSeeOther)
}

// remoteNodeNoticeFromQuery returns the plain notice parameter, or redeems a
// one-time flash token left by redirectWithSecretFlash.
func remoteNodeNoticeFromQuery(r *http.Request) string {
	if notice := strings.TrimSpace(r.URL.Query().Get("notice")); notice != "" {
		return notice
	}
	return takeRemoteNodeSecretFlash(r.URL.Query().Get("flash"))
}
