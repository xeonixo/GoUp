package httpserver

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"

	store "goup/internal/store/sqlite"
)

func (s *Server) localLoginKey(r *http.Request, tenantID int64, loginName string) string {
	return fmt.Sprintf("%d|%s|%s", tenantID, strings.ToLower(strings.TrimSpace(loginName)), s.rateLimitIP(r))
}

func (s *Server) localLoginAllowed(key string, now time.Time) (bool, time.Duration) {
	s.localLoginMu.Lock()
	defer s.localLoginMu.Unlock()

	attempt, ok := s.localLoginAttempts[key]
	if !ok {
		return true, 0
	}
	if !attempt.LockedUntil.IsZero() && attempt.LockedUntil.After(now) {
		return false, time.Until(attempt.LockedUntil)
	}
	if !attempt.WindowStart.IsZero() && now.Sub(attempt.WindowStart) > localLoginWindow {
		delete(s.localLoginAttempts, key)
	}
	return true, 0
}

func (s *Server) registerLocalLoginFailure(key string, now time.Time) {
	s.localLoginMu.Lock()
	attempt := s.localLoginAttempts[key]
	if attempt.WindowStart.IsZero() || now.Sub(attempt.WindowStart) > localLoginWindow {
		attempt = localLoginAttempt{Failures: 1, WindowStart: now}
	} else {
		attempt.Failures++
		if attempt.Failures >= localLoginMaxFailures {
			attempt.Failures = 0
			attempt.WindowStart = now
			attempt.LockedUntil = now.Add(localLoginLockout)
		}
	}
	s.localLoginAttempts[key] = attempt
	s.localLoginMu.Unlock()
	s.persistRateLimitAttempt(store.RateLimitKindLocalLogin, key, attempt)
}

func (s *Server) clearLocalLoginAttempts(key string) {
	s.localLoginMu.Lock()
	delete(s.localLoginAttempts, key)
	s.localLoginMu.Unlock()
	s.deletePersistedRateLimitAttempt(key)
}

func (s *Server) adminAccessKey(r *http.Request) string {
	return "admin|" + s.rateLimitIP(r)
}

func (s *Server) adminAccessAllowed(key string, now time.Time) (bool, time.Duration) {
	s.adminAccessMu.Lock()
	defer s.adminAccessMu.Unlock()
	attempt, ok := s.adminAccessAttempts[key]
	if !ok {
		return true, 0
	}
	if !attempt.LockedUntil.IsZero() && attempt.LockedUntil.After(now) {
		return false, time.Until(attempt.LockedUntil)
	}
	if !attempt.WindowStart.IsZero() && now.Sub(attempt.WindowStart) > adminAccessWindow {
		delete(s.adminAccessAttempts, key)
	}
	return true, 0
}

func (s *Server) registerAdminAccessFailure(key string, now time.Time) {
	s.adminAccessMu.Lock()
	attempt := s.adminAccessAttempts[key]
	if attempt.WindowStart.IsZero() || now.Sub(attempt.WindowStart) > adminAccessWindow {
		attempt = localLoginAttempt{Failures: 1, WindowStart: now}
	} else {
		attempt.Failures++
		if attempt.Failures >= adminAccessMaxFailures {
			attempt.Failures = 0
			attempt.WindowStart = now
			attempt.LockedUntil = now.Add(adminAccessLockout)
		}
	}
	s.adminAccessAttempts[key] = attempt
	s.adminAccessMu.Unlock()
	s.persistRateLimitAttempt(store.RateLimitKindAdminAccess, key, attempt)
}

func (s *Server) clearAdminAccessAttempts(key string) {
	s.adminAccessMu.Lock()
	delete(s.adminAccessAttempts, key)
	s.adminAccessMu.Unlock()
	s.deletePersistedRateLimitAttempt(key)
}

// heartbeatAttemptKey is the unknown-token lockout key of the public ping URLs. It is IP-only
// and is only consulted for requests that do not present a valid token: a job behind a shared
// address is never locked out by other clients' misses, while an invalid-token spray still fills
// the counter and is stopped (see serveHeartbeat).
func (s *Server) heartbeatAttemptKey(r *http.Request) string {
	return "heartbeat|" + s.rateLimitIP(r)
}

// bootstrapAttemptKey is IP-only. The node ID comes from the request body, so
// mixing it into the key lets a random-ID spray create one map entry plus one
// synchronous SQLite upsert per request.
func (s *Server) bootstrapAttemptKey(r *http.Request) string {
	return "node-bootstrap|" + s.rateLimitIP(r)
}

// nodeBearerAttemptKey scopes bearer lockouts to the client IP plus a hash
// prefix of the presented token. Keying on the IP alone lets a single failing
// token lock out every node behind the same NAT egress address.
func (s *Server) nodeBearerAttemptKey(r *http.Request) string {
	key := "node-bearer|" + s.rateLimitIP(r)
	token := bearerTokenFromHeader(r)
	if token == "" {
		return key
	}
	sum := sha256.Sum256([]byte(token))
	return key + "|" + hex.EncodeToString(sum[:])[:16]
}

func bearerTokenFromHeader(r *http.Request) string {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(header), "bearer ") {
		return ""
	}
	return strings.TrimSpace(header[len("Bearer "):])
}

func (s *Server) bootstrapAllowed(key string, now time.Time) (bool, time.Duration) {
	s.bootstrapMu.Lock()
	defer s.bootstrapMu.Unlock()
	attempt, ok := s.bootstrapAttempts[key]
	if !ok {
		return true, 0
	}
	if !attempt.LockedUntil.IsZero() && attempt.LockedUntil.After(now) {
		return false, time.Until(attempt.LockedUntil)
	}
	if !attempt.WindowStart.IsZero() && now.Sub(attempt.WindowStart) > bootstrapWindow {
		delete(s.bootstrapAttempts, key)
	}
	return true, 0
}

func (s *Server) registerBootstrapFailure(key string, now time.Time) {
	s.bootstrapMu.Lock()
	attempt := s.bootstrapAttempts[key]
	if attempt.WindowStart.IsZero() || now.Sub(attempt.WindowStart) > bootstrapWindow {
		attempt = localLoginAttempt{Failures: 1, WindowStart: now}
	} else {
		attempt.Failures++
		if attempt.Failures >= bootstrapMaxFailures {
			attempt.Failures = 0
			attempt.WindowStart = now
			attempt.LockedUntil = now.Add(bootstrapLockout)
		}
	}
	s.bootstrapAttempts[key] = attempt
	s.bootstrapMu.Unlock()
	s.persistRateLimitAttempt(store.RateLimitKindBootstrap, key, attempt)
}

func (s *Server) clearBootstrapAttempts(key string) {
	s.bootstrapMu.Lock()
	delete(s.bootstrapAttempts, key)
	s.bootstrapMu.Unlock()
	s.deletePersistedRateLimitAttempt(key)
}
