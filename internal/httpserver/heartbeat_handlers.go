package httpserver

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"goup/internal/monitor"
	"goup/internal/notify"
	store "goup/internal/store/sqlite"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// heartbeatBodyLimit bounds ping bodies; only the first heartbeatMessageMaxRunes are kept.
	heartbeatBodyLimit       = 10 << 10
	heartbeatMessageMaxRunes = 200
	// heartbeatMinSpacing is the shortest gap between two recorded pings of one monitor with
	// the same outcome; faster repeats are acknowledged but not stored again.
	heartbeatMinSpacing = 2 * time.Second
	// heartbeatProcessTimeout bounds storing and dispatching one ping.
	heartbeatProcessTimeout = 30 * time.Second
)

// heartbeatNotifierBuilder is notify.Build, replaceable in tests to exercise the failure path of
// notifier construction.
var heartbeatNotifierBuilder = notify.Build

// heartbeatReloadMonitor is replaceable in tests to exercise post-commit reload failures.
var heartbeatReloadMonitor = func(ctx context.Context, appStore *store.Store, monitorID int64) (monitor.Snapshot, error) {
	return appStore.GetMonitorSnapshot(ctx, monitorID)
}

// isHeartbeatPath reports whether path is a public heartbeat ping URL.
func isHeartbeatPath(path string) bool {
	return strings.HasPrefix(path, "/hb/")
}

// handleHeartbeatPing is the public endpoint cron jobs call: GET|POST|HEAD /hb/{tenantSlug}/{token}
// records a successful run. Unknown slugs and tokens get the same 404; repeated misses lock the
// client IP out for a while, while a valid token is always served. A paused monitor answers 200
// and only remembers the ping time, so resuming it does not flag the silence of the pause.
func (s *Server) handleHeartbeatPing(w http.ResponseWriter, r *http.Request) {
	s.serveHeartbeat(w, r, true)
}

// handleHeartbeatFail is the same URL with /fail: the job reports a failed run (DOWN).
func (s *Server) handleHeartbeatFail(w http.ResponseWriter, r *http.Request) {
	s.serveHeartbeat(w, r, false)
}

func (s *Server) serveHeartbeat(w http.ResponseWriter, r *http.Request, success bool) {
	startedAt := time.Now()
	switch r.Method {
	case http.MethodGet, http.MethodPost, http.MethodHead:
	default:
		w.Header().Set("Allow", "GET, POST, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	now := time.Now()
	snapshot, appStore, tenantID, lookupState, lookupErr := s.lookupHeartbeatMonitor(r)
	if lookupState == heartbeatLookupOperational {
		// A store or database problem is not a bad credential: no lockout, the job retries.
		s.logger.Error("heartbeat token lookup failed", "error", lookupErr)
		http.Error(w, "unable to verify heartbeat token", http.StatusServiceUnavailable)
		return
	}
	if lookupState != heartbeatLookupOK {
		// Only genuine bad credentials are counted, and only they can be locked out.
		if lookupState == heartbeatLookupUnknown {
			key := s.heartbeatAttemptKey(r)
			if allowed, _ := s.bootstrapAllowed(key, now); !allowed {
				http.Error(w, "too many requests", http.StatusTooManyRequests)
				return
			}
			s.registerBootstrapFailure(key, now)
		}
		http.NotFound(w, r)
		return
	}
	item := snapshot.Monitor

	token := strings.TrimSpace(r.PathValue("token"))
	message, err := readHeartbeatMessage(w, r)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
			return
		}
		// A truncated or otherwise unreadable body must not count as a run.
		http.Error(w, "unable to read body", http.StatusBadRequest)
		return
	}

	// Detached from the request: a script that hangs up early must not lose its ping.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), heartbeatProcessTimeout)
	defer cancel()

	// The notifier set is built before the ping is stored: a broken notification configuration
	// has to fail the request so the job retries instead of silently losing the alert.
	var dispatcher *monitor.Dispatcher
	if item.Enabled {
		if dispatcher, err = s.heartbeatDispatcher(ctx, appStore, tenantID); err != nil {
			s.logger.Error("build heartbeat notifiers failed", "monitor_id", item.ID, "error", err)
			http.Error(w, "unable to dispatch heartbeat", http.StatusServiceUnavailable)
			return
		}
	}

	outcome, err := appStore.RecordHeartbeatPing(ctx, store.HeartbeatPingParams{
		MonitorID:  item.ID,
		Token:      token,
		At:         now,
		OK:         success,
		MinSpacing: heartbeatMinSpacing,
	})
	if err != nil {
		s.logger.Error("record heartbeat failed", "monitor_id", item.ID, "error", err)
		http.Error(w, "unable to record heartbeat", http.StatusInternalServerError)
		return
	}
	if !outcome.Recorded {
		// A newer ping, a rotated token or a kind switch won the race: acknowledged, nothing to do.
		s.writeHeartbeatOK(w, r)
		return
	}
	if !outcome.Enabled {
		// Paused: the ping time is remembered, no result is emitted.
		s.writeHeartbeatOK(w, r)
		return
	}
	if dispatcher == nil {
		// Enabled between lookup and update; the result still needs its notifiers.
		if dispatcher, err = s.heartbeatDispatcher(ctx, appStore, tenantID); err != nil {
			s.logger.Error("build heartbeat notifiers failed", "monitor_id", item.ID, "error", err)
			http.Error(w, "unable to dispatch heartbeat", http.StatusInternalServerError)
			return
		}
	}

	// Revalidate the generation before dispatch. The conditional result write checks it again
	// atomically; an operational reload failure is retryable and must never be acknowledged.
	fresh, err := heartbeatReloadMonitor(ctx, appStore, item.ID)
	if err != nil {
		s.logger.Error("reload heartbeat monitor failed", "monitor_id", item.ID, "error", err)
		http.Error(w, "unable to reload heartbeat", http.StatusInternalServerError)
		return
	}
	if !fresh.Monitor.Enabled || fresh.Monitor.Kind != monitor.KindHeartbeat || fresh.Monitor.HeartbeatToken != token {
		s.writeHeartbeatOK(w, r)
		return
	}

	// The outage the late ping missed is announced before the recovery it carries. It is
	// dispatched with the snapshot from before the ping, because the stored outage already is the
	// monitor's latest result and the recovery has to be compared against the state before it.
	if outcome.MissedWindow != nil {
		if !dispatcher.ProcessStoredResult(ctx, snapshot, *outcome.MissedWindow) {
			http.Error(w, "unable to dispatch heartbeat", http.StatusInternalServerError)
			return
		}
		// The recovery must use the announced state written by the missed-window
		// dispatch, not the snapshot loaded before that dispatch.
		fresh, err = heartbeatReloadMonitor(ctx, appStore, item.ID)
		if err != nil {
			s.logger.Error("reload heartbeat monitor after missed window failed", "monitor_id", item.ID, "error", err)
			http.Error(w, "unable to reload heartbeat", http.StatusInternalServerError)
			return
		}
		s.statusCache.invalidate()
	}
	if outcome.Repeat {
		s.writeHeartbeatOK(w, r)
		return
	}

	result := monitor.Result{MonitorID: item.ID, CheckedAt: now.UTC(), Status: monitor.StatusUp, Message: message, Latency: time.Since(startedAt)}
	if success && result.Message == "" {
		result.Message = monitor.HeartbeatMessageReceived
	}
	if !success {
		result.Status = monitor.StatusDown
		if result.Message == "" {
			result.Message = monitor.HeartbeatMessageFailed
		}
	}
	if !dispatcher.ProcessHeartbeatResult(ctx, fresh, result, token) {
		http.Error(w, "unable to store result", http.StatusInternalServerError)
		return
	}
	s.statusCache.invalidate()
	s.writeHeartbeatOK(w, r)
}

// writeHeartbeatOK acknowledges a stored (or deliberately ignored) ping.
func (s *Server) writeHeartbeatOK(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, "OK")
	}
}

// heartbeatLookupState classifies the result of resolving a ping URL.
type heartbeatLookupState int

const (
	heartbeatLookupOK heartbeatLookupState = iota
	// heartbeatLookupUnknown is an unknown tenant slug or an unknown/malformed token: genuine
	// bad credentials, answered with 404 and counted towards the IP lockout.
	heartbeatLookupUnknown
	// heartbeatLookupInactiveTenant is an existing but deactivated tenant. It is answered like an
	// unknown token, but it is no credential guess and must not lock the client out.
	heartbeatLookupInactiveTenant
	// heartbeatLookupOperational is a store, database or context failure: answered with 503 and
	// never counted, so a transient problem cannot lock out a valid job.
	heartbeatLookupOperational
)

// heartbeatDispatcher builds the tenant notifier set for one heartbeat request. It returns an
// error instead of a dispatcher with missing notifiers, so alerts cannot be dropped silently.
func (s *Server) heartbeatDispatcher(ctx context.Context, appStore *store.Store, tenantID int64) (*monitor.Dispatcher, error) {
	if s.controlStore == nil {
		return nil, errors.New("control store is not configured")
	}
	tenant, err := s.controlStore.GetTenantByID(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("load tenant %d: %w", tenantID, err)
	}
	notifiers, err := heartbeatNotifierBuilder(ctx, s.controlStore, appStore, notify.Options{
		TenantID:   tenantID,
		TenantSlug: tenant.Slug,
		BaseURL:    s.cfg.BaseURL,
	})
	if err != nil {
		return nil, fmt.Errorf("build notifiers for tenant %d: %w", tenantID, err)
	}
	return monitor.NewTenantDispatcher(s.logger, appStore, tenantID, notifiers...), nil
}

// lookupHeartbeatMonitor resolves {tenantSlug}/{token} to a heartbeat monitor and its store,
// distinguishing bad credentials from operational failures.
func (s *Server) lookupHeartbeatMonitor(r *http.Request) (monitor.Snapshot, *store.Store, int64, heartbeatLookupState, error) {
	slug := strings.ToLower(strings.TrimSpace(r.PathValue("tenantSlug")))
	token := strings.TrimSpace(r.PathValue("token"))
	if slug == "" || token == "" || len(token) > 128 {
		return monitor.Snapshot{}, nil, 0, heartbeatLookupUnknown, nil
	}
	tenant, err := s.controlStore.GetTenantBySlug(r.Context(), slug)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return monitor.Snapshot{}, nil, 0, heartbeatLookupUnknown, nil
		}
		return monitor.Snapshot{}, nil, 0, heartbeatLookupOperational, fmt.Errorf("load tenant %q: %w", slug, err)
	}
	if !tenant.Active {
		return monitor.Snapshot{}, nil, 0, heartbeatLookupInactiveTenant, nil
	}
	appStore := s.store
	if s.tenantStores != nil {
		if appStore, err = s.tenantStores.StoreForTenant(r.Context(), tenant.ID); err != nil {
			return monitor.Snapshot{}, nil, 0, heartbeatLookupOperational, fmt.Errorf("resolve tenant store %d: %w", tenant.ID, err)
		}
	}
	if appStore == nil {
		return monitor.Snapshot{}, nil, 0, heartbeatLookupOperational, errors.New("no tenant store configured")
	}
	snapshot, err := appStore.GetMonitorSnapshotByHeartbeatToken(r.Context(), token)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return monitor.Snapshot{}, nil, 0, heartbeatLookupUnknown, nil
		}
		return monitor.Snapshot{}, nil, 0, heartbeatLookupOperational, fmt.Errorf("look up heartbeat token: %w", err)
	}
	return snapshot, appStore, tenant.ID, heartbeatLookupOK, nil
}

// readHeartbeatMessage returns the first 200 characters of a text body as single-line message;
// binary or empty bodies yield "". It errors for oversized bodies and for read failures.
func readHeartbeatMessage(w http.ResponseWriter, r *http.Request) (string, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return "", nil
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, heartbeatBodyLimit))
	if err != nil {
		return "", err
	}
	if !utf8.Valid(raw) {
		return "", nil
	}
	var b strings.Builder
	count := 0
	for _, ch := range string(raw) {
		if count >= heartbeatMessageMaxRunes {
			break
		}
		switch {
		case ch == '\n' || ch == '\r' || ch == '\t':
			ch = ' '
		case unicode.IsControl(ch):
			return "", nil
		}
		b.WriteRune(ch)
		count++
	}
	return strings.TrimSpace(b.String()), nil
}
