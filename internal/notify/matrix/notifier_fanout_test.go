package matrix

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"goup/internal/monitor"
	store "goup/internal/store/sqlite"
)

// silentHomeserver accepts TCP connections and never answers, like a homeserver that hangs.
func silentHomeserver(t *testing.T) string {
	t.Helper()
	seed := httptest.NewTLSServer(http.NotFoundHandler())
	cert := seed.TLS.Clone()
	seed.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cert)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range conns {
			conn.Close()
		}
	})
	return "https://" + ln.Addr().String()
}

// twoTargets creates a tenant whose first Matrix target never answers and whose second one works.
func twoTargets(t *testing.T) (*store.ControlPlaneStore, int64, *atomic.Int32) {
	t.Helper()
	t.Setenv("GOUP_ALLOW_PRIVATE_INTEGRATIONS", "true")
	ctx := context.Background()
	dir := t.TempDir()
	cp, err := store.OpenControlPlane(ctx, filepath.Join(dir, "cp.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cp.Close() })
	if err := cp.ConfigureSecretKey("test-secret-key-0123456789"); err != nil {
		t.Fatal(err)
	}
	tenant, err := cp.CreateTenant(ctx, "acme", "Acme", filepath.Join(dir, "acme.db"))
	if err != nil {
		t.Fatal(err)
	}

	hangingURL := silentHomeserver(t)
	var reached atomic.Int32
	working := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		fmt.Fprint(w, `{"event_id":"$1"}`)
	}))
	t.Cleanup(working.Close)

	for i, homeserver := range []string{hangingURL, working.URL} {
		user, err := cp.CreateLocalUserForTenant(ctx, tenant.ID, fmt.Sprintf("user%d", i), "correct-horse-battery", fmt.Sprintf("user%d@example.org", i), "User", "viewer")
		if err != nil {
			t.Fatal(err)
		}
		if err := cp.SaveUserNotificationSettings(ctx, tenant.ID, user.UserID, false, true, homeserver, "!room:example.org", "token"); err != nil {
			t.Fatal(err)
		}
	}
	return cp, tenant.ID, &reached
}

// A hanging homeserver of one user must not keep the others from their alert, and a retry must only
// ask the users who are still missing it.
func TestNotifyServesHealthyTargetWhileAnotherHangs(t *testing.T) {
	cp, tenantID, reached := twoTargets(t)
	n := NewTenantNotifier(cp, &fakeRefStore{}, 1, tenantID)
	n.httpClient = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	transition := monitor.Transition{Monitor: monitor.Monitor{ID: 1, Name: "Web"}, Previous: monitor.StatusUp, Current: monitor.StatusDown, CheckedAt: time.Now()}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err := n.Notify(ctx, transition)
	if err == nil || !strings.Contains(err.Error(), "user_id=1") {
		t.Fatalf("err = %v, want the hanging user reported", err)
	}
	if got := reached.Load(); got != 1 {
		t.Fatalf("healthy user got %d messages, want 1", got)
	}

	// The retry reaches only the user who is still missing the message.
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := n.Notify(ctx, transition); err == nil {
		t.Fatal("retry of the hanging user must still fail")
	}
	if got := reached.Load(); got != 1 {
		t.Fatalf("healthy user was served again: %d messages", got)
	}
}
