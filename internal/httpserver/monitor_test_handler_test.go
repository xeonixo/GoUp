package httpserver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"fmt"
	"math/big"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"goup/internal/auth"
	"goup/internal/monitor"
	store "goup/internal/store/sqlite"
)

// tableCounts dumps the row count of every tenant table.
func tableCounts(t *testing.T, s *Server) string {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(s.cfg.DataDir, "tenant.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	rows.Close()
	var out strings.Builder
	for _, name := range names {
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM "` + name + `"`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&out, "%s=%d ", name, n)
	}
	return out.String()
}

func listen(t *testing.T, config *tls.Config) (host, port string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	if config != nil {
		l = tls.NewListener(l, config)
	}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			if c, ok := conn.(*tls.Conn); ok {
				_ = c.Handshake()
			}
			conn.Close()
		}
	}()
	host, port, _ = net.SplitHostPort(l.Addr().String())
	return host, port
}

func expiringTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(72 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

func tcpForm(host, port string, kv ...string) url.Values {
	form := monitorForm(append([]string{"kind", "tcp", "tcp_host", host, "tcp_port", port, "tls_mode", "none"}, kv...)...)
	form.Del("name") // a test needs no name
	return form
}

func TestMonitorTestEndpoint(t *testing.T) {
	s := newMonitorFormServer(t)
	existing, err := s.store.CreateMonitor(context.Background(), store.CreateMonitorParams{
		Name: "a", Kind: monitor.KindTCP, Target: "127.0.0.1:1", Interval: time.Minute, Timeout: time.Second, Enabled: true, TLSMode: monitor.TLSModeNone,
	})
	if err != nil {
		t.Fatal(err)
	}
	before := tableCounts(t, s)

	up, upPort := listen(t, nil)
	tlsHost, tlsPort := listen(t, expiringTLSConfig(t))
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, closedPort, _ := net.SplitHostPort(closed.Addr().String())
	closed.Close()

	for _, tc := range []struct {
		name    string
		form    url.Values
		code    int
		status  string
		message string // substring of message or error
	}{
		{"up", tcpForm(up, upPort), 200, "up", ""},
		{"edit with unsaved target", tcpForm(up, upPort, "id", strconv.FormatInt(existing, 10)), 200, "up", ""},
		{"down", tcpForm("127.0.0.1", closedPort), 200, "down", "refused"},
		{"degraded", tcpForm(tlsHost, tlsPort, "tls_mode", "starttls"), 200, "degraded", ""},
		{"metadata blocked", tcpForm("169.254.169.254", "80"), 200, "down", "target address is blocked"},
		{"invalid", tcpForm(up, upPort, "interval_seconds", "1"), 422, "", "interval must be at least 15 seconds"},
		{"localized", tcpForm(up, upPort, "timeout_seconds", "x"), 422, "", "Invalid timeout"},
		{"unknown id", tcpForm(up, upPort, "id", "999"), 422, "", "Monitor not found"},
		{"heartbeat", monitorForm("kind", "heartbeat"), 422, "", "Heartbeat monitors cannot be tested"},
		{"remote", tcpForm(up, upPort, "executor", "remote:n1"), 422, "", "remote nodes cannot be tested"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := postForm(s.handleTestMonitor, "/monitors/test", tc.form)
			var got map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatalf("%d %q", rec.Code, rec.Body.String())
			}
			text := fmt.Sprint(got["message"], got["error"])
			if rec.Code != tc.code || (tc.status != "" && got["status"] != tc.status) || !strings.Contains(text, tc.message) {
				t.Fatalf("got %d %v", rec.Code, got)
			}
		})
	}

	// FormData (multipart) is what the dialog sends.
	var body strings.Builder
	mw := multipart.NewWriter(&body)
	for key, values := range tcpForm(up, upPort) {
		_ = mw.WriteField(key, values[0])
	}
	mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/monitors/test", strings.NewReader(body.String()))
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	s.handleTestMonitor(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"status":"up"`) {
		t.Fatalf("multipart: %d %s", rec.Code, rec.Body.String())
	}

	if after := tableCounts(t, s); after != before {
		t.Fatalf("test must not store anything:\nbefore %s\nafter  %s", before, after)
	}
	snap, err := s.store.GetMonitorSnapshot(context.Background(), existing)
	if err != nil || snap.Monitor.Target != "127.0.0.1:1" || snap.LastResult != nil {
		t.Fatalf("existing monitor changed: %v %+v", err, snap)
	}
}

func TestMonitorTestAccessAndLimits(t *testing.T) {
	s := newMonitorFormServer(t)
	h := s.requireSameOrigin(s.buildAppMux())
	host, port := listen(t, nil)
	do := func(role, origin string) int {
		req := httptest.NewRequest(http.MethodPost, "/monitors/test", strings.NewReader(tcpForm(host, port).Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", origin)
		if role != "" {
			cookies := httptest.NewRecorder()
			if err := s.sessions.SetSecure(cookies, auth.UserSession{Subject: "u", Role: role, ExpiresAt: time.Now().Add(time.Hour)}, false); err != nil {
				t.Fatal(err)
			}
			for _, c := range cookies.Result().Cookies() {
				req.AddCookie(c)
			}
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	const own = "http://example.com"
	for _, tc := range []struct {
		role, origin string
		want         int
	}{
		{"operator", own, 200},
		{"viewer", own, 403},
		{"", own, 303},
		{"operator", "http://evil.test", 403},
	} {
		if got := do(tc.role, tc.origin); got != tc.want {
			t.Errorf("role %q origin %q: %d, want %d", tc.role, tc.origin, got, tc.want)
		}
	}

	first, _ := s.monitorTests.acquire(0)
	_, _ = s.monitorTests.acquire(0)
	if got := do("operator", own); got != http.StatusTooManyRequests {
		t.Fatalf("per-tenant limit: %d", got)
	}
	first()
	if got := do("operator", own); got != http.StatusOK {
		t.Fatalf("after release: %d", got)
	}
	for tenant := int64(1); tenant < monitorTestsTotal; tenant++ {
		s.monitorTests.acquire(tenant)
	}
	if _, ok := s.monitorTests.acquire(100); ok {
		t.Fatal("global limit not enforced")
	}
}

// Manual checks must use the same effective timeout as the runner: a non-positive value means
// one minute, not a two-second frame.
func TestEffectiveMonitorCheckTimeout(t *testing.T) {
	for _, tc := range []struct {
		in, want time.Duration
	}{
		{0, time.Minute},
		{-5 * time.Second, time.Minute},
		{7 * time.Second, 7 * time.Second},
		{90 * time.Second, 90 * time.Second},
	} {
		if got := effectiveMonitorCheckTimeout(tc.in); got != tc.want {
			t.Errorf("effectiveMonitorCheckTimeout(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
	// A zero-timeout manual test stays bounded by the test cap.
	if got := min(effectiveMonitorCheckTimeout(0), monitorTestMaxTimeout); got != monitorTestMaxTimeout {
		t.Errorf("manual budget = %v, want %v", got, monitorTestMaxTimeout)
	}
}
