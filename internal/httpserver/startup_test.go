package httpserver

import (
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"goup/internal/config"
)

func TestStartupHandler(t *testing.T) {
	upgrading := false
	handler := startupHandler(func() bool { return upgrading })
	for _, tt := range []struct {
		method, path string
		upgrading    bool
		code         int
		body         string
	}{
		{http.MethodGet, "/healthz", true, http.StatusOK, "ok"},
		{http.MethodGet, "/readyz", true, http.StatusServiceUnavailable, `"database upgrade in progress"`},
		{http.MethodGet, "/readyz", false, http.StatusServiceUnavailable, `"starting"`},
		{http.MethodGet, "/acme/", true, http.StatusServiceUnavailable, "werden gesichert"},
		{http.MethodGet, "/acme/", false, http.StatusServiceUnavailable, "GoUp is starting"},
		{http.MethodPost, "/node/report", true, http.StatusServiceUnavailable, ""},
	} {
		upgrading = tt.upgrading
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(tt.method, tt.path, nil))
		if rec.Code != tt.code || !strings.Contains(rec.Body.String(), tt.body) {
			t.Errorf("%s %s upgrading=%v: %d %s", tt.method, tt.path, tt.upgrading, rec.Code, rec.Body.String())
		}
	}
}

func TestServeStartupFreesTheAddress(t *testing.T) {
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := free.Addr().String()
	free.Close()
	cfg := config.Config{Addr: addr}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	stop, err := ServeStartup(cfg, logger, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("healthz = %d", resp.StatusCode)
	}
	if _, err := ServeStartup(cfg, logger, nil); err == nil {
		t.Error("address in use was not reported")
	}
	stop()
	again, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("address still in use: %v", err)
	}
	again.Close()
}
