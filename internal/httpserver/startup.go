package httpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"

	"goup/internal/config"
)

const startupPage = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="10">
<title>GoUp</title>
<style>
:root { color-scheme: light dark }
body { font: 1rem/1.5 system-ui, sans-serif; max-width: 34rem; margin: 20vh auto; padding: 0 1.5rem }
h1 { font-size: 1.5rem }
</style>
</head>
<body>
<h1>%s</h1>
<p>%s</p>
<p lang="de">%s</p>
</body>
</html>
`

// ServeStartup answers on the configured address while the application is still
// opening its databases, which can take minutes during an upgrade. /healthz is ok
// so that the container is not restarted halfway; everything else is 503. The
// returned function frees the address for Server.Run.
func ServeStartup(cfg config.Config, logger *slog.Logger, upgrading func() bool) (stop func(), err error) {
	listener, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{
		Handler:           startupHandler(upgrading),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}
	go func() {
		var err error
		if cfg.TLSCertFile != "" && cfg.TLSKeyFile != "" {
			err = srv.ServeTLS(listener, cfg.TLSCertFile, cfg.TLSKeyFile)
		} else {
			err = srv.Serve(listener)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("startup page stopped", "error", err)
		}
	}()
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if srv.Shutdown(ctx) != nil {
			_ = srv.Close()
		}
	}, nil
}

func startupHandler(upgrading func() bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.URL.Path == "/healthz" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = io.WriteString(w, "ok\n")
			return
		}

		reason, title := "starting", "GoUp is starting"
		en, de := "This page reloads by itself.", "GoUp startet. Diese Seite lädt sich selbst neu."
		if upgrading() {
			reason, title = "database upgrade in progress", "GoUp is being upgraded"
			en = "The databases are being backed up and upgraded. This can take a few minutes. Please do not restart GoUp; this page reloads by itself."
			de = "Die Datenbanken werden gesichert und aktualisiert. Das kann einige Minuten dauern. Bitte GoUp nicht neu starten, diese Seite lädt sich selbst neu."
		}
		w.Header().Set("Retry-After", "10")
		if r.URL.Path == "/readyz" {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(readyzResponse{Status: "unavailable", Reasons: []string{reason}})
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprintf(w, startupPage, title, en, de)
	})
}
