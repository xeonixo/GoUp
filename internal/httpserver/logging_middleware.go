package httpserver

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"path"
	"strings"
	"time"
)

type loggingResponseWriter struct {
	http.ResponseWriter
	status       int
	bytesWritten int64
}

func (w *loggingResponseWriter) WriteHeader(statusCode int) {
	w.status = statusCode
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *loggingResponseWriter) Write(payload []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(payload)
	w.bytesWritten += int64(n)
	return n, err
}

func (w *loggingResponseWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *loggingResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("response writer does not support hijacking")
	}
	return hijacker.Hijack()
}

func (w *loggingResponseWriter) Push(target string, opts *http.PushOptions) error {
	pusher, ok := w.ResponseWriter.(http.Pusher)
	if !ok {
		return http.ErrNotSupported
	}
	return pusher.Push(target, opts)
}

func (w *loggingResponseWriter) ReadFrom(reader io.Reader) (int64, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		n, err := rf.ReadFrom(reader)
		w.bytesWritten += n
		return n, err
	}
	n, err := io.Copy(w.ResponseWriter, reader)
	w.bytesWritten += n
	return n, err
}

func (s *Server) logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		lw := &loggingResponseWriter{ResponseWriter: w}
		next.ServeHTTP(lw, r)
		status := lw.status
		if status == 0 {
			status = http.StatusOK
		}
		attrs := []any{
			"method", r.Method,
			"path", redactHeartbeatToken(r.URL.Path),
			"remote", s.clientIP(r),
			"status", status,
			"bytes", lw.bytesWritten,
			"duration", time.Since(start).String(),
		}
		if id := requestIDFromContext(r.Context()); id != "" {
			attrs = append(attrs, "request_id", id)
		}
		s.logger.Info("http request", attrs...)
	})
}

// redactHeartbeatToken masks the token segment of /hb/{tenantSlug}/{token}
// paths so heartbeat secrets do not end up in access logs. The path is cleaned first, exactly
// like the ServeMux does before routing: duplicate or leading slashes and dot segments would
// otherwise move the token into a segment that is not masked.
func redactHeartbeatToken(requestPath string) string {
	cleaned := path.Clean("/" + strings.TrimPrefix(requestPath, "/"))
	if !strings.HasPrefix(cleaned, "/hb/") {
		return requestPath
	}
	rest := strings.TrimPrefix(cleaned, "/hb/")
	parts := strings.SplitN(rest, "/", 3)
	if len(parts) >= 2 && parts[1] != "" {
		parts[1] = "***"
	}
	return "/hb/" + strings.Join(parts, "/")
}
