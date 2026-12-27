package httpserver

import (
	"compress/gzip"
	"net/http"
	"strings"
)

// isRemoteNodeAPIEndpoint reports whether path is one of the three /node/*
// endpoints. Same-origin exemption has its own wider check (see same_origin.go);
// this one stays narrow so the gzip middleware never touches heartbeat pings.
func isRemoteNodeAPIEndpoint(path string) bool {
	switch path {
	case "/node/bootstrap", "/node/poll", "/node/report":
		return true
	}
	return false
}

// requestAcceptsGzip reports whether the Accept-Encoding header contains the
// gzip token. Go's http.Transport sends "Accept-Encoding: gzip" automatically.
func requestAcceptsGzip(header string) bool {
	for _, part := range strings.Split(header, ",") {
		token := strings.TrimSpace(strings.SplitN(part, ";", 2)[0])
		if strings.EqualFold(token, "gzip") {
			return true
		}
	}
	return false
}

// gzipNodeResponses gzips /node/* responses when the client accepts gzip.
// Agents never ask for it explicitly (http.Transport handles the header and
// transparent decompression), old agents send no Accept-Encoding and keep
// plain responses.
func gzipNodeResponses(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isRemoteNodeAPIEndpoint(r.URL.Path) || !requestAcceptsGzip(r.Header.Get("Accept-Encoding")) {
			next.ServeHTTP(w, r)
			return
		}
		// Both headers are set before the handler writes: net/http buffers
		// headers until the first Write.
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Add("Vary", "Accept-Encoding")
		rec := &gzipResponseWriter{ResponseWriter: w}
		rec.gz = gzip.NewWriter(rec.ResponseWriter)
		defer rec.gz.Close()
		next.ServeHTTP(rec, r)
	})
}

// gzipResponseWriter compresses everything the handler writes while keeping
// the original header map (Content-Type, status codes, http.Error).
type gzipResponseWriter struct {
	http.ResponseWriter
	gz *gzip.Writer
}

func (g *gzipResponseWriter) Write(b []byte) (int, error) {
	return g.gz.Write(b)
}

func (g *gzipResponseWriter) Flush() {
	if flusher, ok := g.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
	_ = g.gz.Flush()
}

func (g *gzipResponseWriter) Unwrap() http.ResponseWriter {
	return g.ResponseWriter
}
