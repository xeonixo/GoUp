package remotenode

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// spoolFileName is the JSONL file the pending report results are persisted to
// when REMOTE_NODE_DATA_DIR is configured.
const spoolFileName = "pending-results.spool"

// resultSpool is the optional persistent mirror of the in-memory pending
// buffer: one JSON-encoded reportResult per line. All operations are guarded
// by a mutex so worker goroutines can enqueue concurrently. On any I/O error
// the spool logs a warning and permanently degrades to in-memory-only mode —
// a broken disk must never take the agent down.
type resultSpool struct {
	mu     sync.Mutex
	path   string
	logger *slog.Logger
	failed bool
}

// openResultSpool prepares the spool inside dataDir. It returns nil (spool
// disabled, warning logged) when dataDir is empty or cannot be created.
func openResultSpool(dataDir string, logger *slog.Logger) *resultSpool {
	dir := strings.TrimSpace(dataDir)
	if dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		logger.Warn("remote node spool disabled: cannot create data dir", "dir", dir, "error", err)
		return nil
	}
	return &resultSpool{
		path:   filepath.Join(dir, spoolFileName),
		logger: logger,
	}
}

// load returns the persisted pending results, oldest first. Invalid lines are
// skipped with a warning; a missing file is not an error (first start).
// The caller must not hold the report queue lock.
func (s *resultSpool) load() []reportResult {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := os.ReadFile(s.path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			s.logger.Warn("remote node spool: read failed; starting without persisted results",
				"path", s.path, "error", err)
		}
		return nil
	}
	var results []reportResult
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var item reportResult
		if err := json.Unmarshal([]byte(line), &item); err != nil {
			s.logger.Warn("remote node spool: skipping invalid line", "path", s.path, "line", i+1)
			continue
		}
		results = append(results, item)
	}
	return results
}

// append persists a single freshly enqueued result as one JSONL line.
func (s *resultSpool) append(item reportResult) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed {
		return
	}
	line, err := json.Marshal(item)
	if err != nil {
		s.degradeLocked("encode", err)
		return
	}
	file, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		s.degradeLocked("open", err)
		return
	}
	defer file.Close()
	if _, err := file.Write(append(line, '\n')); err != nil {
		s.degradeLocked("write", err)
	}
}

// rewrite atomically replaces the spool file content with the given pending
// results (source of truth: the in-memory queue). Called after a report batch
// was accepted to remove the sent entries.
func (s *resultSpool) rewrite(items []reportResult) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed {
		return
	}
	var buf bytes.Buffer
	for _, item := range items {
		line, err := json.Marshal(item)
		if err != nil {
			continue
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o644); err != nil {
		s.degradeLocked("write temporary file", err)
		return
	}
	if err := os.Rename(tmp, s.path); err != nil {
		s.degradeLocked("rename", err)
	}
}

// degradeLocked switches the spool into in-memory-only mode after an I/O
// error. Failures are sticky so a broken disk does not spam the log.
func (s *resultSpool) degradeLocked(operation string, err error) {
	if s.failed {
		return
	}
	s.failed = true
	s.logger.Warn("remote node spool disabled after I/O error; continuing in memory only",
		"operation", operation, "path", s.path, "error", err)
}
