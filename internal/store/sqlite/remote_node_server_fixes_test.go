package sqlite

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"goup/internal/monitor"
)

func TestListMonitorSnapshotsByIDs(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	mk := func(name string) int64 {
		id, err := st.CreateMonitor(ctx, CreateMonitorParams{
			Name: name, Kind: monitor.KindHTTPS, Target: "https://example.com",
			Interval: time.Minute, Timeout: 10 * time.Second, Enabled: true, TLSMode: monitor.TLSModeTLS,
		})
		if err != nil {
			t.Fatalf("create monitor: %v", err)
		}
		return id
	}
	first, second, third := mk("first"), mk("second"), mk("third")
	now := time.Now().UTC()
	for _, id := range []int64{first, second} {
		if err := st.SaveMonitorResult(ctx, monitor.Result{
			MonitorID: id, CheckedAt: now.Add(-time.Minute), Status: monitor.StatusUp, Message: "ok",
		}); err != nil {
			t.Fatalf("save result: %v", err)
		}
	}

	snapshots, err := st.ListMonitorSnapshotsByIDs(ctx, []int64{first, second, second, third})
	if err != nil {
		t.Fatalf("list snapshots by ids: %v", err)
	}
	if len(snapshots) != 3 {
		t.Fatalf("expected 3 deduped snapshots, got %d", len(snapshots))
	}
	byID := map[int64]monitor.Snapshot{}
	for _, snapshot := range snapshots {
		byID[snapshot.Monitor.ID] = snapshot
	}
	for _, id := range []int64{first, second} {
		if byID[id].LastResult == nil || byID[id].LastResult.Status != monitor.StatusUp {
			t.Fatalf("monitor %d: expected last result, got %+v", id, byID[id].LastResult)
		}
	}
	if byID[third].LastResult != nil {
		t.Fatalf("monitor %d must not have a last result", third)
	}

	empty, err := st.ListMonitorSnapshotsByIDs(ctx, nil)
	if err != nil || len(empty) != 0 {
		t.Fatalf("nil ids: snapshots=%v err=%v", empty, err)
	}
	unknown, err := st.ListMonitorSnapshotsByIDs(ctx, []int64{424242})
	if err != nil || len(unknown) != 0 {
		t.Fatalf("unknown ids: snapshots=%v err=%v", unknown, err)
	}
}

func TestMonitorIDsExist(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	id, err := st.CreateMonitor(ctx, CreateMonitorParams{
		Name: "Web", Kind: monitor.KindHTTPS, Target: "https://example.com",
		Interval: time.Minute, Timeout: 10 * time.Second, Enabled: true, TLSMode: monitor.TLSModeTLS,
	})
	if err != nil {
		t.Fatalf("create monitor: %v", err)
	}
	existing, err := st.MonitorIDsExist(ctx, []int64{id, id, 999999, 0, -5})
	if err != nil {
		t.Fatalf("monitor ids exist: %v", err)
	}
	if len(existing) != 1 || !existing[id] {
		t.Fatalf("expected only %d to exist, got %v", id, existing)
	}
	if none, err := st.MonitorIDsExist(ctx, nil); err != nil || len(none) != 0 {
		t.Fatalf("nil ids: %v err=%v", none, err)
	}
}

func TestRemoteNodeEventTruncatesAtRuneBoundary(t *testing.T) {
	ctx := context.Background()
	cp, dir := openTestControlPlane(t)
	tenant, err := cp.CreateTenant(ctx, "acme", "Acme", filepath.Join(dir, "acme.db"))
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	node, _, err := cp.CreateRemoteNode(ctx, tenant.ID, "edge", 120)
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	details := strings.Repeat("ä", 250)   // 500 bytes -> cut at 400 bytes
	userAgent := strings.Repeat("ü", 200)  // 400 bytes -> cut at 255 bytes (mid-rune)
	if err := cp.InsertRemoteNodeEvent(ctx, tenant.ID, node.NodeID, "report", "203.0.113.9", userAgent, details, time.Now().UTC()); err != nil {
		t.Fatalf("insert event: %v", err)
	}
	events, err := cp.ListRecentRemoteNodeEventsByTenant(ctx, tenant.ID, 10)
	if err != nil || len(events) != 1 {
		t.Fatalf("list events: count=%d err=%v", len(events), err)
	}
	event := events[0]
	if len(event.Details) != 400 || !utf8.ValidString(event.Details) {
		t.Fatalf("details: len=%d valid=%v", len(event.Details), utf8.ValidString(event.Details))
	}
	if len(event.UserAgent) != 254 || !utf8.ValidString(event.UserAgent) {
		t.Fatalf("user agent: len=%d valid=%v", len(event.UserAgent), utf8.ValidString(event.UserAgent))
	}
}

func TestTruncateAtRune(t *testing.T) {
	cases := []struct {
		in    string
		limit int
		want  string
	}{
		{"", 10, ""},
		{"abc", 10, "abc"},
		{"abcdefghij", 5, "abcde"},
		{"aébc", 2, "a"},
		{"aébc", 3, "aé"},
		{"日本語", 9, "日本語"},
		{"日本語", 8, "日本"},
		{"日本語", 7, "日本"},
		{"日本語", 3, "日"},
		{"日本語", 2, ""},
	}
	for _, c := range cases {
		if got := truncateAtRune(c.in, c.limit); got != c.want {
			t.Errorf("truncateAtRune(%q, %d) = %q, want %q", c.in, c.limit, got, c.want)
		}
	}
}

func TestTouchRemoteNodeLastAccepted(t *testing.T) {
	ctx := context.Background()
	cp, dir := openTestControlPlane(t)
	tenant, err := cp.CreateTenant(ctx, "acme", "Acme", filepath.Join(dir, "acme.db"))
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	node, _, err := cp.CreateRemoteNode(ctx, tenant.ID, "edge", 120)
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	accepted := time.Now().UTC().Truncate(time.Second)
	if err := cp.TouchRemoteNodeLastAccepted(ctx, node.ID, accepted); err != nil {
		t.Fatalf("touch last accepted: %v", err)
	}
	got, err := cp.GetRemoteNodeByTenantAndNodeID(ctx, tenant.ID, node.NodeID)
	if err != nil {
		t.Fatalf("reload node: %v", err)
	}
	if got.LastAcceptedAt == nil || !got.LastAcceptedAt.Equal(accepted) {
		t.Fatalf("last accepted = %v, want %v", got.LastAcceptedAt, accepted)
	}
	if got.LastSeenAt != nil {
		t.Fatalf("last seen must stay untouched, got %v", got.LastSeenAt)
	}

	seen := accepted.Add(time.Minute)
	if err := cp.TouchRemoteNodeLastSeen(ctx, node.ID, seen); err != nil {
		t.Fatalf("touch last seen: %v", err)
	}
	got, err = cp.GetRemoteNodeByTenantAndNodeID(ctx, tenant.ID, node.NodeID)
	if err != nil {
		t.Fatalf("reload node: %v", err)
	}
	if got.LastSeenAt == nil || !got.LastSeenAt.Equal(seen) {
		t.Fatalf("last seen = %v, want %v", got.LastSeenAt, seen)
	}
	if got.LastAcceptedAt == nil || !got.LastAcceptedAt.Equal(accepted) {
		t.Fatalf("last accepted must survive last-seen update, got %v", got.LastAcceptedAt)
	}
}

// Two concurrent polls must not both rotate onto the same stale current token:
// the token handed to one of them would then never authenticate, silently
// killing the node until a re-bootstrap.
func TestIssueRemoteNodeAccessTokenConcurrentRotation(t *testing.T) {
	ctx := context.Background()
	cp, dir := openTestControlPlane(t)
	tenant, err := cp.CreateTenant(ctx, "acme", "Acme", filepath.Join(dir, "acme.db"))
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	node, _, err := cp.CreateRemoteNode(ctx, tenant.ID, "edge", 120)
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	const rotations = 8
	tokens := make([]string, rotations)
	errs := make([]error, rotations)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < rotations; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			token, _, err := cp.IssueRemoteNodeAccessToken(ctx, node.ID, 5*time.Minute)
			tokens[i], errs[i] = token, err
		}(i)
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("rotation %d failed: %v", i, err)
		}
	}

	issued := make(map[string]string, rotations) // fingerprint -> token
	for _, token := range tokens {
		if token == "" {
			t.Fatal("expected issued token")
		}
		issued[remoteNodeTokenFingerprint(token)] = token
	}
	if len(issued) != rotations {
		t.Fatalf("expected %d distinct tokens, got %d", rotations, len(issued))
	}

	var currentFP, previousFP string
	if err := cp.db.QueryRowContext(ctx, `
SELECT access_token_fingerprint, previous_access_token_fingerprint FROM remote_nodes WHERE id = ?
`, node.ID).Scan(&currentFP, &previousFP); err != nil {
		t.Fatalf("load token state: %v", err)
	}
	if _, ok := issued[currentFP]; !ok {
		t.Fatalf("current fingerprint %q is not among the issued tokens", currentFP)
	}
	var prevToken string
	if previousFP != "" {
		token, ok := issued[previousFP]
		if !ok {
			t.Fatalf("previous fingerprint %q is not among the issued tokens (rotation chain broken)", previousFP)
		}
		prevToken = token
	}

	// Exactly the current and the previous token may authenticate; every other
	// issued token must be outside the chain.
	for fingerprint, token := range issued {
		_, err := cp.AuthenticateRemoteNodeAccessToken(ctx, token)
		valid := fingerprint == currentFP || (previousFP != "" && fingerprint == previousFP)
		if valid && err != nil {
			t.Fatalf("chain token %q must authenticate: %v", fingerprint, err)
		}
		if !valid && err == nil {
			t.Fatalf("non-chain token %q must not authenticate", fingerprint)
		}
	}
	_ = prevToken
}
