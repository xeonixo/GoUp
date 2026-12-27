package matrix

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"goup/internal/monitor"
)

type fakeRefStore struct {
	refs map[string]string
}

func (s *fakeRefStore) MatrixMessageRef(_ context.Context, monitorID, targetID int64) (string, error) {
	return s.refs[fmt.Sprintf("%d:%d", monitorID, targetID)], nil
}

func (s *fakeRefStore) SetMatrixMessageRef(_ context.Context, monitorID, targetID int64, eventID string) error {
	if s.refs == nil {
		s.refs = map[string]string{}
	}
	s.refs[fmt.Sprintf("%d:%d", monitorID, targetID)] = eventID
	return nil
}

func (s *fakeRefStore) DeleteMatrixMessageRef(_ context.Context, monitorID, targetID int64) error {
	delete(s.refs, fmt.Sprintf("%d:%d", monitorID, targetID))
	return nil
}

// recordingServer returns a fresh event id per request and records every payload.
type recordingServer struct {
	client  *Client
	payload []map[string]any
	fail    bool
}

func newRecordingServer(t *testing.T) *recordingServer {
	t.Helper()
	t.Setenv("GOUP_ALLOW_PRIVATE_INTEGRATIONS", "true")
	rs := &recordingServer{}
	rs.client = newMatrixTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		rs.payload = append(rs.payload, payload)
		// fail only rejects edits so the fallback send still succeeds.
		if rs.fail {
			if _, isEdit := payload["m.relates_to"]; isEdit {
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
		fmt.Fprintf(w, `{"event_id":"$%d"}`, len(rs.payload))
	})
	return rs
}

func (rs *recordingServer) sends() int { return len(rs.payload) }

func (rs *recordingServer) edits() int {
	count := 0
	for _, p := range rs.payload {
		if _, ok := p["m.relates_to"]; ok {
			count++
		}
	}
	return count
}

func downTransition() monitor.Transition {
	return monitor.Transition{Monitor: monitor.Monitor{ID: 7}, Previous: monitor.StatusUp, Current: monitor.StatusDown}
}

func TestDeliverKeepsOneMessagePerOutage(t *testing.T) {
	rs := newRecordingServer(t)
	refs := &fakeRefStore{}
	n := &Notifier{refStore: refs}
	ctx := context.Background()

	// DOWN opens a new message and is remembered.
	if err := n.deliver(ctx, rs.client, downTransition(), 42, "down", "<b>down</b>"); err != nil {
		t.Fatalf("down: %v", err)
	}
	if rs.sends() != 1 || rs.edits() != 0 || refs.refs["7:42"] != "$1" {
		t.Fatalf("down: sends=%d edits=%d refs=%v", rs.sends(), rs.edits(), refs.refs)
	}

	// The reminder edits the down message and keeps the ref.
	reminder := downTransition()
	reminder.Reminder = true
	reminder.Previous = monitor.StatusDown
	if err := n.deliver(ctx, rs.client, reminder, 42, "still down", "<b>still down</b>"); err != nil {
		t.Fatalf("reminder: %v", err)
	}
	if rs.sends() != 2 || rs.edits() != 1 || refs.refs["7:42"] != "$1" {
		t.Fatalf("reminder: sends=%d edits=%d refs=%v", rs.sends(), rs.edits(), refs.refs)
	}

	// Recovery edits the same message and clears the ref.
	recovery := monitor.Transition{Monitor: monitor.Monitor{ID: 7}, Previous: monitor.StatusDown, Current: monitor.StatusUp}
	if err := n.deliver(ctx, rs.client, recovery, 42, "up", "<b>up</b>"); err != nil {
		t.Fatalf("recovery: %v", err)
	}
	if rs.sends() != 3 || rs.edits() != 2 || refs.refs["7:42"] != "" {
		t.Fatalf("recovery: sends=%d edits=%d refs=%v", rs.sends(), rs.edits(), refs.refs)
	}

	// The next outage opens a fresh message.
	if err := n.deliver(ctx, rs.client, downTransition(), 42, "down again", "<b>down</b>"); err != nil {
		t.Fatalf("second down: %v", err)
	}
	if rs.sends() != 4 || rs.edits() != 2 || refs.refs["7:42"] != "$4" {
		t.Fatalf("second down: sends=%d edits=%d refs=%v", rs.sends(), rs.edits(), refs.refs)
	}
}

func TestDeliverFallsBackToNewMessageWithoutRef(t *testing.T) {
	rs := newRecordingServer(t)
	refs := &fakeRefStore{}
	n := &Notifier{refStore: refs}
	ctx := context.Background()

	// Recovery without a remembered down message: new message, no ref stored.
	recovery := monitor.Transition{Monitor: monitor.Monitor{ID: 7}, Previous: monitor.StatusDown, Current: monitor.StatusUp}
	if err := n.deliver(ctx, rs.client, recovery, 42, "up", "<b>up</b>"); err != nil {
		t.Fatalf("recovery: %v", err)
	}
	if rs.sends() != 1 || rs.edits() != 0 || len(refs.refs) != 0 {
		t.Fatalf("recovery: sends=%d edits=%d refs=%v", rs.sends(), rs.edits(), refs.refs)
	}

	// Stale ref whose edit the server rejects: fall back to a new message and
	// make it the new outage carrier.
	if err := refs.SetMatrixMessageRef(ctx, 7, 42, "$stale"); err != nil {
		t.Fatal(err)
	}
	rs.fail = true
	reminder := downTransition()
	reminder.Reminder = true
	reminder.Previous = monitor.StatusDown
	if err := n.deliver(ctx, rs.client, reminder, 42, "still down", "<b>still down</b>"); err != nil {
		t.Fatalf("reminder with stale ref: %v", err)
	}
	rs.fail = false
	// 3 requests total: recovery, the rejected edit attempt and the fallback send;
	// the fallback must be a plain new message that becomes the new ref.
	if rs.sends() != 3 || rs.edits() != 1 {
		t.Fatalf("reminder with stale ref: sends=%d edits=%d", rs.sends(), rs.edits())
	}
	if _, isEdit := rs.payload[2]["m.relates_to"]; isEdit {
		t.Fatalf("fallback must be a new message: %v", rs.payload[2])
	}
	// The failed edit request consumed an event id slot server-side.
	if refs.refs["7:42"] == "$stale" || refs.refs["7:42"] == "" {
		t.Fatalf("ref must point at the fallback message, got %q", refs.refs["7:42"])
	}
}

func TestDeliverWithoutRefStoreAlwaysSendsNewMessages(t *testing.T) {
	rs := newRecordingServer(t)
	n := &Notifier{}
	ctx := context.Background()

	reminder := downTransition()
	reminder.Reminder = true
	reminder.Previous = monitor.StatusDown
	for i := 0; i < 2; i++ {
		if err := n.deliver(ctx, rs.client, reminder, 42, "still down", "<b>still down</b>"); err != nil {
			t.Fatalf("reminder: %v", err)
		}
	}
	if rs.sends() != 2 || rs.edits() != 0 {
		t.Fatalf("without ref store: sends=%d edits=%d", rs.sends(), rs.edits())
	}
}
