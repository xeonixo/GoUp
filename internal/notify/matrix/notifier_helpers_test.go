package matrix

import (
	"strings"
	"testing"
	"time"

	"goup/internal/monitor"
)

func TestStatusEmoji(t *testing.T) {
	if got := statusEmoji(monitor.StatusUp); got == "" {
		t.Fatalf("expected emoji for up")
	}
	if got := statusEmoji(monitor.StatusDegraded); got == "" {
		t.Fatalf("expected emoji for degraded")
	}
	if got := statusEmoji(monitor.StatusDown); got == "" {
		t.Fatalf("expected emoji for down")
	}
}

func TestFormatTransitionMessage(t *testing.T) {
	plain, formatted := formatTransitionMessage(monitor.Transition{
		Monitor:      monitor.Monitor{Name: "DB", Kind: monitor.KindTCP, Target: "db:5432"},
		Previous:     monitor.StatusDown,
		Current:      monitor.StatusUp,
		CheckedAt:    time.Date(2026, 12, 27, 15, 4, 5, 0, time.UTC),
		ResultDetail: "ok",
	}, "en")
	if !strings.Contains(plain, "✅ DB is back UP") || !strings.Contains(plain, "db:5432") {
		t.Fatalf("unexpected plain message: %q", plain)
	}
	if !strings.Contains(formatted, "<b>DB</b>") || !strings.Contains(formatted, "<code>db:5432</code>") {
		t.Fatalf("unexpected formatted message: %q", formatted)
	}
	if strings.Contains(formatted, "\n") {
		t.Fatalf("formatted body must use <br>, not newlines: %q", formatted)
	}
}

func TestFormatTransitionMessageEscapesHTML(t *testing.T) {
	plain, formatted := formatTransitionMessage(monitor.Transition{
		Monitor:   monitor.Monitor{Name: "<b>DB</b>", Kind: monitor.KindTCP, Target: `db:5432"><img>`},
		Previous:  monitor.StatusUp,
		Current:   monitor.StatusDown,
		CheckedAt: time.Date(2026, 12, 27, 15, 4, 5, 0, time.UTC),
	}, "en")
	if !strings.Contains(plain, "<b>DB</b>") {
		t.Fatalf("plain body must keep the raw name: %q", plain)
	}
	if strings.Contains(formatted, "<b><b>") || !strings.Contains(formatted, "&lt;b&gt;DB&lt;/b&gt;") || !strings.Contains(formatted, "&lt;img&gt;") {
		t.Fatalf("formatted body must escape user content: %q", formatted)
	}
}

func TestFormatTransitionMessageTruncatesDetails(t *testing.T) {
	long := strings.Repeat("x", 500)
	plain, _ := formatTransitionMessage(monitor.Transition{
		Monitor:      monitor.Monitor{Name: "DB", Kind: monitor.KindTCP, Target: "db:5432"},
		Previous:     monitor.StatusUp,
		Current:      monitor.StatusDown,
		CheckedAt:    time.Date(2026, 12, 27, 15, 4, 5, 0, time.UTC),
		ResultDetail: long,
	}, "en")
	if len(plain) >= len(long) || !strings.HasSuffix(strings.TrimSpace(plain), "…") {
		t.Fatalf("details not truncated: %d chars", len(plain))
	}
}

func TestNotifierEnabled(t *testing.T) {
	n := &Notifier{endpointID: 1}
	if n.Enabled() {
		t.Fatalf("notifier without client should not be enabled")
	}
	n = &Notifier{client: &Client{homeserverURL: "https://m", accessToken: "t", roomID: "!r"}, endpointID: 1}
	if !n.Enabled() {
		t.Fatalf("notifier with client should be enabled")
	}
}

func TestFormatReminderMessage(t *testing.T) {
	tr := monitor.Transition{
		Monitor:  monitor.Monitor{Name: "DB", Kind: monitor.KindTCP, Target: "db:5432"},
		Previous: monitor.StatusDown, Current: monitor.StatusDown,
		CheckedAt: time.Now().UTC(), Reminder: true, OutageDuration: 135 * time.Minute,
	}
	if plain, _ := formatTransitionMessage(tr, "en"); !strings.Contains(plain, "DB: still DOWN for 2 h 15 min") {
		t.Fatalf("english reminder: %q", plain)
	}
	if plain, _ := formatTransitionMessage(tr, "de"); !strings.Contains(plain, "DB: weiterhin DOWN seit 2 h 15 min") {
		t.Fatalf("german reminder: %q", plain)
	}
	if _, formatted := formatTransitionMessage(tr, "en"); !strings.Contains(formatted, "<b>DB</b>: still DOWN for 2 h 15 min") {
		t.Fatalf("formatted reminder: %q", formatted)
	}
}
