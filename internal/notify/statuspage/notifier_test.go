package statuspage

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"goup/internal/monitor"
	emailnotify "goup/internal/notify/email"
	store "goup/internal/store/sqlite"
)

type memSubStore struct {
	name        string
	onPage      bool
	subscribers []store.StatusPageSubscription
	disabled    bool
}

func (m *memSubStore) GetStatusPageSettings(context.Context) (store.StatusPageSettings, error) {
	return store.StatusPageSettings{Enabled: !m.disabled}, nil
}

func (m *memSubStore) ListConfirmedStatusPageSubscribersForMonitor(ctx context.Context, monitorID int64) ([]store.StatusPageSubscription, error) {
	return m.subscribers, nil
}

func (m *memSubStore) StatusPageDisplayNameForMonitor(ctx context.Context, monitorID int64) (string, bool, error) {
	return m.name, m.onPage, nil
}

type memSMTP struct {
	cfg store.GlobalSMTPDeliveryConfig
}

func (m memSMTP) GetGlobalSMTPDeliveryConfig(ctx context.Context) (store.GlobalSMTPDeliveryConfig, error) {
	return m.cfg, nil
}

func TestNotifierSkipsNonPublicTransitions(t *testing.T) {
	n := NewNotifier(memSMTP{}, &memSubStore{name: "Shop", onPage: true}, 1, "http://example.test", "acme")
	err := n.Notify(context.Background(), monitor.Transition{
		Monitor: monitor.Monitor{ID: 1}, Previous: monitor.StatusUp, Current: monitor.StatusDegraded,
	})
	if err != monitor.ErrNoRecipients {
		t.Fatalf("err = %v", err)
	}
}

func TestNotifierSendsDownWithoutLeaks(t *testing.T) {
	var sent []struct{ to, subject, body string }
	n := NewNotifier(memSMTP{cfg: store.GlobalSMTPDeliveryConfig{
		Settings: store.GlobalSMTPSettings{Host: "smtp.example", Port: 587, FromEmail: "noreply@example.com"},
		Password: "secret",
	}}, &memSubStore{
		name:   "Online Shop",
		onPage: true,
		subscribers: []store.StatusPageSubscription{{
			Email: "visitor@example.com", Language: "en", UnsubscribeTokenHash: "goup_ss_abc",
		}},
	}, 7, "http://example.test", "acme")
	n.sendMail = func(_ context.Context, _ store.GlobalSMTPDeliveryConfig, m emailnotify.Message) error {
		sent = append(sent, struct{ to, subject, body string }{m.To, m.Subject, m.Body})
		return nil
	}
	err := n.Notify(context.Background(), monitor.Transition{
		Monitor:      monitor.Monitor{ID: 1, Name: "secret-internal", Target: "10.9.8.7:443"},
		Previous:     monitor.StatusUp,
		Current:      monitor.StatusDown,
		CheckedAt:    time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC),
		ResultDetail: "dial tcp 10.9.8.7:443: connection refused",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 {
		t.Fatalf("sent = %d", len(sent))
	}
	if !strings.Contains(sent[0].subject, "Online Shop") {
		t.Fatalf("subject = %q", sent[0].subject)
	}
	for _, leak := range []string{"10.9.8.7", "secret-internal", "connection refused"} {
		if strings.Contains(sent[0].body, leak) || strings.Contains(sent[0].subject, leak) {
			t.Errorf("mail leaks %q", leak)
		}
	}
	if !strings.Contains(sent[0].body, "/acme/status/subscribe/unsubscribe?token=goup_ss_abc") {
		t.Fatalf("missing unsubscribe link: %s", sent[0].body)
	}
}

// A disabled status page is not public, so its subscribers must not get incident mail either.
func TestNotifierSkipsDisabledStatusPage(t *testing.T) {
	var sent int
	n := NewNotifier(memSMTP{cfg: store.GlobalSMTPDeliveryConfig{
		Settings: store.GlobalSMTPSettings{Host: "smtp.example", Port: 587, FromEmail: "noreply@example.com"},
		Password: "secret",
	}}, &memSubStore{
		name:     "Online Shop",
		onPage:   true,
		disabled: true,
		subscribers: []store.StatusPageSubscription{{
			Email: "visitor@example.com", Language: "en", UnsubscribeTokenHash: "goup_ss_abc",
		}},
	}, 7, "http://example.test", "acme")
	n.sendMail = func(context.Context, store.GlobalSMTPDeliveryConfig, emailnotify.Message) error {
		sent++
		return nil
	}
	err := n.Notify(context.Background(), monitor.Transition{
		Monitor:  monitor.Monitor{ID: 1, Name: "Shop"},
		Previous: monitor.StatusUp,
		Current:  monitor.StatusDown,
	})
	if err != monitor.ErrNoRecipients || sent != 0 {
		t.Fatalf("err = %v, sent = %d", err, sent)
	}
}

// One subscriber address the mail server refuses must not fail the delivery for the others, but a
// list that nobody could be reached on is a failure.
func TestNotifierHandlesRejectedSubscriberAddresses(t *testing.T) {
	newNotifier := func(sent *[]string) *Notifier {
		n := NewNotifier(memSMTP{cfg: store.GlobalSMTPDeliveryConfig{
			Settings: store.GlobalSMTPSettings{Host: "smtp.example", Port: 587, FromEmail: "noreply@example.com"},
			Password: "secret",
		}}, &memSubStore{name: "Shop", onPage: true, subscribers: []store.StatusPageSubscription{
			{Email: "gone@example.com", Language: "en", UnsubscribeTokenHash: "goup_ss_a"},
			{Email: "visitor@example.com", Language: "en", UnsubscribeTokenHash: "goup_ss_b"},
		}}, 7, "http://example.test", "acme")
		n.sendMail = func(_ context.Context, _ store.GlobalSMTPDeliveryConfig, m emailnotify.Message) error {
			if strings.HasPrefix(m.To, "gone@") {
				return fmt.Errorf("gone@example.com: %w", emailnotify.ErrRecipientRejected)
			}
			*sent = append(*sent, m.To)
			return nil
		}
		return n
	}
	transition := monitor.Transition{Monitor: monitor.Monitor{ID: 1, Name: "Shop"}, Previous: monitor.StatusUp, Current: monitor.StatusDown}

	var sent []string
	if err := newNotifier(&sent).Notify(context.Background(), transition); err != nil {
		t.Fatalf("one rejected address must not fail the delivery: %v", err)
	}
	if len(sent) != 1 || sent[0] != "visitor@example.com" {
		t.Fatalf("sent = %v", sent)
	}

	// Nobody reachable at all: the channel is broken, not silently fine.
	allRejected := newNotifier(&sent)
	allRejected.sendMail = func(context.Context, store.GlobalSMTPDeliveryConfig, emailnotify.Message) error {
		return emailnotify.ErrRecipientRejected
	}
	next := transition
	next.CheckedAt = time.Now()
	if err := allRejected.Notify(context.Background(), next); err == nil {
		t.Fatal("a list of only rejected addresses must be reported")
	}
}
