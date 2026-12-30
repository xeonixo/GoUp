package sqlite

import (
	"context"
	"database/sql"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestStatusPageSubscriptionDoubleOptIn(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	id, err := st.CreateMonitor(ctx, CreateMonitorParams{
		Name: "Shop", Kind: "tcp", Target: "10.9.8.7:443", Interval: time.Minute, Timeout: time.Second,
		Enabled: true, TLSMode: "none", ConfirmAfter: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveStatusPageSettings(ctx, StatusPageSettings{Enabled: true}, []StatusPageMonitor{{MonitorID: id, DisplayName: "Online Shop"}}); err != nil {
		t.Fatal(err)
	}

	confirm, err := st.UpsertPendingStatusPageSubscription(ctx, "Visitor@Example.com", "de", []int64{id})
	if err != nil || confirm == "" {
		t.Fatalf("pending: token=%q err=%v", confirm, err)
	}
	subs, err := st.ListConfirmedStatusPageSubscribersForMonitor(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(subs) != 0 {
		t.Fatalf("confirmed before opt-in: %d", len(subs))
	}

	unsub, err := st.ConfirmStatusPageSubscription(ctx, confirm)
	if err != nil || unsub == "" {
		t.Fatalf("confirm: unsub=%q err=%v", unsub, err)
	}
	subs, err = st.ListConfirmedStatusPageSubscribersForMonitor(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(subs) != 1 || subs[0].Email != "Visitor@Example.com" || subs[0].Language != "de" {
		t.Fatalf("subs = %+v", subs)
	}
	if name, ok, err := st.StatusPageDisplayNameForMonitor(ctx, id); err != nil || !ok || name != "Online Shop" {
		t.Fatalf("display name = %q ok=%v err=%v", name, ok, err)
	}

	// Re-subscribe while confirmed requires a new confirmation and keeps the old unsubscribe token valid.
	again, err := st.UpsertPendingStatusPageSubscription(ctx, "visitor@example.com", "en", nil)
	if err != nil || again == "" {
		t.Fatalf("already confirmed upsert: token=%q err=%v", again, err)
	}

	if err := st.UnsubscribeStatusPageSubscription(ctx, unsub); err != nil {
		t.Fatal(err)
	}
	subs, err = st.ListConfirmedStatusPageSubscribersForMonitor(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(subs) != 0 {
		t.Fatalf("after unsubscribe: %d", len(subs))
	}
}

func TestStatusPageSubscriptionConfirmExpiry(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	id, err := st.CreateMonitor(ctx, CreateMonitorParams{
		Name: "API", Kind: "tcp", Target: "10.1.1.1:443", Interval: time.Minute, Timeout: time.Second,
		Enabled: true, TLSMode: "none", ConfirmAfter: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveStatusPageSettings(ctx, StatusPageSettings{Enabled: true}, []StatusPageMonitor{{MonitorID: id}}); err != nil {
		t.Fatal(err)
	}
	token, err := st.UpsertPendingStatusPageSubscription(ctx, "a@b.co", "en", []int64{id})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `
UPDATE status_page_subscriptions SET confirm_sent_at = ? WHERE email_normalized = ?
`, time.Now().UTC().Add(-statusPageConfirmTokenTTL-time.Minute), "a@b.co"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConfirmStatusPageSubscription(ctx, token); err == nil {
		t.Fatal("expected expired confirm to fail")
	}
}

type statusPageSubscriptionTestSnapshot struct {
	email            string
	language         string
	confirmHash      string
	unsubscribeToken string
	confirmedAt      time.Time
	confirmSentAt    *time.Time
	monitorIDs       []int64
}

func readStatusPageSubscriptionTestSnapshot(t *testing.T, st *Store, normalizedEmail string) statusPageSubscriptionTestSnapshot {
	t.Helper()
	ctx := context.Background()
	var snapshot statusPageSubscriptionTestSnapshot
	var confirmedAt, sentAt sql.NullTime
	err := st.db.QueryRowContext(ctx, `
SELECT email, language, confirm_token_hash, unsubscribe_token_hash, confirmed_at, confirm_sent_at
FROM status_page_subscriptions WHERE email_normalized = ?
`, normalizedEmail).Scan(&snapshot.email, &snapshot.language, &snapshot.confirmHash, &snapshot.unsubscribeToken, &confirmedAt, &sentAt)
	if err != nil {
		t.Fatal(err)
	}
	if confirmedAt.Valid {
		snapshot.confirmedAt = confirmedAt.Time
	}
	if sentAt.Valid {
		at := sentAt.Time
		snapshot.confirmSentAt = &at
	}
	rows, err := st.db.QueryContext(ctx, `
SELECT sm.monitor_id FROM status_page_subscription_monitors sm
JOIN status_page_subscriptions s ON s.id = sm.subscription_id
WHERE s.email_normalized = ? ORDER BY sm.monitor_id
`, normalizedEmail)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		snapshot.monitorIDs = append(snapshot.monitorIDs, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func newStatusPageSubscriptionPreferencesFixture(t *testing.T) (*Store, int64, int64) {
	t.Helper()
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	create := func(name, target string) int64 {
		t.Helper()
		id, err := st.CreateMonitor(ctx, CreateMonitorParams{
			Name: name, Kind: "tcp", Target: target, Interval: time.Minute, Timeout: time.Second,
			Enabled: true, TLSMode: "none", ConfirmAfter: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	firstID := create("First", "10.9.8.7:443")
	secondID := create("Second", "10.9.8.8:443")
	if err := st.SaveStatusPageSettings(ctx, StatusPageSettings{Enabled: true}, []StatusPageMonitor{{MonitorID: firstID}, {MonitorID: secondID}}); err != nil {
		t.Fatal(err)
	}
	return st, firstID, secondID
}

func TestStatusPageSubscriptionConfirmedResubscribeRequiresConfirmation(t *testing.T) {
	st, firstID, secondID := newStatusPageSubscriptionPreferencesFixture(t)
	ctx := context.Background()
	confirm, err := st.UpsertPendingStatusPageSubscription(ctx, "Owner@Example.com", "de", []int64{firstID})
	if err != nil {
		t.Fatal(err)
	}
	originalUnsub, err := st.ConfirmStatusPageSubscription(ctx, confirm)
	if err != nil || originalUnsub == "" {
		t.Fatalf("initial confirm: token=%q err=%v", originalUnsub, err)
	}
	before := readStatusPageSubscriptionTestSnapshot(t, st, "owner@example.com")
	if before.confirmedAt.IsZero() || before.unsubscribeToken != originalUnsub {
		t.Fatalf("initial subscription = %+v", before)
	}

	again, err := st.UpsertPendingStatusPageSubscription(ctx, "owner@example.com", "en", []int64{secondID})
	if err != nil || again == "" {
		t.Fatalf("confirmed re-subscribe: token=%q err=%v", again, err)
	}
	pending := readStatusPageSubscriptionTestSnapshot(t, st, "owner@example.com")
	if pending.email != before.email || pending.language != before.language ||
		!pending.confirmedAt.Equal(before.confirmedAt) || pending.unsubscribeToken != before.unsubscribeToken ||
		!slices.Equal(pending.monitorIDs, before.monitorIDs) {
		t.Fatalf("confirmed subscription changed before opt-in: before=%+v after=%+v", before, pending)
	}
	if pending.confirmHash == "" || pending.confirmHash == before.confirmHash || pending.confirmSentAt == nil {
		t.Fatalf("confirmation token was not rotated: before=%+v after=%+v", before, pending)
	}
	if subs, err := st.ListConfirmedStatusPageSubscribersForMonitor(ctx, firstID); err != nil || len(subs) != 1 {
		t.Fatalf("old selection before opt-in = %+v, err=%v", subs, err)
	}
	if subs, err := st.ListConfirmedStatusPageSubscribersForMonitor(ctx, secondID); err != nil || len(subs) != 0 {
		t.Fatalf("new selection before opt-in = %+v, err=%v", subs, err)
	}

	gotUnsub, err := st.ConfirmStatusPageSubscription(ctx, again, StatusPageSubscriptionConfirmOptions{Language: "en", MonitorIDs: []int64{secondID}})
	if err != nil || gotUnsub != originalUnsub {
		t.Fatalf("confirmed opt-in: token=%q want %q err=%v", gotUnsub, originalUnsub, err)
	}
	after := readStatusPageSubscriptionTestSnapshot(t, st, "owner@example.com")
	if after.email != before.email || after.language != "en" ||
		!after.confirmedAt.Equal(before.confirmedAt) || after.unsubscribeToken != originalUnsub ||
		!slices.Equal(after.monitorIDs, []int64{secondID}) || after.confirmHash != "" || after.confirmSentAt != nil {
		t.Fatalf("confirmed preferences = %+v", after)
	}

	allConfirm, err := st.UpsertPendingStatusPageSubscription(ctx, "owner@example.com", "de", nil)
	if err != nil || allConfirm == "" {
		t.Fatalf("all-monitor re-subscribe: token=%q err=%v", allConfirm, err)
	}
	gotUnsub, err = st.ConfirmStatusPageSubscription(ctx, allConfirm, StatusPageSubscriptionConfirmOptions{Language: "de"})
	if err != nil || gotUnsub != originalUnsub {
		t.Fatalf("all-monitor opt-in: token=%q want %q err=%v", gotUnsub, originalUnsub, err)
	}
	all := readStatusPageSubscriptionTestSnapshot(t, st, "owner@example.com")
	if all.language != "de" || !slices.Equal(all.monitorIDs, []int64{firstID, secondID}) || all.unsubscribeToken != originalUnsub || !all.confirmedAt.Equal(before.confirmedAt) {
		t.Fatalf("all-monitor preferences = %+v", all)
	}
	if err := st.UnsubscribeStatusPageSubscription(ctx, originalUnsub); err != nil {
		t.Fatalf("old unsubscribe token: %v", err)
	}
}

func TestStatusPageSubscriptionPendingConfirmIgnoresPreferences(t *testing.T) {
	st, firstID, secondID := newStatusPageSubscriptionPreferencesFixture(t)
	ctx := context.Background()
	confirm, err := st.UpsertPendingStatusPageSubscription(ctx, "pending@example.com", "de", []int64{firstID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConfirmStatusPageSubscription(ctx, confirm, StatusPageSubscriptionConfirmOptions{Language: "en", MonitorIDs: []int64{secondID}}); err != nil {
		t.Fatal(err)
	}
	snapshot := readStatusPageSubscriptionTestSnapshot(t, st, "pending@example.com")
	if snapshot.language != "de" || !slices.Equal(snapshot.monitorIDs, []int64{firstID}) {
		t.Fatalf("pending preferences changed from link: %+v", snapshot)
	}
}
