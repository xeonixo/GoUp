package httpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"goup/internal/monitor"
	"goup/internal/notify/email/smtptest"
	store "goup/internal/store/sqlite"
)

func postStatusPageSubscriptionTestForm(env *statusTestEnv, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/acme/status/subscribe", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://example.test")
	req.RemoteAddr = "192.0.2.10:1234"
	rec := httptest.NewRecorder()
	env.s.handleRoot(rec, req)
	return rec
}

func requireStatusPageSubscriptionNotice(t *testing.T, rec *httptest.ResponseRecorder, want string) {
	t.Helper()
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusSeeOther, rec.Body.String())
	}
	location, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if got := location.Query().Get("notice"); got != want {
		t.Fatalf("notice = %q, want %q (location %q)", got, want, location)
	}
}

func takeStatusPageSubscriptionMail(t *testing.T, server *smtptest.Server) smtptest.Mail {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		mails := server.Take()
		if len(mails) == 1 {
			return mails[0]
		}
		if len(mails) > 1 {
			t.Fatalf("mails = %d, want 1", len(mails))
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for confirmation mail")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func statusPageSubscriptionConfirmURL(t *testing.T, mail smtptest.Mail) *url.URL {
	t.Helper()
	for _, field := range strings.Fields(mail.Body) {
		if !strings.Contains(field, "/status/subscribe/confirm?") {
			continue
		}
		link, err := url.Parse(field)
		if err != nil {
			t.Fatal(err)
		}
		return link
	}
	t.Fatalf("confirmation link missing from mail: %s", mail.Body)
	return nil
}

func TestStatusPageSubscriptionResubscribeRequiresOwnerConfirmation(t *testing.T) {
	env := newStatusTestEnv(t)
	ctx := context.Background()
	smtp := smtptest.Start(t)
	if err := env.s.controlStore.ConfigureSecretKeys("test-secret-key-1234567890abcdef"); err != nil {
		t.Fatal(err)
	}
	if err := env.s.controlStore.UpsertGlobalSMTPSettings(ctx, store.GlobalSMTPSettings{
		Host: smtp.Host, Port: smtp.Port, FromEmail: "noreply@example.com", TLSMode: "none",
	}, "smtp-password"); err != nil {
		t.Fatal(err)
	}
	if err := env.st.SaveStatusPageSettings(ctx, store.StatusPageSettings{Enabled: true}, []store.StatusPageMonitor{
		{MonitorID: env.upID, DisplayName: "Online Shop"},
		{MonitorID: env.hiddenID, DisplayName: "Database"},
	}); err != nil {
		t.Fatal(err)
	}
	foreignID, err := env.st.CreateMonitor(ctx, store.CreateMonitorParams{
		Name: "Private", Kind: monitor.KindTCP, Target: "127.0.0.1:1", Interval: time.Minute,
		Timeout: time.Second, Enabled: true, TLSMode: monitor.TLSModeNone,
	})
	if err != nil {
		t.Fatal(err)
	}

	subscribe := func(email, language string, monitorIDs ...int64) *url.URL {
		t.Helper()
		form := url.Values{"email": {email}, "language": {language}}
		for _, id := range monitorIDs {
			form.Add("monitor_id", strconv.FormatInt(id, 10))
		}
		rec := postStatusPageSubscriptionTestForm(env, form)
		requireStatusPageSubscriptionNotice(t, rec, "status_page.subscribe.check_email")
		return statusPageSubscriptionConfirmURL(t, takeStatusPageSubscriptionMail(t, smtp))
	}

	initialLink := subscribe("Owner@Example.com", "en", env.upID)
	requireStatusPageSubscriptionNotice(t, env.get(initialLink.RequestURI()), "status_page.subscribe.confirmed")
	initialSubs, err := env.st.ListConfirmedStatusPageSubscribersForMonitor(ctx, env.upID)
	if err != nil || len(initialSubs) != 1 {
		t.Fatalf("initial subscribers = %+v, err=%v", initialSubs, err)
	}
	original := initialSubs[0]
	if original.ConfirmedAt == nil || original.UnsubscribeTokenHash == "" {
		t.Fatalf("initial subscriber = %+v", original)
	}

	overLongLanguage := "de-" + strings.Repeat("x", 256)
	reSubscribeLink := subscribe("owner@example.com", overLongLanguage, env.hiddenID, foreignID)
	if got := reSubscribeLink.Query().Get("language"); got != "de" || strings.Contains(reSubscribeLink.String(), overLongLanguage) {
		t.Errorf("link language = %q, want de without the raw over-long value", got)
	}
	if got := reSubscribeLink.Query()["monitor_id"]; !slices.Equal(got, []string{strconv.FormatInt(env.hiddenID, 10)}) {
		t.Errorf("link monitor IDs = %v, want only %d", got, env.hiddenID)
	}
	beforeSubs, err := env.st.ListConfirmedStatusPageSubscribersForMonitor(ctx, env.upID)
	if err != nil || len(beforeSubs) != 1 {
		t.Fatalf("old selection before confirmation = %+v, err=%v", beforeSubs, err)
	}
	if beforeSubs[0].Email != original.Email || beforeSubs[0].Language != original.Language ||
		beforeSubs[0].UnsubscribeTokenHash != original.UnsubscribeTokenHash ||
		!beforeSubs[0].ConfirmedAt.Equal(*original.ConfirmedAt) {
		t.Fatalf("subscriber changed before confirmation: before=%+v after=%+v", original, beforeSubs[0])
	}
	if subs, err := env.st.ListConfirmedStatusPageSubscribersForMonitor(ctx, env.hiddenID); err != nil || len(subs) != 0 {
		t.Fatalf("new selection before confirmation = %+v, err=%v", subs, err)
	}

	requireStatusPageSubscriptionNotice(t, env.get(reSubscribeLink.RequestURI()), "status_page.subscribe.confirmed")
	if subs, err := env.st.ListConfirmedStatusPageSubscribersForMonitor(ctx, env.upID); err != nil || len(subs) != 0 {
		t.Fatalf("old selection after confirmation = %+v, err=%v", subs, err)
	}
	afterSubs, err := env.st.ListConfirmedStatusPageSubscribersForMonitor(ctx, env.hiddenID)
	if err != nil || len(afterSubs) != 1 {
		t.Fatalf("new selection after confirmation = %+v, err=%v", afterSubs, err)
	}
	after := afterSubs[0]
	if after.Email != original.Email || after.Language != "de" ||
		after.UnsubscribeTokenHash != original.UnsubscribeTokenHash ||
		!after.ConfirmedAt.Equal(*original.ConfirmedAt) {
		t.Fatalf("confirmed subscriber = %+v, original = %+v", after, original)
	}

	rec := env.get("/acme/status/subscribe/unsubscribe?token=" + url.QueryEscape(original.UnsubscribeTokenHash))
	if rec.Code != http.StatusOK {
		t.Fatalf("old unsubscribe link status = %d: %s", rec.Code, rec.Body.String())
	}
	if subs, err := env.st.ListConfirmedStatusPageSubscribersForMonitor(ctx, env.hiddenID); err != nil || len(subs) != 0 {
		t.Fatalf("subscribers after old unsubscribe link = %+v, err=%v", subs, err)
	}

	unknownLanguage := strings.Repeat("x", 5000)
	fallbackLink := subscribe("fallback@example.com", unknownLanguage)
	if got := fallbackLink.Query().Get("language"); got != defaultUILanguage {
		t.Errorf("link language length = %d, want fallback %q", len(got), defaultUILanguage)
	}
}
