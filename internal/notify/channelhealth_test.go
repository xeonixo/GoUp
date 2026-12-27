package notify

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"goup/internal/monitor"
	"goup/internal/notify/email/smtptest"
	store "goup/internal/store/sqlite"
)

func TestCheckChannelsWarnsAboutBrokenChannel(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	cp, err := store.OpenControlPlane(ctx, filepath.Join(dir, "cp.db"))
	must(err)
	defer cp.Close()
	must(cp.ConfigureSecretKey("test-secret-key-0123456789"))
	app, err := store.Open(ctx, filepath.Join(dir, "acme.db"))
	must(err)
	defer app.Close()
	tenant, err := cp.CreateTenant(ctx, "acme", "Acme", filepath.Join(dir, "acme.db"))
	must(err)
	admin, err := cp.CreateLocalUserForTenant(ctx, tenant.ID, "admin", "correct-horse-battery", "admin@example.org", "Admin", "admin")
	must(err)
	// E-mail alerts are off: the warning has to arrive anyway.
	must(cp.SaveUserNotificationSettings(ctx, tenant.ID, admin.UserID, false, true, "https://matrix.example.org", "!room:example.org", "token"))
	smtp := smtptest.Start(t)
	setSMTP := func(port int) {
		must(cp.UpsertGlobalSMTPSettings(ctx, store.GlobalSMTPSettings{Host: "127.0.0.1", Port: port, FromEmail: "goup@example.org", TLSMode: "none"}, "secret"))
	}
	port := smtp.Port
	setSMTP(port)
	matrixID, _, err := EnsureSystemEndpoints(ctx, app)
	must(err)
	monitorID, err := app.CreateMonitor(ctx, store.CreateMonitorParams{Name: "Web", Kind: monitor.KindHTTPS, Target: "https://example.com", Interval: time.Minute, Timeout: 10 * time.Second, Enabled: true, TLSMode: monitor.TLSModeTLS})
	must(err)
	fail := func(n int) {
		for range n {
			must(app.RecordNotificationEvent(ctx, monitorID, matrixID, "status_transition", nil, "matrix <b>403</b>"))
		}
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	start := time.Now().UTC()
	check := func(after time.Duration, wantMails, wantFaults int, contains ...string) {
		t.Helper()
		must(CheckChannels(ctx, logger, cp, app, Options{TenantID: tenant.ID, TenantSlug: "acme", BaseURL: "https://goup.example"}, start.Add(after)))
		mails := smtp.Take()
		if len(mails) != wantMails {
			t.Fatalf("after %v: %d mails, want %d: %+v", after, len(mails), wantMails, mails)
		}
		for _, want := range contains {
			if !strings.Contains(mails[0].Subject+mails[0].Body, want) {
				t.Fatalf("mail lacks %q:\n%s", want, mails[0].Raw)
			}
		}
		faults, err := app.ChannelFaults(ctx)
		must(err)
		if len(faults) != wantFaults {
			t.Fatalf("after %v: faults = %+v, want %d", after, faults, wantFaults)
		}
	}

	fail(2)
	check(30*time.Minute, 0, 0)
	fail(1)
	check(time.Minute, 0, 0) // retries can still succeed
	check(30*time.Minute, 1, 1, "Matrix does not deliver", "matrix &lt;b&gt;403&lt;/b&gt;", "https://goup.example/acme/")
	check(35*time.Minute, 0, 1)
	check(25*time.Hour, 1, 1)

	must(app.MarkNotificationChannelWorking(ctx, "matrix", 0))
	check(26*time.Hour, 1, 0, "Matrix delivers notifications again")
	check(27*time.Hour, 0, 0)

	// No way to deliver the warning: try again after an hour, not after a day.
	fail(3)
	setSMTP(1)
	check(30*time.Hour, 0, 1)
	setSMTP(port)
	check(30*time.Hour+5*time.Minute, 0, 1)
	check(31*time.Hour, 1, 1)

	// A delivered notification also ends the fault.
	now := time.Now().UTC()
	must(app.RecordNotificationEvent(ctx, monitorID, matrixID, "status_transition", &now, ""))
	check(32*time.Hour, 1, 0, "again")

	// Switching the channel off ends the warnings without a message.
	fail(3)
	check(60*time.Hour, 1, 1)
	must(cp.SaveUserNotificationSettings(ctx, tenant.ID, admin.UserID, false, false, "", "", ""))
	check(90*time.Hour, 0, 0)
}

// A changed encryption key makes the stored channel secrets unreadable. The warning must still say
// that the channel is broken, and it must go on with the other channels.
func TestCheckChannelsReportsUnreadableSecrets(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	cp, err := store.OpenControlPlane(ctx, filepath.Join(dir, "cp.db"))
	must(err)
	defer cp.Close()
	must(cp.ConfigureSecretKey("first-secret-key-0123456789"))
	app, err := store.Open(ctx, filepath.Join(dir, "acme.db"))
	must(err)
	defer app.Close()
	tenant, err := cp.CreateTenant(ctx, "acme", "Acme", filepath.Join(dir, "acme.db"))
	must(err)
	admin, err := cp.CreateLocalUserForTenant(ctx, tenant.ID, "admin", "correct-horse-battery", "admin@example.org", "Admin", "admin")
	must(err)
	// Mail alerts are in use; the admin can also be reached by Matrix.
	must(cp.SaveUserNotificationSettings(ctx, tenant.ID, admin.UserID, true, false, "", "", ""))
	smtp := smtptest.Start(t)
	must(cp.UpsertGlobalSMTPSettings(ctx, store.GlobalSMTPSettings{Host: "127.0.0.1", Port: smtp.Port, FromEmail: "goup@example.org", TLSMode: "none"}, "secret"))
	matrixID, emailID, err := EnsureSystemEndpoints(ctx, app)
	must(err)
	monitorID, err := app.CreateMonitor(ctx, store.CreateMonitorParams{Name: "Web", Kind: monitor.KindHTTPS, Target: "https://example.com", Interval: time.Minute, Timeout: 10 * time.Second, Enabled: true, TLSMode: monitor.TLSModeTLS})
	must(err)

	// The key changed. The Matrix token is stored again with the new key, the SMTP password is not.
	must(cp.ConfigureSecretKey("second-secret-key-0123456789"))
	must(cp.SaveUserNotificationSettings(ctx, tenant.ID, admin.UserID, true, true, "https://matrix.example.org", "!room:example.org", "token"))
	for range 3 {
		must(app.RecordNotificationEvent(ctx, monitorID, emailID, "status_transition_email", nil, "decrypt smtp password: cipher: message authentication failed"))
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	opts := Options{TenantID: tenant.ID, TenantSlug: "acme", BaseURL: "https://goup.example"}
	// The failed events must be older than the retries the dispatcher still runs.
	now := time.Now().UTC().Add(30 * time.Minute)
	if err := CheckChannels(ctx, logger, cp, app, opts, now); err != nil {
		t.Fatalf("one channel with unreadable secrets must not abort the check: %v", err)
	}
	faults, err := app.ChannelFaults(ctx)
	must(err)
	if len(faults) != 1 || faults[0].Kind != "email" || !strings.Contains(faults[0].Error, "cannot be decrypted") {
		t.Fatalf("faults = %+v, want only the e-mail channel reported", faults)
	}

	// Now the Matrix token cannot be read either: both channels are reported, still without an error.
	must(cp.ConfigureSecretKey("third-secret-key-0123456789"))
	must(app.RecordNotificationEvent(ctx, monitorID, matrixID, "status_transition", nil, "matrix 403"))
	if err := CheckChannels(ctx, logger, cp, app, opts, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	faults, err = app.ChannelFaults(ctx)
	must(err)
	if len(faults) != 2 {
		t.Fatalf("faults = %+v, want both channels reported", faults)
	}
	if len(smtp.Take()) != 0 {
		t.Fatal("with the wrong key no mail can be sent")
	}
}
