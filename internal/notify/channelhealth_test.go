package notify

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"goup/internal/monitor"
	store "goup/internal/store/sqlite"
)

// fakeSMTP accepts every mail and keeps its text.
type fakeSMTP struct {
	net.Listener
	mu    sync.Mutex
	mails []string
}

func startFakeSMTP(t *testing.T) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{Listener: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(conn)
		}
	}()
	return f
}

func (f *fakeSMTP) serve(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	reply := func(s string) { _, _ = io.WriteString(conn, s+"\r\n") }
	reply("220 test")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		switch strings.ToUpper(strings.Fields(line + " x")[0]) {
		case "DATA":
			reply("354 go")
			var mail strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if strings.TrimRight(l, "\r\n") == "." {
					break
				}
				mail.WriteString(l)
			}
			f.mu.Lock()
			f.mails = append(f.mails, mail.String())
			f.mu.Unlock()
			reply("250 ok")
		case "QUIT":
			reply("221 bye")
			return
		default:
			reply("250 ok")
		}
	}
}

func (f *fakeSMTP) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	mails := f.mails
	f.mails = nil
	return mails
}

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
	smtp := startFakeSMTP(t)
	setSMTP := func(port int) {
		must(cp.UpsertGlobalSMTPSettings(ctx, store.GlobalSMTPSettings{Host: "127.0.0.1", Port: port, FromEmail: "goup@example.org", TLSMode: "none"}, "secret"))
	}
	port := smtp.Addr().(*net.TCPAddr).Port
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
		mails := smtp.take()
		if len(mails) != wantMails {
			t.Fatalf("after %v: %d mails, want %d: %q", after, len(mails), wantMails, mails)
		}
		for _, want := range contains {
			if !strings.Contains(mails[0], want) {
				t.Fatalf("mail lacks %q:\n%s", want, mails[0])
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
