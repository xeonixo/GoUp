package email

import (
	"context"
	"errors"
	"net"
	"net/mail"
	"strings"
	"testing"
	"time"

	"goup/internal/notify/email/smtptest"
	store "goup/internal/store/sqlite"
)

func smtpConfig(host string, port int, mode string) store.GlobalSMTPDeliveryConfig {
	return store.GlobalSMTPDeliveryConfig{
		Settings: store.GlobalSMTPSettings{Host: host, Port: port, FromEmail: "goup@example.org", FromName: "GoUp", TLSMode: mode},
		Password: "secret",
	}
}

func TestSendProducesPortableMail(t *testing.T) {
	server := smtptest.Start(t)
	longName := strings.Repeat("ö", 5000)
	for _, tc := range []struct{ fromName, subject, wantSubject string }{
		{"Müller, GoUp", "[DOWN] Website: UP → DOWN", "[DOWN] Website: UP → DOWN"},
		{"GoUp @ Home", "[UP] Über\r\nBcc: x@example.org", "[UP] ÜberBcc: x@example.org"},
		{strings.Repeat("Ü", 300), longName, strings.Repeat("ö", 199) + "…"},
		{"", strings.Repeat("a", 5000), strings.Repeat("a", 199) + "…"},
	} {
		cfg := smtpConfig(server.Host, server.Port, "none")
		cfg.Settings.FromName = tc.fromName
		body := "Größe → " + strings.Repeat("x", 3000) + "\n.\nlast line"
		if err := Send(context.Background(), cfg, Message{To: "ops@müller.example", Subject: tc.subject, Body: body}); err != nil {
			t.Fatal(err)
		}
		mails := server.Take()
		if len(mails) != 1 {
			t.Fatalf("mails = %d", len(mails))
		}
		m := mails[0]
		if m.Subject != tc.wantSubject {
			t.Errorf("subject = %q, want %q", m.Subject, tc.wantSubject)
		}
		if !strings.HasPrefix(m.From, "<goup@example.org>") || m.To != "ops@xn--mller-kva.example" {
			t.Errorf("envelope = %q -> %q", m.From, m.To)
		}
		from, err := m.Header.AddressList("From")
		if err != nil || len(from) != 1 || from[0].Address != "goup@example.org" || from[0].Name != headerText(tc.fromName) {
			t.Errorf("From = %v, %v (%q)", from, err, m.Header.Get("From"))
		}
		if _, err := m.Header.Date(); err != nil || !strings.HasSuffix(m.Header.Get("Message-Id"), "@example.org>") || m.Header.Get("Bcc") != "" {
			t.Errorf("date error %v, headers %v", err, m.Header)
		}
		// smtptest decodes the quoted-printable body; the encoder adds one final line break.
		if got := strings.TrimSuffix(strings.ReplaceAll(m.Body, "\r\n", "\n"), "\n"); got != body {
			t.Errorf("body changed: %q", got)
		}
		for line := range strings.SplitSeq(m.Raw, "\r\n") {
			if len(line) > 300 || strings.ContainsFunc(line, func(r rune) bool { return r > 126 || r == '\n' }) {
				t.Errorf("line is too long or not ASCII: %q", line)
			}
		}
	}
	if _, err := mail.ParseAddress("GoUp @ Home <goup@example.org>"); err == nil {
		t.Error("the unquoted name used to be invalid")
	}
}

// silentServer accepts connections and never answers.
func silentServer(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { conn.Close() })
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestSendStopsWithItsContext(t *testing.T) {
	port := silentServer(t)
	for _, mode := range []string{"none", "starttls", "tls"} {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		start := time.Now()
		err := Send(ctx, smtpConfig("127.0.0.1", port, mode), Message{To: "a@example.org", Subject: "x", Body: "x"})
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
			t.Errorf("%s: err = %v after %v", mode, err, time.Since(start))
		}
	}
}

func TestSendRefusesMissingSTARTTLS(t *testing.T) {
	server := smtptest.Start(t)
	err := Send(context.Background(), smtpConfig(server.Host, server.Port, "starttls"), Message{To: "a@example.org", Subject: "x", Body: "x"})
	if err == nil || !strings.Contains(err.Error(), "does not offer STARTTLS") || len(server.Take()) != 0 {
		t.Fatalf("err = %v", err)
	}
}
