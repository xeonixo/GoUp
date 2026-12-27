package email

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"html"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"

	store "goup/internal/store/sqlite"
)

const (
	// sendTimeout is the limit for callers without a shorter deadline of their own.
	sendTimeout = 30 * time.Second
	// maxHeaderRunes keeps header lines below the 998 characters mail servers accept.
	maxHeaderRunes = 200
)

// ErrRecipientRejected means the server permanently refuses this address; the connection works.
var ErrRecipientRejected = errors.New("recipient rejected")

// Message is one mail to one recipient. Body is plain text unless HTML is set.
type Message struct {
	To      string
	Subject string
	Body    string
	HTML    bool
}

// Configured reports whether GoUp can send mail at all.
func Configured(cfg store.GlobalSMTPDeliveryConfig) bool {
	return strings.TrimSpace(cfg.Settings.Host) != "" && strings.TrimSpace(cfg.Settings.FromEmail) != "" && strings.TrimSpace(cfg.Password) != ""
}

// SendText sends a plain message as a simple HTML mail.
func SendText(ctx context.Context, cfg store.GlobalSMTPDeliveryConfig, to, subject, text string) error {
	body := "<p>" + strings.ReplaceAll(html.EscapeString(text), "\n", "<br>\n") + "</p>"
	return Send(ctx, cfg, Message{To: to, Subject: subject, Body: body, HTML: true})
}

// Send delivers one mail over the configured SMTP server. All mail of GoUp goes through here. It
// gives up when ctx ends, after sendTimeout at the latest.
func Send(ctx context.Context, cfg store.GlobalSMTPDeliveryConfig, m Message) error {
	host := strings.TrimSpace(cfg.Settings.Host)
	if host == "" || cfg.Settings.Port <= 0 {
		return errors.New("smtp host/port not configured")
	}
	from := asciiAddress(cfg.Settings.FromEmail)
	to := asciiAddress(m.To)
	if to == "" {
		return errors.New("recipient is required")
	}
	msg, err := buildMessage(cfg.Settings.FromName, from, to, m, time.Now())
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	if err := deliver(ctx, cfg, host, from, to, msg); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("smtp server %s did not finish in time: %w", host, errors.Join(ctx.Err(), err))
		}
		return err
	}
	return nil
}

func deliver(ctx context.Context, cfg store.GlobalSMTPDeliveryConfig, host, from, to string, msg []byte) error {
	mode := strings.ToLower(strings.TrimSpace(cfg.Settings.TLSMode))
	if mode != "tls" && mode != "starttls" && mode != "none" {
		return errors.New("unsupported smtp tls mode")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(cfg.Settings.Port)))
	if err != nil {
		return err
	}
	defer conn.Close()
	// net/smtp knows no context: ending the connection's deadline aborts whatever it waits for.
	defer context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })()

	tlsConfig := &tls.Config{ServerName: host}
	session := conn
	if mode == "tls" {
		session = tls.Client(conn, tlsConfig)
	}
	client, err := smtp.NewClient(session, host)
	if err != nil {
		return err
	}
	defer client.Close()
	if mode == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return fmt.Errorf("smtp server %s does not offer STARTTLS, so the mail was not sent; choose another encryption mode in the SMTP settings", host)
		}
		if err := client.StartTLS(tlsConfig); err != nil {
			return err
		}
	}
	if cfg.Settings.Username != "" || cfg.Password != "" {
		if ok, _ := client.Extension("AUTH"); ok {
			if err := client.Auth(smtp.PlainAuth("", cfg.Settings.Username, cfg.Password, host)); err != nil {
				return err
			}
		}
	}
	if err := client.Mail(from); err != nil {
		return err
	}
	if err := client.Rcpt(to); err != nil {
		if strings.HasPrefix(err.Error(), "55") {
			return fmt.Errorf("%w: %w", ErrRecipientRejected, err)
		}
		return err
	}
	wc, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := wc.Write(msg); err != nil { // codeql[go/email-injection]: headers are encoded, body is quoted-printable; HTML values are escaped at render.
		return err
	}
	if err := wc.Close(); err != nil {
		return err
	}
	// The server has accepted the mail. A failing goodbye must not lead to a second one.
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	_ = client.Quit()
	return nil
}

// buildMessage renders the mail with ASCII-only headers and short body lines, so that it does not
// depend on what the servers on the way support.
func buildMessage(fromName, from, to string, m Message, now time.Time) ([]byte, error) {
	if strings.ContainsAny(from+to, "\r\n\x00") {
		return nil, errors.New("invalid header value")
	}
	contentType := "text/plain"
	if m.HTML {
		contentType = "text/html"
	}
	domain := from[strings.LastIndexByte(from, '@')+1:]
	var msg bytes.Buffer
	for _, header := range [][2]string{
		{"From", (&mail.Address{Name: headerText(fromName), Address: from}).String()},
		{"To", (&mail.Address{Address: to}).String()},
		{"Subject", mime.QEncoding.Encode("utf-8", headerText(m.Subject))},
		{"Date", now.Format(time.RFC1123Z)},
		{"Message-ID", "<" + strings.ToLower(rand.Text()) + "@" + domain + ">"},
		{"MIME-Version", "1.0"},
		{"Content-Type", contentType + "; charset=UTF-8"},
		{"Content-Transfer-Encoding", "quoted-printable"},
	} {
		// The encoder puts all encoded words on one line; each belongs on its own.
		msg.WriteString(header[0] + ": " + strings.ReplaceAll(header[1], "?= =?", "?=\r\n =?") + "\r\n")
	}
	msg.WriteString("\r\n")
	body := quotedprintable.NewWriter(&msg)
	if _, err := body.Write([]byte(strings.ReplaceAll(m.Body, "\x00", ""))); err != nil {
		return nil, err
	}
	if err := body.Close(); err != nil {
		return nil, err
	}
	return msg.Bytes(), nil
}

// headerText makes user text safe for a header: no line breaks, limited length.
func headerText(value string) string {
	value = strings.TrimSpace(strings.ToValidUTF8(sanitizeEmailHeader(value), "\uFFFD"))
	if runes := []rune(value); len(runes) > maxHeaderRunes {
		value = strings.TrimSpace(string(runes[:maxHeaderRunes-1])) + "…"
	}
	return value
}

// asciiAddress converts an umlaut domain to its ASCII form, which every mail server understands.
func asciiAddress(address string) string {
	address = strings.TrimSpace(sanitizeEmailHeader(address))
	at := strings.LastIndexByte(address, '@')
	if at < 0 {
		return address
	}
	if domain, err := idna.Lookup.ToASCII(address[at+1:]); err == nil {
		return address[:at+1] + domain
	}
	return address
}
