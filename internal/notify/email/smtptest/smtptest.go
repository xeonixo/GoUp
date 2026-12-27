// Package smtptest is a small SMTP server for tests.
package smtptest

import (
	"bufio"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"strings"
	"sync"
	"testing"
)

// Mail is one accepted mail. Subject and Body are decoded, Raw is what came over the wire.
type Mail struct {
	From, To, Subject, Body, Raw string
	Header                       mail.Header
}

// Server accepts every mail except to addresses starting with "reject".
type Server struct {
	Host string
	Port int

	mu    sync.Mutex
	mails []Mail
}

// Start runs a server until the test ends. Mails that net/mail cannot parse fail the test.
func Start(t *testing.T) *Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &Server{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(t, conn)
		}
	}()
	return s
}

func (s *Server) serve(t *testing.T, conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	reply := func(line string) { _, _ = io.WriteString(conn, line+"\r\n") }
	reply("220 test")
	var m Mail
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(upper, "MAIL FROM:"):
			m = Mail{From: line[len("MAIL FROM:"):]}
			reply("250 ok")
		case strings.HasPrefix(upper, "RCPT TO:"):
			m.To = strings.Trim(line[len("RCPT TO:"):], "<>")
			if strings.HasPrefix(m.To, "reject") {
				reply("550 no such user")
				continue
			}
			reply("250 ok")
		case upper == "DATA":
			reply("354 go")
			var raw strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				raw.WriteString(strings.TrimPrefix(l, "."))
			}
			m.Raw = raw.String()
			parsed, err := mail.ReadMessage(strings.NewReader(m.Raw))
			if err != nil {
				t.Errorf("unreadable mail: %v\n%s", err, m.Raw)
				reply("554 unreadable")
				continue
			}
			m.Header = parsed.Header
			m.Subject, _ = new(mime.WordDecoder).DecodeHeader(parsed.Header.Get("Subject"))
			body, _ := io.ReadAll(quotedprintable.NewReader(parsed.Body))
			m.Body = string(body)
			s.mu.Lock()
			s.mails = append(s.mails, m)
			s.mu.Unlock()
			reply("250 ok")
		case upper == "QUIT":
			reply("221 bye")
			return
		default:
			reply("250 ok")
		}
	}
}

// Take returns the mails received since the last call.
func (s *Server) Take() []Mail {
	s.mu.Lock()
	defer s.mu.Unlock()
	mails := s.mails
	s.mails = nil
	return mails
}
