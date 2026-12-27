package monitor

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestASCIIHost(t *testing.T) {
	for raw, want := range map[string]string{
		"müller.de": "xn--mller-kva.de", "MÜLLER.de": "xn--mller-kva.de", "mu\u0308ller.de": "xn--mller-kva.de", "straße.de": "xn--strae-oqa.de",
		"_dmarc.müller.de": "_dmarc.xn--mller-kva.de", "_sip._tcp.müller.de.": "_sip._tcp.xn--mller-kva.de.",
		"my_host.Example.com": "my_host.Example.com", "192.0.2.1": "192.0.2.1", "fe80::1%en0": "fe80::1%en0", "localhost": "localhost", "": "",
	} {
		if got := asciiHost(raw); got != want {
			t.Errorf("asciiHost(%q) = %q, want %q", raw, got, want)
		}
	}
	for raw, want := range map[string]string{
		"https://user:p%40ss@müller.de:8443/ä?q=ü": "https://user:p%40ss@xn--mller-kva.de:8443/%C3%A4?q=ü",
		"https://[::1]:8443/x":                     "https://[::1]:8443/x",
		"http://my_host/%2f":                       "http://my_host/%2f",
	} {
		if got := asciiURL(raw); got != want {
			t.Errorf("asciiURL(%q) = %q, want %q", raw, got, want)
		}
	}
}

// Every kind has to look up, dial and name (SNI, Host header) the punycode form of a target.
func TestCheckersReachInternationalDomain(t *testing.T) {
	const ascii = "xn--mller-kva.test"
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dnsServer := &mdns.Server{PacketConn: packet, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		reply := new(mdns.Msg)
		reply.SetReply(r)
		reply.RecursionAvailable = true
		q := r.Question[0]
		header := mdns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: mdns.ClassINET, Ttl: 1}
		switch {
		case q.Name == ascii+"." && q.Qtype == mdns.TypeA:
			reply.Answer = append(reply.Answer, &mdns.A{Hdr: header, A: net.IPv4(127, 0, 0, 1)})
		case q.Name == "_dmarc."+ascii+"." && q.Qtype == mdns.TypeTXT:
			reply.Answer = append(reply.Answer, &mdns.TXT{Hdr: header, Txt: []string{"v=DMARC1"}})
		case q.Name != ascii+"." && q.Name != ".":
			reply.Rcode = mdns.RcodeNameError
		}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = dnsServer.ActivateAndServe() }()
	t.Cleanup(func() { _ = dnsServer.Shutdown() })
	previous := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", packet.LocalAddr().String())
	}}
	t.Cleanup(func() { net.DefaultResolver = previous })

	var mu sync.Mutex
	serverName, hostHeader := "", ""
	web := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hostHeader = r.Host
		mu.Unlock()
	}))
	web.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		serverName = hello.ServerName
		mu.Unlock()
		return nil, nil
	}}
	web.StartTLS()
	t.Cleanup(web.Close)
	_, port, _ := net.SplitHostPort(web.Listener.Addr().String())
	_, dnsPort, _ := net.SplitHostPort(packet.LocalAddr().String())

	check := func(checker Checker, item Monitor) Result {
		t.Helper()
		mu.Lock()
		serverName, hostHeader = "", ""
		mu.Unlock()
		item.Timeout = 3 * time.Second
		return checker.Check(context.Background(), item)
	}
	target := "müller.test:" + port
	mailMode := ComposeMailTLSMode(TLSModeTLS, false, TCPAddressFamilyDual)
	for name, tc := range map[string]struct {
		checker Checker
		item    Monitor
	}{
		"https":      {HTTPSChecker{}, Monitor{Target: "https://" + target + "/", TLSMode: "tls_insecure_dual"}},
		"https ipv4": {HTTPSChecker{}, Monitor{Target: "https://" + target + "/", TLSMode: "tls_insecure_ipv4"}},
		"prometheus": {PrometheusChecker{}, Monitor{Target: "https://" + target, TLSMode: "tls_insecure_dual", PromQuery: "up"}},
		"tcp":        {TCPChecker{}, Monitor{Target: target, TLSMode: ComposeTCPTLSMode(TLSModeTLS, false, TCPAddressFamilyDual)}},
		"tcp ipv4":   {TCPChecker{}, Monitor{Target: target, TLSMode: ComposeTCPTLSMode(TLSModeTLS, false, TCPAddressFamilyIPv4)}},
		"grpc":       {GRPCChecker{}, Monitor{Target: target, TLSMode: ComposeTCPTLSMode(TLSModeTLS, false, TCPAddressFamilyDual)}},
		"smtp":       {SMTPChecker{}, Monitor{Target: target, TLSMode: mailMode}},
		"imap":       {IMAPChecker{}, Monitor{Target: target, TLSMode: mailMode}},
		"dot":        {SDNSChecker{}, Monitor{Target: "example.com|a|" + target, TLSMode: ComposeSDNSMode(SDNSTransportDoT, "", false, TCPAddressFamilyDual)}},
		"doh":        {SDNSChecker{}, Monitor{Target: "example.com|a|https://" + target + "/dns-query", TLSMode: ComposeSDNSMode(SDNSTransportDoH, "", false, TCPAddressFamilyDual)}},
	} {
		result := check(tc.checker, tc.item)
		mu.Lock()
		if serverName != ascii {
			t.Errorf("%s: server name %q, result %s %q", name, serverName, result.Status, result.Message)
		}
		if strings.HasPrefix(name, "https") && (hostHeader != ascii+":"+port || result.Status != StatusUp) {
			t.Errorf("%s: Host %q, result %s %q", name, hostHeader, result.Status, result.Message)
		}
		mu.Unlock()
	}

	for name, tc := range map[string]struct {
		checker Checker
		item    Monitor
	}{
		"dns":        {DNSChecker{}, Monitor{Target: "müller.test|a|"}},
		"dns server": {DNSChecker{}, Monitor{Target: "müller.test|a|müller.test:" + dnsPort}},
		"dmarc":      {DNSChecker{}, Monitor{Target: "_dmarc.müller.test|txt|" + packet.LocalAddr().String()}},
		"udp":        {UDPChecker{}, Monitor{Target: "müller.test:" + dnsPort, TLSMode: ComposeUDPMode(UDPProbeKindDNS, TCPAddressFamilyDual)}},
	} {
		if result := check(tc.checker, tc.item); result.Status != StatusUp {
			t.Errorf("%s: %s %q", name, result.Status, result.Message)
		}
	}
	if targets, err := resolveICMPTargets(context.Background(), "müller.test", icmpAddressFamilyAuto); err != nil || len(targets) != 1 {
		t.Errorf("icmp: %v %v", targets, err)
	}
}
