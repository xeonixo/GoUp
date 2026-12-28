package monitor

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestParseDNSTargetPipe(t *testing.T) {
	tests := []struct {
		name           string
		raw            string
		expectedHost   string
		expectedRecord string
	}{
		{"pipe-separated", "example.com|a|8.8.8.8", "example.com", "a"},
		{"no pipes defaults to mixed", "example.com", "example.com", "mixed"},
		{"empty string", "", "", "mixed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ParseDNSTarget(tt.raw)
			if got.Host != tt.expectedHost {
				t.Errorf("ParseDNSTarget(%q).Host = %q, want %q", tt.raw, got.Host, tt.expectedHost)
			}
			if string(got.RecordType) != tt.expectedRecord {
				t.Errorf("ParseDNSTarget(%q).RecordType = %v, want %q", tt.raw, got.RecordType, tt.expectedRecord)
			}
		})
	}
}

func TestNormalizeDNSRecordTypeLowercase(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"uppercase A", "A", "a"},
		{"uppercase MX", "MX", "mx"},
		{"uppercase CNAME", "CNAME", "cname"},
		{"already lowercase", "txt", "txt"},
		{"invalid defaults", "INVALID", "mixed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NormalizeDNSRecordType(tt.input)
			if string(got) != tt.expected {
				t.Errorf("NormalizeDNSRecordType(%q) = %q, want %q", tt.input, got, tt.expected)
			}
		})
	}
}

func TestNormalizeTCPAddressFamilyDefaults(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"ipv4 unchanged", "ipv4", "ipv4"},
		{"ipv6 unchanged", "ipv6", "ipv6"},
		{"uppercase normalized", "IPV4", "ipv4"},
		{"invalid defaults to dual", "invalid", "dual"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NormalizeTCPAddressFamily(tt.input)
			if string(got) != tt.expected {
				t.Errorf("NormalizeTCPAddressFamily(%q) = %q, want %q", tt.input, got, tt.expected)
			}
		})
	}
}

func TestNormalizeMailTLSSecurityMode(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"none preserved", "none", "none"},
		{"tls preserved", "tls", "tls"},
		{"starttls preserved", "starttls", "starttls"},
		{"tls_insecure normalizes to tls", "tls_insecure", "tls"},
		{"starttls_insecure normalizes to starttls", "starttls_insecure", "starttls"},
		// fail-closed: unknown values are reported unchanged so the checkers
		// can reject them, and an empty mode means TLS.
		{"invalid is reported unchanged", "invalid", "invalid"},
		{"empty means tls", "", "tls"},
		{"uppercase normalized", "TLS", "tls"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NormalizeMailTLSSecurityMode(TLSMode(tt.input))
			if string(got) != tt.expected {
				t.Errorf("NormalizeMailTLSSecurityMode(%q) = %q, want %q", tt.input, got, tt.expected)
			}
		})
	}
}

func TestIsValidMailTLSMode(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected bool
	}{
		{"none is valid", "none", true},
		{"tls is valid", "tls", true},
		{"starttls is valid", "starttls", true},
		{"tls_insecure is valid", "tls_insecure", true},
		{"starttls_insecure is valid", "starttls_insecure", true},
		// fail-closed: an unknown mode must never normalize to plaintext
		{"invalid mode is rejected", "invalid", false},
		{"typo mode is rejected", "tlss", false},
		{"unknown suffix is rejected", "tls_garbage", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsValidMailTLSMode(TLSMode(tt.input))
			if got != tt.expected {
				t.Errorf("IsValidMailTLSMode(%q) = %v, want %v", tt.input, got, tt.expected)
			}
		})
	}
}

func TestIsValidTCPTLSMode(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected bool
	}{
		{"none is valid", "none", true},
		{"tls is valid", "tls", true},
		{"starttls is valid (backward compat)", "starttls", true},
		{"tls_insecure is valid", "tls_insecure", true},
		{"starttls_insecure is valid", "starttls_insecure", true},
		{"tls_ipv4 is valid", "tls_ipv4", true},
		{"none_ipv6 is valid", "none_ipv6", true},
		// fail-closed: unknown values must not silently become plain TCP
		{"invalid mode is rejected", "invalid", false},
		{"typo mode is rejected", "tlss", false},
		{"unknown suffix is rejected", "tls_garbage", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsValidTCPTLSMode(TLSMode(tt.input))
			if got != tt.expected {
				t.Errorf("IsValidTCPTLSMode(%q) = %v, want %v", tt.input, got, tt.expected)
			}
		})
	}
}

func TestIsValidUDPMode(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected bool
	}{
		{"dns is valid", "dns", true},
		{"ntp is valid", "ntp", true},
		{"wireguard is valid", "wireguard", true},
		{"dns_ipv4 is valid", "dns_ipv4", true},
		{"ntp_ipv6 is valid", "ntp_ipv6", true},
		{"wireguard_dual is valid", "wireguard_dual", true},
		// fail-closed: unknown values must not silently become a DNS probe
		{"unknown is rejected", "unknown", false},
		{"garbage is rejected", "garbage", false},
		{"typo is rejected", "dnss", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsValidUDPMode(TLSMode(tt.input))
			if got != tt.expected {
				t.Errorf("IsValidUDPMode(%q) = %v, want %v", tt.input, got, tt.expected)
			}
		})
	}
}

func TestParseDNSTargetStrictRejectsInvalidValues(t *testing.T) {
	tests := []struct {
		name  string
		raw   string
		match string
	}{
		{"port in host", "example.com:53", "without a port"},
		{"ip literal", "192.0.2.1", "not an IP address"},
		{"ipv6 literal", "2001:db8::1", "hostname"},
		{"unknown record type", "example.com|typo", "invalid dns record type"},
		{"empty record type", "example.com||192.0.2.1", "invalid dns record type"},
		{"invalid server", "example.com|a|not a server", "invalid DNS server"},
		{"invalid server port", "example.com|a|192.0.2.1:99999", "invalid DNS server"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseDNSTargetStrict(tt.raw); err == nil || !strings.Contains(err.Error(), tt.match) {
				t.Fatalf("ParseDNSTargetStrict(%q) error = %v, want %q", tt.raw, err, tt.match)
			}
		})
	}
	if _, err := ParseDNSTargetStrict("example.com"); err != nil {
		t.Fatalf("plain hostname must stay valid: %v", err)
	}
	if _, err := ParseDNSTargetStrict("_sip._tcp.example.com|srv|8.8.8.8"); err != nil {
		t.Fatalf("SRV hostnames with underscores must stay valid: %v", err)
	}
	if _, err := ParseDNSTargetStrict("example.com|aaaa|[2001:db8::53]:53"); err != nil {
		t.Fatalf("IPv6 resolver with port must stay valid: %v", err)
	}
}

func TestDNSCheckerRejectsInvalidTargets(t *testing.T) {
	tests := []struct {
		name   string
		target string
		match  string
	}{
		{"host with port", "example.com:53", "without a port"},
		{"ip literal", "192.0.2.1", "not an IP address"},
		{"unknown record type", "example.com|typo", "invalid dns record type"},
		{"invalid server", "example.com|a|not a server", "invalid DNS server"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := DNSChecker{}.Check(context.Background(), Monitor{ID: 1, Kind: KindDNS, Target: tt.target})
			if result.Status != StatusDown || !strings.Contains(result.Message, tt.match) {
				t.Fatalf("result = %+v, want down with %q", result, tt.match)
			}
			if result.Latency <= 0 {
				t.Fatalf("latency must be set on validation failures: %+v", result)
			}
		})
	}
}

func TestDNSResolverServersExclusiveAndNoPublicFallback(t *testing.T) {
	servers, err := dnsResolverServers("9.9.9.9")
	if err != nil {
		t.Fatalf("preferred resolver: %v", err)
	}
	if len(servers) != 1 || servers[0] != "9.9.9.9:53" {
		t.Fatalf("configured resolver must be exclusive, got %v", servers)
	}

	origPath := dnsResolvConfPath
	dnsResolvConfPath = filepath.Join(t.TempDir(), "missing-resolv.conf")
	defer func() { dnsResolvConfPath = origPath }()

	if _, err := dnsResolverServers(""); err == nil || !strings.Contains(err.Error(), "unreadable") {
		t.Fatalf("unreadable resolv.conf must be a clear error, got %v", err)
	}
	// A configured server still works without a readable resolv.conf, and no
	// public resolver is substituted.
	servers, err = dnsResolverServers("1.0.0.1:5353")
	if err != nil || len(servers) != 1 || servers[0] != "1.0.0.1:5353" {
		t.Fatalf("configured server = %v, %v", servers, err)
	}
}

func TestDNSCheckerCNAMERequiresOwnerRecord(t *testing.T) {
	const name = "alias.example.test"
	const serverName = "ns.example.test"
	addr, stop := startDNSWireServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		msg := new(mdns.Msg)
		msg.SetReply(r)
		if len(r.Question) > 0 && r.Question[0].Qtype == mdns.TypeCNAME {
			// An unrelated owner must not prove a CNAME for the queried name.
			msg.Answer = append(msg.Answer, &mdns.CNAME{
				Hdr:    mdns.RR_Header{Name: "example.test.", Rrtype: mdns.TypeCNAME, Class: mdns.ClassINET, Ttl: 60},
				Target: serverName + ".",
			})
		}
		_ = w.WriteMsg(msg)
	})
	defer stop()

	result := DNSChecker{}.Check(context.Background(), Monitor{
		ID: 1, Kind: KindDNS, Timeout: 2 * time.Second,
		Target: ComposeDNSTarget(name, DNSRecordTypeCNAME, addr),
	})
	if result.Status != StatusDown || !strings.Contains(result.Message, "no records") {
		t.Fatalf("unrelated CNAME owner must not count: %+v", result)
	}

	ownerAddr, stopOwner := startDNSWireServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		msg := new(mdns.Msg)
		msg.SetReply(r)
		if len(r.Question) > 0 && r.Question[0].Qtype == mdns.TypeCNAME {
			msg.Answer = append(msg.Answer, &mdns.CNAME{
				Hdr:    mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeCNAME, Class: mdns.ClassINET, Ttl: 60},
				Target: serverName + ".",
			})
		}
		_ = w.WriteMsg(msg)
	})
	defer stopOwner()

	result = DNSChecker{}.Check(context.Background(), Monitor{
		ID: 1, Kind: KindDNS, Timeout: 2 * time.Second,
		Target: ComposeDNSTarget(name, DNSRecordTypeCNAME, ownerAddr),
	})
	if result.Status != StatusUp || !strings.Contains(result.Message, serverName) {
		t.Fatalf("owner-validated CNAME must be up: %+v", result)
	}
}

func TestDNSCheckerNXDOMAINIsNotAnEmptyAnswer(t *testing.T) {
	addr, stop := startDNSWireServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		msg := new(mdns.Msg)
		msg.SetReply(r)
		msg.Rcode = mdns.RcodeNameError
		_ = w.WriteMsg(msg)
	})
	defer stop()

	result := DNSChecker{}.Check(context.Background(), Monitor{
		ID: 1, Kind: KindDNS, Timeout: 2 * time.Second,
		Target: ComposeDNSTarget("missing.example.test", DNSRecordTypeA, addr),
	})
	if result.Status != StatusDown || !strings.Contains(result.Message, "NXDOMAIN") {
		t.Fatalf("NXDOMAIN must be reported as such: %+v", result)
	}
}

func TestDNSCheckerRetriesTruncatedUDPOverTCP(t *testing.T) {
	var tcpAnswered bool
	answer := func() []mdns.RR {
		return []mdns.RR{&mdns.A{
			Hdr: mdns.RR_Header{Name: "tc.example.test.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.55"),
		}}
	}
	tcpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	tcpServer := &mdns.Server{Listener: tcpListener, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		tcpAnswered = true
		msg := new(mdns.Msg)
		msg.SetReply(r)
		msg.Answer = answer()
		_ = w.WriteMsg(msg)
	})}
	go func() { _ = tcpServer.ActivateAndServe() }()
	defer func() { _ = tcpServer.Shutdown() }()

	pc, err := net.ListenPacket("udp", tcpListener.Addr().String())
	if err != nil {
		t.Skipf("could not bind UDP on the TCP port: %v", err)
	}
	udpServer := &mdns.Server{PacketConn: pc, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		msg := new(mdns.Msg)
		msg.SetReply(r)
		msg.Truncated = true
		_ = w.WriteMsg(msg)
	})}
	go func() { _ = udpServer.ActivateAndServe() }()
	defer func() { _ = udpServer.Shutdown() }()

	result := DNSChecker{}.Check(context.Background(), Monitor{
		ID: 1, Kind: KindDNS, Timeout: 2 * time.Second,
		Target: ComposeDNSTarget("tc.example.test", DNSRecordTypeA, tcpListener.Addr().String()),
	})
	if result.Status != StatusUp || !strings.Contains(result.Message, "192.0.2.55") {
		t.Fatalf("truncated answer must be retried over TCP: %+v", result)
	}
	if !tcpAnswered {
		t.Fatal("expected a TCP retry for the truncated response")
	}
}

func TestDNSCheckerNumericAddressMatching(t *testing.T) {
	addr, stop := startDNSWireServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		msg := new(mdns.Msg)
		msg.SetReply(r)
		if len(r.Question) == 0 {
			_ = w.WriteMsg(msg)
			return
		}
		question := r.Question[0]
		header := mdns.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: mdns.ClassINET, Ttl: 60}
		switch question.Qtype {
		case mdns.TypeA:
			msg.Answer = append(msg.Answer, &mdns.A{Hdr: header, A: net.ParseIP("192.0.2.40")})
		case mdns.TypeAAAA:
			msg.Answer = append(msg.Answer, &mdns.AAAA{Hdr: header, AAAA: net.ParseIP("2001:db8::1")})
		}
		_ = w.WriteMsg(msg)
	})
	defer stop()

	tests := []struct {
		name         string
		recordType   DNSRecordType
		expectedText string
		wantUp       bool
	}{
		{"ipv4 substring must not match", DNSRecordTypeA, "192.0.2.4", false},
		{"ipv4 exact matches", DNSRecordTypeA, "192.0.2.40", true},
		{"ipv4 keyword still works", DNSRecordTypeA, "192.0.2", true},
		{"ipv6 uncompressed expectation matches", DNSRecordTypeAAAA, "2001:0db8:0000:0000:0000:0000:0000:0001", true},
		{"ipv6 different address does not match", DNSRecordTypeAAAA, "2001:db8::2", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := DNSChecker{}.Check(context.Background(), Monitor{
				ID: 1, Kind: KindDNS, Timeout: 2 * time.Second,
				Target:       ComposeDNSTarget("match.example.test", tt.recordType, addr),
				ExpectedText: tt.expectedText,
			})
			if tt.wantUp && result.Status != StatusUp {
				t.Fatalf("expected up: %+v", result)
			}
			if !tt.wantUp && result.Status != StatusDown {
				t.Fatalf("expected down: %+v", result)
			}
		})
	}
}

func TestDNSCheckerCustomServerBypassesHostsFile(t *testing.T) {
	addr, stop := startDNSWireServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		msg := new(mdns.Msg)
		msg.SetReply(r)
		if len(r.Question) > 0 && r.Question[0].Qtype == mdns.TypeA {
			msg.Answer = append(msg.Answer, &mdns.A{
				Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
				A:   net.ParseIP("192.0.2.77"),
			})
		}
		_ = w.WriteMsg(msg)
	})
	defer stop()

	// localhost normally comes from /etc/hosts; with a configured resolver the
	// answer must come from that server.
	result := DNSChecker{}.Check(context.Background(), Monitor{
		ID: 1, Kind: KindDNS, Timeout: 2 * time.Second,
		Target: ComposeDNSTarget("localhost", DNSRecordTypeA, addr),
	})
	if result.Status != StatusUp || !strings.Contains(result.Message, "192.0.2.77") {
		t.Fatalf("custom resolver must answer the query itself: %+v", result)
	}
	if strings.Contains(result.Message, "Resolved A: 127.0.0.1") {
		t.Fatalf("hosts-file answer leaked into the result: %s", result.Message)
	}
	if !strings.Contains(result.Message, addr) {
		t.Fatalf("message should report the answering server %s: %s", addr, result.Message)
	}
}

func startDNSWireServer(t *testing.T, handler mdns.HandlerFunc) (addr string, shutdown func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	server := &mdns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = server.ActivateAndServe() }()
	return pc.LocalAddr().String(), func() { _ = server.Shutdown() }
}

// TestDNSCheckerRawResponseValidation pins the wire-answer validation: only a
// real response for the exact question may satisfy a check.
func TestDNSCheckerRawResponseValidation(t *testing.T) {
	const name = "raw.example.test"
	tests := []struct {
		name  string
		build func(query *mdns.Msg) *mdns.Msg
		match string
	}{
		{
			name: "missing QR bit",
			build: func(query *mdns.Msg) *mdns.Msg {
				response := new(mdns.Msg)
				response.SetReply(query)
				response.Response = false
				return response
			},
			match: "not a response",
		},
		{
			name: "other question name",
			build: func(query *mdns.Msg) *mdns.Msg {
				response := new(mdns.Msg)
				response.SetReply(query)
				response.Question = []mdns.Question{{Name: "other.example.test.", Qtype: mdns.TypeA, Qclass: mdns.ClassINET}}
				return response
			},
			match: "question does not match",
		},
		{
			name: "other question type",
			build: func(query *mdns.Msg) *mdns.Msg {
				response := new(mdns.Msg)
				response.SetReply(query)
				response.Question = []mdns.Question{{Name: mdns.Fqdn(name), Qtype: mdns.TypeAAAA, Qclass: mdns.ClassINET}}
				return response
			},
			match: "question does not match",
		},
		{
			name: "other question class",
			build: func(query *mdns.Msg) *mdns.Msg {
				response := new(mdns.Msg)
				response.SetReply(query)
				response.Question = []mdns.Question{{Name: mdns.Fqdn(name), Qtype: mdns.TypeA, Qclass: mdns.ClassCHAOS}}
				return response
			},
			match: "question does not match",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr, stop := startDNSWireServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
				response := tt.build(r)
				response.Answer = append(response.Answer, &mdns.A{
					Hdr: mdns.RR_Header{Name: mdns.Fqdn(name), Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
					A:   net.ParseIP("192.0.2.99"),
				})
				_ = w.WriteMsg(response)
			})
			defer stop()

			result := DNSChecker{}.Check(context.Background(), Monitor{
				ID: 1, Kind: KindDNS, Timeout: 2 * time.Second,
				Target: ComposeDNSTarget(name, DNSRecordTypeA, addr),
			})
			if result.Status != StatusDown || !strings.Contains(result.Message, tt.match) {
				t.Fatalf("a mismatching wire answer must be rejected: %+v", result)
			}
		})
	}
}

// TestDNSCheckerMixedJoinsBothFamilyErrors keeps both family diagnoses instead
// of returning only the first real error.
func TestDNSCheckerMixedJoinsBothFamilyErrors(t *testing.T) {
	addr, stop := startDNSWireServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		response := new(mdns.Msg)
		response.SetReply(r)
		if len(r.Question) > 0 && r.Question[0].Qtype == mdns.TypeAAAA {
			response.Rcode = mdns.RcodeServerFailure
		}
		_ = w.WriteMsg(response)
	})
	defer stop()

	result := DNSChecker{}.Check(context.Background(), Monitor{
		ID: 1, Kind: KindDNS, Timeout: 2 * time.Second,
		Target: ComposeDNSTarget("mixed.example.test", DNSRecordTypeMixed, addr),
	})
	if result.Status != StatusDown {
		t.Fatalf("mixed failure must be down: %+v", result)
	}
	if !strings.Contains(result.Message, "missing A record") || !strings.Contains(result.Message, "AAAA lookup failed") {
		t.Fatalf("both family errors must be kept: %s", result.Message)
	}
}

func TestDNSLookupNameKeepsSingleLabelHosts(t *testing.T) {
	for _, host := range []string{"localhost", "api"} {
		if got := dnsLookupName(host); got != host {
			t.Fatalf("dnsLookupName(%q) = %q, want the single label unchanged", host, got)
		}
	}
	if got := dnsLookupName("example.com"); got != "example.com." {
		t.Fatalf("dnsLookupName(dotted) = %q, want a rooted name", got)
	}

	resolver := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("unexpected DNS query for a hosts-file name")
	}}
	records, err := lookupDNSAddressesByNetwork(context.Background(), resolver, "localhost", "ip4")
	if err != nil {
		t.Fatalf("localhost hosts-file lookup failed: %v", err)
	}
	if len(records) == 0 {
		t.Fatal("localhost hosts-file lookup returned no addresses")
	}
}

func TestDNSSystemLookupsDoNotUseSearchDomains(t *testing.T) {
	tests := []struct {
		name      string
		host      string
		wantQuery string
		lookup    func(context.Context, *net.Resolver, string) error
	}{
		{
			name: "A", host: "gone.example.test", wantQuery: "gone.example.test.",
			lookup: func(ctx context.Context, resolver *net.Resolver, host string) error {
				_, err := lookupDNSAddressesByNetwork(ctx, resolver, host, "ip4")
				return err
			},
		},
		{
			name: "AAAA", host: "gone.example.test", wantQuery: "gone.example.test.",
			lookup: func(ctx context.Context, resolver *net.Resolver, host string) error {
				_, err := lookupDNSAddressesByNetwork(ctx, resolver, host, "ip6")
				return err
			},
		},
		{
			name: "MX", host: "gone.example.test", wantQuery: "gone.example.test.",
			lookup: func(ctx context.Context, resolver *net.Resolver, host string) error {
				_, err := lookupDNSMX(ctx, resolver, host)
				return err
			},
		},
		{
			name: "TXT", host: "gone.example.test", wantQuery: "gone.example.test.",
			lookup: func(ctx context.Context, resolver *net.Resolver, host string) error {
				_, err := lookupDNSTXT(ctx, resolver, host)
				return err
			},
		},
		{
			name: "SRV", host: "_sip._tcp.gone.example.test", wantQuery: "_sip._tcp.gone.example.test.",
			lookup: func(ctx context.Context, resolver *net.Resolver, host string) error {
				_, err := lookupDNSSRV(ctx, resolver, host)
				return err
			},
		},
		{
			name: "SRV with single-label name", host: "_sip._tcp.localhost", wantQuery: "_sip._tcp.localhost.",
			lookup: func(ctx context.Context, resolver *net.Resolver, host string) error {
				_, err := lookupDNSSRV(ctx, resolver, host)
				return err
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			queries := make(chan string, 16)
			addr, stop := startDNSWireServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
				response := new(mdns.Msg)
				response.SetReply(r)
				if len(r.Question) == 0 {
					_ = w.WriteMsg(response)
					return
				}
				question := r.Question[0]
				queries <- question.Name
				if question.Name == tc.wantQuery {
					response.Rcode = mdns.RcodeNameError
					_ = w.WriteMsg(response)
					return
				}

				header := mdns.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: mdns.ClassINET, Ttl: 60}
				switch question.Qtype {
				case mdns.TypeA:
					response.Answer = []mdns.RR{&mdns.A{Hdr: header, A: net.ParseIP("192.0.2.1")}}
				case mdns.TypeAAAA:
					response.Answer = []mdns.RR{&mdns.AAAA{Hdr: header, AAAA: net.ParseIP("2001:db8::1")}}
				case mdns.TypeMX:
					response.Answer = []mdns.RR{&mdns.MX{Hdr: header, Mx: "mail.example.test."}}
				case mdns.TypeTXT:
					response.Answer = []mdns.RR{&mdns.TXT{Hdr: header, Txt: []string{"wildcard"}}}
				case mdns.TypeSRV:
					response.Answer = []mdns.RR{&mdns.SRV{Hdr: header, Target: "sip.example.test.", Port: 5060}}
				}
				_ = w.WriteMsg(response)
			})
			defer stop()

			resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "udp", addr)
			}}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			err := tc.lookup(ctx, resolver, tc.host)
			if err == nil {
				t.Fatal("a wildcard answer for a search-suffixed name made the deleted name resolve")
			}
			var dnsErr *net.DNSError
			if !errors.As(err, &dnsErr) {
				t.Fatalf("error = %T %v, want *net.DNSError", err, err)
			}
			if strings.HasSuffix(dnsErr.Name, ".") {
				t.Fatalf("error name %q exposes the internal trailing dot", dnsErr.Name)
			}

			queryCount := 0
		drain:
			for {
				select {
				case query := <-queries:
					queryCount++
					if query != tc.wantQuery {
						t.Fatalf("queried %q, want only %q", query, tc.wantQuery)
					}
				default:
					break drain
				}
			}
			if queryCount == 0 {
				t.Fatal("resolver sent no query")
			}
		})
	}
}

func writeDNSRawTestAnswer(w mdns.ResponseWriter, r *mdns.Msg) {
	response := new(mdns.Msg)
	response.SetReply(r)
	if len(r.Question) > 0 {
		question := r.Question[0]
		header := mdns.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: mdns.ClassINET, Ttl: 60}
		switch question.Qtype {
		case mdns.TypeCNAME:
			response.Answer = []mdns.RR{&mdns.CNAME{Hdr: header, Target: "target.example.test."}}
		case mdns.TypeSOA:
			response.Answer = []mdns.RR{&mdns.SOA{Hdr: header, Ns: "ns.example.test.", Mbox: "hostmaster.example.test.", Serial: 1, Refresh: 2, Retry: 3, Expire: 4, Minttl: 5}}
		case mdns.TypeCAA:
			response.Answer = []mdns.RR{&mdns.CAA{Hdr: header, Tag: "issue", Value: "ca.example.test"}}
		}
	}
	_ = w.WriteMsg(response)
}

func TestLookupDNSRawRRLeavesTimeForNextServer(t *testing.T) {
	for _, qtype := range []uint16{mdns.TypeCNAME, mdns.TypeSOA, mdns.TypeCAA} {
		t.Run(mdns.TypeToString[qtype], func(t *testing.T) {
			blackholeAddr, stopBlackhole := startDNSWireServer(t, func(mdns.ResponseWriter, *mdns.Msg) {})
			defer stopBlackhole()
			answerAddr, stopAnswer := startDNSWireServer(t, writeDNSRawTestAnswer)
			defer stopAnswer()

			originalResolvers := dnsResolverServersFn
			dnsResolverServersFn = func(string) ([]string, error) {
				return []string{blackholeAddr, answerAddr}, nil
			}
			defer func() { dnsResolverServersFn = originalResolvers }()

			ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
			defer cancel()
			answer, err := lookupDNSRawRR(ctx, "service.example.test", qtype, "", 800*time.Millisecond)
			if err != nil {
				t.Fatalf("second server did not get a turn within the check timeout: %v", err)
			}
			if answer.server != answerAddr || len(answer.records) != 1 {
				t.Fatalf("answer = %+v, want one record from %s", answer, answerAddr)
			}
		})
	}
}

func TestLookupDNSRawRRRetriesSingleServer(t *testing.T) {
	var requests atomic.Int32
	addr, stop := startDNSWireServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		if requests.Add(1) == 1 {
			return
		}
		writeDNSRawTestAnswer(w, r)
	})
	defer stop()

	originalResolvers := dnsResolverServersFn
	dnsResolverServersFn = func(string) ([]string, error) { return []string{addr}, nil }
	defer func() { dnsResolverServersFn = originalResolvers }()

	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	records, answeredBy, err := lookupDNSCAA(ctx, "service.example.test", "", 600*time.Millisecond)
	if err != nil {
		t.Fatalf("single server was not retried: %v", err)
	}
	if answeredBy != addr || len(records) != 1 {
		t.Fatalf("records = %v from %q, want one CAA record from %q", records, answeredBy, addr)
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("requests = %d, want one retransmission", got)
	}
}

func TestLookupDNSRawRRAllowsSlowAnswerWithinAttemptBudget(t *testing.T) {
	addr, stop := startDNSWireServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		time.Sleep(200 * time.Millisecond)
		writeDNSRawTestAnswer(w, r)
	})
	defer stop()

	originalResolvers := dnsResolverServersFn
	dnsResolverServersFn = func(string) ([]string, error) { return []string{addr}, nil }
	defer func() { dnsResolverServersFn = originalResolvers }()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, _, err := lookupDNSCAA(ctx, "service.example.test", "", time.Second); err != nil {
		t.Fatalf("slow answer inside the per-try budget failed: %v", err)
	}
}

func TestLookupDNSRawRRUsesUnusedBudgetForSlowServer(t *testing.T) {
	failureAddr, stopFailure := startDNSWireServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		response := new(mdns.Msg)
		response.SetReply(r)
		response.Rcode = mdns.RcodeServerFailure
		_ = w.WriteMsg(response)
	})
	defer stopFailure()
	slowAddr, stopSlow := startDNSWireServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		time.Sleep(700 * time.Millisecond)
		writeDNSRawTestAnswer(w, r)
	})
	defer stopSlow()

	originalResolvers := dnsResolverServersFn
	dnsResolverServersFn = func(string) ([]string, error) {
		return []string{failureAddr, slowAddr}, nil
	}
	defer func() { dnsResolverServersFn = originalResolvers }()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, _, err := lookupDNSCAA(ctx, "service.example.test", "", time.Second); err != nil {
		t.Fatalf("unused budget from the fast failure was not available to the slow server: %v", err)
	}
}
