package monitor

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestDNSParentName(t *testing.T) {
	tests := []struct {
		host string
		want string
	}{
		{"example.com", "com"},
		{"www.example.com", "example.com"},
		{"com", "."},
		{".example.com.", "com"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := dnsParentName(tt.host); got != tt.want {
			t.Fatalf("dnsParentName(%q) = %q, want %q", tt.host, got, tt.want)
		}
	}
}

func startNSTestServer(t *testing.T, handler mdns.HandlerFunc) (addr string, shutdown func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	server := &mdns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = server.ActivateAndServe() }()
	return pc.LocalAddr().String(), func() { _ = server.Shutdown() }
}

func TestLookupDNSNSPrefersRDFalseOverStaleRecursive(t *testing.T) {
	addr, stop := startNSTestServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		msg := new(mdns.Msg)
		msg.SetReply(r)
		msg.Authoritative = !r.RecursionDesired
		if len(r.Question) == 0 {
			_ = w.WriteMsg(msg)
			return
		}
		q := r.Question[0]
		name := strings.ToLower(strings.Trim(q.Name, "."))
		if q.Qtype != mdns.TypeNS || name != "shop.example" {
			_ = w.WriteMsg(msg)
			return
		}
		ns := "ns-stale.example."
		section := &msg.Answer
		if !r.RecursionDesired {
			ns = "ns-live.example."
			section = &msg.Ns
		}
		*section = append(*section, &mdns.NS{
			Hdr: mdns.RR_Header{Name: "shop.example.", Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 60},
			Ns:  ns,
		})
		_ = w.WriteMsg(msg)
	})
	defer stop()

	origResolvers := dnsResolverServersFn
	dnsResolverServersFn = func(preferred string) ([]string, error) {
		normalized, err := NormalizeDNSServer(preferred)
		if err != nil || normalized == "" {
			t.Fatalf("preferred resolver: %v", err)
		}
		return []string{normalized}, nil
	}
	defer func() { dnsResolverServersFn = origResolvers }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	records, err := lookupDNSNS(ctx, "shop.example", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("lookupDNSNS: %v", err)
	}
	if len(records) != 1 || records[0] != "ns-live.example" {
		t.Fatalf("records = %v, want ns-live.example from RD=false referral/answer", records)
	}
}

func TestLookupDNSNSParentServersQueriedInParallelWithShortTimeout(t *testing.T) {
	// Use a non-delegated test name so CI system resolvers cannot answer first.
	const host = "shop.example.test"

	parentAddr, stopParent := startNSTestServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		msg := new(mdns.Msg)
		msg.SetReply(r)
		msg.Authoritative = true
		if len(r.Question) > 0 && r.Question[0].Qtype == mdns.TypeNS && !r.RecursionDesired {
			msg.Ns = append(msg.Ns, &mdns.NS{
				Hdr: mdns.RR_Header{Name: host + ".", Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 60},
				Ns:  "ns-fresh.example.net.",
			})
		}
		_ = w.WriteMsg(msg)
	})
	defer stopParent()

	// Resolver returns no RD=false records, but answers parent NS recursively.
	resolverAddr, stopResolver := startNSTestServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		msg := new(mdns.Msg)
		msg.SetReply(r)
		if len(r.Question) == 0 {
			_ = w.WriteMsg(msg)
			return
		}
		q := r.Question[0]
		name := strings.ToLower(strings.Trim(q.Name, "."))
		switch {
		case q.Qtype == mdns.TypeNS && name == "example.test" && r.RecursionDesired:
			msg.Answer = append(msg.Answer, &mdns.NS{
				Hdr: mdns.RR_Header{Name: "example.test.", Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 60},
				Ns:  "ns.test-parent.",
			})
		case q.Qtype == mdns.TypeNS && name == host && r.RecursionDesired:
			msg.Answer = append(msg.Answer, &mdns.NS{
				Hdr: mdns.RR_Header{Name: host + ".", Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 86400},
				Ns:  "ns-stale.example.net.",
			})
		}
		_ = w.WriteMsg(msg)
	})
	defer stopResolver()

	origResolve := resolveDNSHostPortsFn
	resolveDNSHostPortsFn = func(context.Context, string, *net.Resolver, time.Duration) ([]string, error) {
		return []string{parentAddr}, nil
	}
	defer func() { resolveDNSHostPortsFn = origResolve }()

	origResolvers := dnsResolverServersFn
	dnsResolverServersFn = func(preferred string) ([]string, error) {
		normalized, err := NormalizeDNSServer(preferred)
		if err != nil || normalized == "" {
			t.Fatalf("preferred resolver: %v", err)
		}
		return []string{normalized}, nil
	}
	defer func() { dnsResolverServersFn = origResolvers }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	records, err := lookupDNSNS(ctx, host, resolverAddr, 3*time.Second)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("lookupDNSNS: %v", err)
	}
	if len(records) != 1 || records[0] != "ns-fresh.example.net" {
		t.Fatalf("records = %v, want fresh parent-authoritative NS", records)
	}
	if elapsed > 2500*time.Millisecond {
		t.Fatalf("lookup took %s, likely sequential timeouts instead of short parallel attempts", elapsed)
	}
}

func TestDNSCheckerNSExpectedKeywordsAgainstFreshAnswer(t *testing.T) {
	addr, stop := startNSTestServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		msg := new(mdns.Msg)
		msg.SetReply(r)
		msg.Authoritative = true
		if len(r.Question) > 0 && r.Question[0].Qtype == mdns.TypeNS && !r.RecursionDesired {
			msg.Answer = append(msg.Answer, &mdns.NS{
				Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 60},
				Ns:  "ns1.new-provider.net.",
			})
		}
		_ = w.WriteMsg(msg)
	})
	defer stop()

	origResolvers := dnsResolverServersFn
	dnsResolverServersFn = func(preferred string) ([]string, error) {
		normalized, err := NormalizeDNSServer(preferred)
		if err != nil || normalized == "" {
			t.Fatalf("preferred resolver: %v", err)
		}
		return []string{normalized}, nil
	}
	defer func() { dnsResolverServersFn = origResolvers }()

	result := DNSChecker{}.Check(context.Background(), Monitor{
		ID:           7,
		Kind:         KindDNS,
		Target:       ComposeDNSTarget("shop.example.test", DNSRecordTypeNS, addr),
		Timeout:      2 * time.Second,
		ExpectedText: "old-provider.net",
	})
	if result.Status != StatusDown {
		t.Fatalf("status = %s (%s), want down when expected old NS missing", result.Status, result.Message)
	}
	if !strings.Contains(result.Message, "ns1.new-provider.net") {
		t.Fatalf("message should include fresh NS, got %q", result.Message)
	}
}

func TestLookupDNSNSDoesNotHangOnUnreachableParent(t *testing.T) {
	const host = "shop.example.test"

	resolverAddr, stopResolver := startNSTestServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		msg := new(mdns.Msg)
		msg.SetReply(r)
		if len(r.Question) == 0 {
			_ = w.WriteMsg(msg)
			return
		}
		q := r.Question[0]
		name := strings.ToLower(strings.Trim(q.Name, "."))
		if q.Qtype == mdns.TypeNS && name == "example.test" && r.RecursionDesired {
			msg.Answer = append(msg.Answer, &mdns.NS{
				Hdr: mdns.RR_Header{Name: "example.test.", Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 60},
				Ns:  "ns.blocked-parent.",
			})
		}
		if q.Qtype == mdns.TypeNS && name == host && r.RecursionDesired {
			msg.Answer = append(msg.Answer, &mdns.NS{
				Hdr: mdns.RR_Header{Name: host + ".", Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 60},
				Ns:  "ns-recursive.example.net.",
			})
		}
		_ = w.WriteMsg(msg)
	})
	defer stopResolver()

	origResolve := resolveDNSHostPortsFn
	resolveDNSHostPortsFn = func(context.Context, string, *net.Resolver, time.Duration) ([]string, error) {
		// Blackhole address: exchange should time out quickly per attempt.
		return []string{"127.0.0.1:1"}, nil
	}
	defer func() { resolveDNSHostPortsFn = origResolve }()

	origResolvers := dnsResolverServersFn
	dnsResolverServersFn = func(preferred string) ([]string, error) {
		normalized, err := NormalizeDNSServer(preferred)
		if err != nil || normalized == "" {
			t.Fatalf("preferred resolver: %v", err)
		}
		return []string{normalized}, nil
	}
	defer func() { dnsResolverServersFn = origResolvers }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	records, err := lookupDNSNS(ctx, host, resolverAddr, 3*time.Second)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("lookupDNSNS fallback failed: %v", err)
	}
	if len(records) != 1 || records[0] != "ns-recursive.example.net" {
		t.Fatalf("records = %v, want recursive fallback", records)
	}
	if elapsed > 3500*time.Millisecond {
		t.Fatalf("blocked parent path hung too long: %s", elapsed)
	}
}

func TestDNSNSAuthoritativeFlagFromConfiguredServer(t *testing.T) {
	for _, tc := range []struct {
		name          string
		authoritative bool
		label         string
	}{
		{"authoritative answer", true, "(authoritative)"},
		{"recursive answer", false, "(non-authoritative)"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			const host = "shop.example.test"
			addr, stop := startNSTestServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
				msg := new(mdns.Msg)
				msg.SetReply(r)
				msg.Authoritative = tc.authoritative
				if len(r.Question) > 0 && r.Question[0].Qtype == mdns.TypeNS && !r.RecursionDesired {
					msg.Answer = append(msg.Answer, &mdns.NS{
						Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 60},
						Ns:  "ns1.example.net.",
					})
				}
				_ = w.WriteMsg(msg)
			})
			defer stop()

			// No seam: this exercises the production exclusive resolver path.
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			answer, err := lookupDNSNSAnswer(ctx, host, addr, 2*time.Second)
			if err != nil {
				t.Fatalf("lookupDNSNSAnswer: %v", err)
			}
			if len(answer.records) != 1 || answer.records[0] != "ns1.example.net" {
				t.Fatalf("records = %v", answer.records)
			}
			if answer.authoritative != tc.authoritative {
				t.Fatalf("authoritative = %v, want %v", answer.authoritative, tc.authoritative)
			}
			if answer.source != addr {
				t.Fatalf("source = %q, want the configured server %q", answer.source, addr)
			}

			result := DNSChecker{}.Check(context.Background(), Monitor{
				ID: 3, Kind: KindDNS, Timeout: 2 * time.Second,
				Target: ComposeDNSTarget(host, DNSRecordTypeNS, addr),
			})
			if result.Status != StatusUp {
				t.Fatalf("status = %s: %s", result.Status, result.Message)
			}
			if !strings.Contains(result.Message, tc.label) {
				t.Fatalf("message should be labelled %q: %s", tc.label, result.Message)
			}
		})
	}
}

func TestDNSNSNXDOMAINAbortsInsteadOfTryingOtherResolvers(t *testing.T) {
	addr, stop := startNSTestServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		msg := new(mdns.Msg)
		msg.SetReply(r)
		msg.Rcode = mdns.RcodeNameError
		_ = w.WriteMsg(msg)
	})
	defer stop()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := lookupDNSNSAnswer(ctx, "gone.example.test", addr, 2*time.Second)
	if err == nil || !errors.Is(err, errDNSNXDomain) {
		t.Fatalf("NXDOMAIN must be returned as a typed error, got %v", err)
	}

	result := DNSChecker{}.Check(context.Background(), Monitor{
		ID: 4, Kind: KindDNS, Timeout: 2 * time.Second,
		Target: ComposeDNSTarget("gone.example.test", DNSRecordTypeNS, addr),
	})
	if result.Status != StatusDown || !strings.Contains(result.Message, "NXDOMAIN") {
		t.Fatalf("result = %+v", result)
	}
}

func TestResolveDNSHostPortsPolicyAndZones(t *testing.T) {
	// Scoped IPv6 nameserver addresses must keep their zone.
	addrs, err := resolveDNSHostPorts(context.Background(), "fe80::1%eth0", nil, time.Second)
	if err != nil {
		t.Fatalf("scoped nameserver: %v", err)
	}
	if len(addrs) != 1 || addrs[0] != "[fe80::1%eth0]:53" {
		t.Fatalf("addrs = %v, want the zone preserved", addrs)
	}

	SetAllowPrivateTargets(false)
	defer SetAllowPrivateTargets(true)
	if _, err := resolveDNSHostPorts(context.Background(), "127.0.0.1", nil, time.Second); !errors.Is(err, errDNSBlockedAddress) {
		t.Fatalf("blocked referral must be rejected, got %v", err)
	}
}

// TestDNSNSReferralLabelsRealSourceAndAA checks that a parent-referral answer is
// labelled with the server that really answered and keeps its AA flag, and that
// the authority-section referral itself is not an authoritative answer.
func TestDNSNSReferralLabelsRealSourceAndAA(t *testing.T) {
	const host = "shop.referral.test"
	const parent = "referral.test"

	tests := []struct {
		name      string
		authority bool // answer placed in the authority (referral) section
		aaFlag    bool
		wantLabel string
	}{
		{"answer section with AA", false, true, "(authoritative)"},
		{"authority section keeps AA out", true, true, "(non-authoritative)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			referredAddr, stopReferred := startNSTestServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
				msg := new(mdns.Msg)
				msg.SetReply(r)
				msg.Authoritative = tt.aaFlag
				if len(r.Question) > 0 && r.Question[0].Qtype == mdns.TypeNS && strings.EqualFold(strings.Trim(r.Question[0].Name, "."), host) {
					ns := &mdns.NS{
						Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 60},
						Ns:  "ns1.referral.test.",
					}
					if tt.authority {
						msg.Ns = append(msg.Ns, ns)
					} else {
						msg.Answer = append(msg.Answer, ns)
					}
				}
				_ = w.WriteMsg(msg)
			})
			defer stopReferred()

			resolverAddr, stopResolver := startNSTestServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
				msg := new(mdns.Msg)
				msg.SetReply(r)
				if len(r.Question) > 0 && r.Question[0].Qtype == mdns.TypeNS &&
					strings.EqualFold(strings.Trim(r.Question[0].Name, "."), parent) && r.RecursionDesired {
					msg.Answer = append(msg.Answer, &mdns.NS{
						Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 60},
						Ns:  "ns-parent.referral.test.",
					})
				}
				_ = w.WriteMsg(msg)
			})
			defer stopResolver()

			origResolvers := dnsResolverServersFn
			dnsResolverServersFn = func(preferred string) ([]string, error) {
				normalized, err := NormalizeDNSServer(preferred)
				if err != nil || normalized == "" {
					t.Fatalf("preferred resolver: %v", err)
				}
				return []string{normalized}, nil
			}
			defer func() { dnsResolverServersFn = origResolvers }()

			origResolve := resolveDNSHostPortsFn
			resolveDNSHostPortsFn = func(context.Context, string, *net.Resolver, time.Duration) ([]string, error) {
				return []string{referredAddr}, nil
			}
			defer func() { resolveDNSHostPortsFn = origResolve }()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			answer, err := lookupDNSNSAnswer(ctx, host, resolverAddr, 2*time.Second)
			if err != nil {
				t.Fatalf("lookupDNSNSAnswer: %v", err)
			}
			if len(answer.records) != 1 || answer.records[0] != "ns1.referral.test" {
				t.Fatalf("records = %v", answer.records)
			}
			if answer.source != referredAddr {
				t.Fatalf("source = %q, want the referred server %q (not the configured resolver)", answer.source, referredAddr)
			}
			if gotAuthoritative := tt.authority == false && tt.aaFlag; answer.authoritative != gotAuthoritative {
				t.Fatalf("authoritative = %v, want %v", answer.authoritative, gotAuthoritative)
			}

			result := DNSChecker{}.Check(context.Background(), Monitor{
				ID: 8, Kind: KindDNS, Timeout: 2 * time.Second,
				Target: ComposeDNSTarget(host, DNSRecordTypeNS, resolverAddr),
			})
			if result.Status != StatusUp {
				t.Fatalf("status = %s: %s", result.Status, result.Message)
			}
			if !strings.Contains(result.Message, tt.wantLabel) {
				t.Fatalf("message must be labelled %q: %s", tt.wantLabel, result.Message)
			}
			if !strings.Contains(result.Message, "via "+referredAddr) {
				t.Fatalf("message must name the real source %q: %s", referredAddr, result.Message)
			}
		})
	}
}

// TestDNSNSRecursiveFallbackIsNeverAuthoritative keeps the RD=true fallback
// explicitly non-authoritative, even when the server sets AA.
func TestDNSNSRecursiveFallbackIsNeverAuthoritative(t *testing.T) {
	const host = "shop.recursive.test"

	resolverAddr, stopResolver := startNSTestServer(t, func(w mdns.ResponseWriter, r *mdns.Msg) {
		msg := new(mdns.Msg)
		msg.SetReply(r)
		if len(r.Question) == 0 || r.Question[0].Qtype != mdns.TypeNS {
			_ = w.WriteMsg(msg)
			return
		}
		name := strings.ToLower(strings.Trim(r.Question[0].Name, "."))
		switch {
		case name == host && !r.RecursionDesired:
			// No referral: force the RD=false path to fail.
		case name == host && r.RecursionDesired:
			msg.Authoritative = true // a cache may lie about authority
			msg.Answer = append(msg.Answer, &mdns.NS{
				Hdr: mdns.RR_Header{Name: r.Question[0].Name, Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 60},
				Ns:  "ns-recursive.test.",
			})
		}
		_ = w.WriteMsg(msg)
	})
	defer stopResolver()

	origResolvers := dnsResolverServersFn
	dnsResolverServersFn = func(preferred string) ([]string, error) {
		normalized, err := NormalizeDNSServer(preferred)
		if err != nil || normalized == "" {
			t.Fatalf("preferred resolver: %v", err)
		}
		return []string{normalized}, nil
	}
	defer func() { dnsResolverServersFn = origResolvers }()

	origResolve := resolveDNSHostPortsFn
	resolveDNSHostPortsFn = func(context.Context, string, *net.Resolver, time.Duration) ([]string, error) {
		return nil, errors.New("no parent addresses")
	}
	defer func() { resolveDNSHostPortsFn = origResolve }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	answer, err := lookupDNSNSAnswer(ctx, host, resolverAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("lookupDNSNSAnswer: %v", err)
	}
	if answer.authoritative {
		t.Fatal("a recursive (RD=true) fallback answer must never be authoritative")
	}
	if answer.source != resolverAddr {
		t.Fatalf("source = %q, want %q", answer.source, resolverAddr)
	}

	result := DNSChecker{}.Check(context.Background(), Monitor{
		ID: 9, Kind: KindDNS, Timeout: 2 * time.Second,
		Target: ComposeDNSTarget(host, DNSRecordTypeNS, resolverAddr),
	})
	if result.Status != StatusUp || !strings.Contains(result.Message, "(non-authoritative)") {
		t.Fatalf("recursive fallback must be non-authoritative: %+v", result)
	}
}
