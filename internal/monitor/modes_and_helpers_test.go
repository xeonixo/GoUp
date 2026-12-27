package monitor

import (
	"crypto/tls"
	"crypto/x509"
	"strings"
	"testing"
	"time"
)

func TestParseHTTPSTLSMode(t *testing.T) {
	mode, verify, family := ParseHTTPSTLSMode(TLSMode("tls_insecure_ipv6"))
	if mode != TLSModeTLS {
		t.Fatalf("mode = %q, want %q", mode, TLSModeTLS)
	}
	if verify {
		t.Fatalf("verify = true, want false")
	}
	if family != TCPAddressFamilyIPv6 {
		t.Fatalf("family = %q, want %q", family, TCPAddressFamilyIPv6)
	}
}

func TestComposeMailTLSMode(t *testing.T) {
	got := ComposeMailTLSMode(TLSModeSTARTTLS, false, TCPAddressFamilyIPv4)
	want := TLSMode("starttls_insecure_ipv4")
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestParseUDPModeDefaults(t *testing.T) {
	kind, family := ParseUDPMode(TLSMode(""))
	if kind != UDPProbeKindWireGuard {
		t.Fatalf("kind = %q, want %q", kind, UDPProbeKindWireGuard)
	}
	if family != TCPAddressFamilyDual {
		t.Fatalf("family = %q, want %q", family, TCPAddressFamilyDual)
	}
}

func TestFormatLatency(t *testing.T) {
	cases := []struct {
		name string
		in   time.Duration
		out  string
	}{
		{name: "zero", in: 0, out: "0ms"},
		{name: "sub-millisecond", in: 500 * time.Microsecond, out: "<1ms"},
		{name: "milliseconds", in: 125 * time.Millisecond, out: "125ms"},
		{name: "seconds", in: 1500 * time.Millisecond, out: "1.5s"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatLatency(tc.in); got != tc.out {
				t.Fatalf("formatLatency(%s) = %q, want %q", tc.in, got, tc.out)
			}
		})
	}
}

func TestBuildTransition(t *testing.T) {
	now := time.Now().UTC()
	snapshot := Snapshot{
		Monitor: Monitor{ID: 7, Name: "api", NotifyOnRecovery: true},
		LastResult: &Result{
			Status:    StatusDown,
			CheckedAt: now.Add(-time.Minute),
		},
	}
	current := Result{Status: StatusUp, CheckedAt: now, Message: "ok"}
	transition, ok := buildTransition(snapshot, StatusDown, current)
	if !ok {
		t.Fatalf("expected transition")
	}
	if transition.Previous != StatusDown || transition.Current != StatusUp {
		t.Fatalf("unexpected transition: %+v", transition)
	}
}

func TestBuildTransitionRecoveryDisabled(t *testing.T) {
	now := time.Now().UTC()
	snapshot := Snapshot{
		Monitor: Monitor{ID: 7, NotifyOnRecovery: false},
		LastResult: &Result{
			Status:    StatusDown,
			CheckedAt: now.Add(-time.Minute),
		},
	}
	current := Result{Status: StatusUp, CheckedAt: now, Message: "ok"}
	if _, ok := buildTransition(snapshot, StatusDown, current); ok {
		t.Fatalf("expected no transition when recovery notifications are disabled")
	}
}

func TestNormalizeDNSServer(t *testing.T) {
	got, err := NormalizeDNSServer("8.8.8.8")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "8.8.8.8:53" {
		t.Fatalf("got %q, want %q", got, "8.8.8.8:53")
	}
}

func TestNormalizeDNSServerInvalidPort(t *testing.T) {
	if _, err := NormalizeDNSServer("8.8.8.8:99999"); err == nil {
		t.Fatalf("expected invalid port error")
	}
}

func TestApplyTLSMetadataRequiresVerifiedChains(t *testing.T) {
	cert := &x509.Certificate{NotAfter: time.Now().Add(48 * time.Hour)}
	for _, tc := range []struct {
		name     string
		verified bool
	}{
		{name: "verified", verified: true},
		{name: "unverified", verified: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
			if tc.verified {
				state.VerifiedChains = [][]*x509.Certificate{{cert}}
			}
			result := Result{}
			applyTLSMetadata(&result, state)
			if result.TLSValid == nil || *result.TLSValid != tc.verified {
				t.Fatalf("TLSValid = %v, want %v", result.TLSValid, tc.verified)
			}
		})
	}
}

func TestApplyTLSMetadataDayBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name    string
		offset  time.Duration
		minDays int
		maxDays int
	}{
		{name: "expired one hour", offset: -time.Hour, minDays: -1, maxDays: -1},
		{name: "expired one day", offset: -24 * time.Hour, minDays: -2, maxDays: -1},
		{name: "expires in one hour", offset: time.Hour, minDays: 0, maxDays: 0},
		{name: "expires in twenty five hours", offset: 25 * time.Hour, minDays: 1, maxDays: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			notAfter := time.Now().Add(tc.offset)
			result := Result{}
			applyTLSMetadata(&result, tls.ConnectionState{PeerCertificates: []*x509.Certificate{{NotAfter: notAfter}}})
			if result.TLSDaysRemaining == nil {
				t.Fatal("TLSDaysRemaining is nil")
			}
			if got := *result.TLSDaysRemaining; got < tc.minDays || got > tc.maxDays {
				t.Fatalf("TLSDaysRemaining = %d, want %d..%d", got, tc.minDays, tc.maxDays)
			}
		})
	}
}

func TestFinalizeTLSResult(t *testing.T) {
	now := time.Now()
	days := 3
	expiry := now.Add(72 * time.Hour)
	result := Result{TLSDaysRemaining: &days, TLSNotAfter: &expiry}
	status, msg := finalizeTLSResult(&result, "ok", 3)
	if status != StatusDegraded {
		t.Fatalf("status at warning threshold = %q, want %q", status, StatusDegraded)
	}
	if msg == "ok" {
		t.Fatalf("expected degraded message details")
	}
	if status, _ := finalizeTLSResult(&result, "ok", 2); status != StatusUp {
		t.Fatalf("status below warning threshold = %q, want %q", status, StatusUp)
	}

	for _, offset := range []time.Duration{-time.Hour, -24 * time.Hour} {
		expired := now.Add(offset)
		zeroDays := 0
		result = Result{TLSDaysRemaining: &zeroDays, TLSNotAfter: &expired}
		status, msg = finalizeTLSResult(&result, "ok", DefaultCertWarningDays)
		if status != StatusDown || !strings.Contains(msg, "certificate expired") {
			t.Fatalf("expired certificate at %s: status = %q, message = %q", offset, status, msg)
		}
	}
}
