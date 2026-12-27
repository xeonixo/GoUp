package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"goup/internal/monitor"
)

func TestValidateCreateMonitorParams(t *testing.T) {
	base := CreateMonitorParams{
		Name:         "my monitor",
		ExecutorKind: "local",
		Kind:         monitor.KindHTTPS,
		Target:       "https://example.com",
		Interval:     60 * time.Second,
		Timeout:      10 * time.Second,
	}
	copy := func(fn func(*CreateMonitorParams)) CreateMonitorParams {
		p := base
		fn(&p)
		return p
	}
	tests := []struct {
		name      string
		params    CreateMonitorParams
		shouldErr bool
	}{
		{"valid params", base, false},
		{"missing name", copy(func(p *CreateMonitorParams) { p.Name = "" }), true},
		{"whitespace-only name", copy(func(p *CreateMonitorParams) { p.Name = "   " }), true},
		{"invalid executor kind", copy(func(p *CreateMonitorParams) { p.ExecutorKind = "unknown" }), true},
		{"remote without ref", copy(func(p *CreateMonitorParams) { p.ExecutorKind = "remote"; p.ExecutorRef = "" }), true},
		{"remote with ref is valid", copy(func(p *CreateMonitorParams) { p.ExecutorKind = "remote"; p.ExecutorRef = "node-1" }), false},
		{"interval too short", copy(func(p *CreateMonitorParams) { p.Interval = 5 * time.Second }), true},
		{"timeout too short", copy(func(p *CreateMonitorParams) { p.Timeout = 0 }), true},
		{"timeout exceeds interval", copy(func(p *CreateMonitorParams) { p.Timeout = 90 * time.Second }), true},
		{"group too long", copy(func(p *CreateMonitorParams) { p.Group = string(make([]byte, 81)) }), true},
		{"valid secure dns", copy(func(p *CreateMonitorParams) {
			p.Kind = monitor.KindSDNS
			p.Target = "example.com|a|https://dns.example/dns-query/client-id"
			p.TLSMode = "doh"
			p.ExpectedText = "192.0.2.1"
		}), false},
		{"secure dns dot ipv6", copy(func(p *CreateMonitorParams) {
			p.Kind = monitor.KindSDNS
			p.Target = "example.com|aaaa|dns.google"
			p.TLSMode = "dot_ipv6"
		}), false},
		{"secure dns rejects http url", copy(func(p *CreateMonitorParams) {
			p.Kind = monitor.KindSDNS
			p.Target = "example.com|a|http://dns.example/dns-query"
			p.TLSMode = "doh"
		}), true},
		{"secure dns rejects unknown mode", copy(func(p *CreateMonitorParams) {
			p.Kind = monitor.KindSDNS
			p.Target = "example.com|a|https://dns.example/dns-query"
			p.TLSMode = "starttls"
		}), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateCreateMonitorParams(tt.params)
			if tt.shouldErr && err == nil {
				t.Errorf("expected error but got nil")
			}
			if !tt.shouldErr && err != nil {
				t.Errorf("expected no error but got: %v", err)
			}
		})
	}
}

func TestNormalizeMonitorExecutor(t *testing.T) {
	tests := []struct {
		name         string
		kind         string
		ref          string
		expectedKind string
		expectedRef  string
	}{
		{"local executor", "local", "", "local", ""},
		{"empty kind becomes local", "", "", "local", ""},
		{"remote node id", "remote", "node123", "remote", "node123"},
		{"remote with spaces trimmed", "remote", "  node-id  ", "remote", "node-id"},
		{"unknown passed through", "invalid", "ref", "invalid", "ref"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotKind, gotRef := normalizeMonitorExecutor(tt.kind, tt.ref)
			if gotKind != tt.expectedKind {
				t.Errorf("normalizeMonitorExecutor(%q, %q) kind = %q, want %q", tt.kind, tt.ref, gotKind, tt.expectedKind)
			}
			if gotRef != tt.expectedRef {
				t.Errorf("normalizeMonitorExecutor(%q, %q) ref = %q, want %q", tt.kind, tt.ref, gotRef, tt.expectedRef)
			}
		})
	}
}

func TestIsMalformedSQLiteError(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		expected bool
	}{
		{"nil error", nil, false},
		{"exact phrase", errors.New("database disk image is malformed"), true},
		{"uppercase is matched", errors.New("Database Disk Image Is Malformed"), true},
		{"wrapped phrase", errors.New("sqlite: database disk image is malformed: some detail"), true},
		{"different error", errors.New("constraint violation"), false},
		{"only partial word", errors.New("malformed query syntax"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isMalformedSQLiteError(tt.err)
			if got != tt.expected {
				t.Errorf("isMalformedSQLiteError(%v) = %v, want %v", tt.err, got, tt.expected)
			}
		})
	}
}

func TestReorderStringsHelper(t *testing.T) {
	tests := []struct {
		name       string
		items      []string
		dragged    string
		target     string
		expected   []string
		shouldMove bool
	}{
		{"move forward", []string{"a", "b", "c"}, "a", "c", []string{"b", "c", "a"}, true},
		{"move backward", []string{"a", "b", "c"}, "c", "a", []string{"c", "a", "b"}, true},
		{"adjacent swap", []string{"a", "b", "c"}, "a", "b", []string{"b", "a", "c"}, true},
		{"same position returns true", []string{"a", "b", "c"}, "b", "b", []string{"a", "b", "c"}, true},
		{"not found returns false", []string{"a", "b"}, "x", "a", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, moved := reorderStrings(tt.items, tt.dragged, tt.target)
			if moved != tt.shouldMove {
				t.Errorf("reorderStrings(%v, %q, %q) moved = %v, want %v", tt.items, tt.dragged, tt.target, moved, tt.shouldMove)
			}
			if moved && len(got) != len(tt.expected) {
				t.Errorf("reorderStrings() length = %d, want %d", len(got), len(tt.expected))
			}
		})
	}
}

func TestMonitorHourlyRollupFields(t *testing.T) {
	// Verify MonitorHourlyRollup struct invariants without a real DB
	r := MonitorHourlyRollup{
		MonitorID:      42,
		HourBucket:     time.Now().UTC().Truncate(time.Hour),
		TotalChecks:    10,
		UpChecks:       7,
		DownChecks:     2,
		DegradedChecks: 1,
		LatencySumMS:   1250,
		LatencyMinMS:   50,
	}
	if r.UpChecks+r.DownChecks+r.DegradedChecks != r.TotalChecks {
		t.Errorf("check counts don't add up: %d+%d+%d != %d",
			r.UpChecks, r.DownChecks, r.DegradedChecks, r.TotalChecks)
	}
	if r.LatencyMinMS > r.LatencySumMS/r.TotalChecks {
		t.Errorf("LatencyMinMS (%d) > average (%d)", r.LatencyMinMS, r.LatencySumMS/r.TotalChecks)
	}
	if r.MonitorID <= 0 {
		t.Errorf("MonitorID should be positive, got %d", r.MonitorID)
	}
}

func TestMonitorMuteAndCertWarningDaysPersist(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "tenant.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	id, err := st.CreateMonitor(ctx, CreateMonitorParams{
		Name: "Web", Kind: monitor.KindHTTPS, Target: "https://example.com", Interval: time.Minute,
		Timeout: 10 * time.Second, Enabled: true, TLSMode: monitor.TLSModeTLS, CertWarningDays: 21,
	})
	if err != nil {
		t.Fatalf("create monitor: %v", err)
	}
	other, err := st.CreateMonitor(ctx, CreateMonitorParams{
		Name: "Default", Kind: monitor.KindHTTPS, Target: "https://example.org", Interval: time.Minute,
		Timeout: 10 * time.Second, Enabled: true, TLSMode: monitor.TLSModeTLS,
	})
	if err != nil {
		t.Fatalf("create second monitor: %v", err)
	}

	until := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	updated, err := st.SetMonitorsMutedUntil(ctx, []int64{id, other}, &until)
	if err != nil || updated != 2 {
		t.Fatalf("mute monitors: updated=%d err=%v", updated, err)
	}

	byID := func() map[int64]monitor.Monitor {
		snapshots, err := st.ListMonitorSnapshots(ctx)
		if err != nil {
			t.Fatalf("list snapshots: %v", err)
		}
		out := map[int64]monitor.Monitor{}
		for _, item := range snapshots {
			out[item.Monitor.ID] = item.Monitor
		}
		return out
	}
	monitors := byID()
	if monitors[id].CertWarningDays != 21 || monitors[other].CertWarningDays != monitor.DefaultCertWarningDays {
		t.Fatalf("unexpected cert warning days: %d / %d", monitors[id].CertWarningDays, monitors[other].CertWarningDays)
	}
	if monitors[id].MutedUntil == nil || !monitors[id].MutedUntil.Equal(until) || !monitors[id].IsMuted(time.Now()) {
		t.Fatalf("expected monitor muted until %s, got %v", until, monitors[id].MutedUntil)
	}

	if _, err := st.SetMonitorsMutedUntil(ctx, []int64{id}, nil); err != nil {
		t.Fatalf("unmute: %v", err)
	}
	monitors = byID()
	if monitors[id].MutedUntil != nil || monitors[other].MutedUntil == nil {
		t.Fatalf("unmute should only clear the selected monitor: %v / %v", monitors[id].MutedUntil, monitors[other].MutedUntil)
	}
}

func TestValidateMonitorTargetHardening(t *testing.T) {
	base := CreateMonitorParams{
		Name: "monitor", Interval: time.Minute, Timeout: time.Second, Enabled: true,
	}
	status := func(value int) *int { return &value }
	tests := []struct {
		name    string
		mutate  func(*CreateMonitorParams)
		wantErr bool
	}{
		{name: "TCP trims valid target", mutate: func(p *CreateMonitorParams) {
			p.Kind, p.Target, p.TLSMode = monitor.KindTCP, "  example.com:443  ", monitor.TLSModeNone
		}},
		{name: "TCP rejects nonnumeric port", mutate: func(p *CreateMonitorParams) {
			p.Kind, p.Target, p.TLSMode = monitor.KindTCP, "example.com:https", monitor.TLSModeNone
		}, wantErr: true},
		{name: "TCP rejects zero port", mutate: func(p *CreateMonitorParams) {
			p.Kind, p.Target, p.TLSMode = monitor.KindTCP, "example.com:0", monitor.TLSModeNone
		}, wantErr: true},
		{name: "TCP rejects overflowing port", mutate: func(p *CreateMonitorParams) {
			p.Kind, p.Target, p.TLSMode = monitor.KindTCP, "example.com:65536", monitor.TLSModeNone
		}, wantErr: true},
		{name: "UDP rejects empty port", mutate: func(p *CreateMonitorParams) {
			p.Kind, p.Target, p.TLSMode = monitor.KindUDP, "example.com:", monitor.TLSMode("dns")
		}, wantErr: true},
		{name: "gRPC accepts 256 runes", mutate: func(p *CreateMonitorParams) {
			p.Kind, p.Target, p.TLSMode, p.GRPCService = monitor.KindGRPC, "example.com:443", monitor.TLSModeNone, strings.Repeat("ü", 256)
		}},
		{name: "gRPC rejects 257 runes", mutate: func(p *CreateMonitorParams) {
			p.Kind, p.Target, p.TLSMode, p.GRPCService = monitor.KindGRPC, "example.com:443", monitor.TLSModeNone, strings.Repeat("ü", 257)
		}, wantErr: true},
		{name: "WHOIS rejects control characters", mutate: func(p *CreateMonitorParams) {
			p.Kind, p.Target, p.TLSMode = monitor.KindWhois, "example.com\r\nhelp", monitor.TLSModeNone
		}, wantErr: true},
		{name: "WHOIS rejects trailing control characters", mutate: func(p *CreateMonitorParams) {
			p.Kind, p.Target, p.TLSMode = monitor.KindWhois, "example.com\r\n", monitor.TLSModeNone
		}, wantErr: true},
		{name: "WHOIS rejects wildcard", mutate: func(p *CreateMonitorParams) {
			p.Kind, p.Target, p.TLSMode = monitor.KindWhois, "*.example.com", monitor.TLSModeNone
		}, wantErr: true},
		{name: "WHOIS rejects IP literal", mutate: func(p *CreateMonitorParams) {
			p.Kind, p.Target, p.TLSMode = monitor.KindWhois, "192.0.2.1", monitor.TLSModeNone
		}, wantErr: true},
		{name: "ICMP rejects IPv4 with IPv6 family", mutate: func(p *CreateMonitorParams) {
			p.Kind, p.Target, p.TLSMode = monitor.KindICMP, "192.0.2.1", monitor.TLSModeSTARTTLS
		}, wantErr: true},
		{name: "ICMP rejects IPv6 with IPv4 family", mutate: func(p *CreateMonitorParams) {
			p.Kind, p.Target, p.TLSMode = monitor.KindICMP, "2001:db8::1", monitor.TLSModeTLS
		}, wantErr: true},
		{name: "HTTPS rejects low expected status", mutate: func(p *CreateMonitorParams) {
			p.Kind, p.Target, p.TLSMode, p.ExpectedStatusCode = monitor.KindHTTPS, "https://example.com", monitor.TLSModeTLS, status(99)
		}, wantErr: true},
		{name: "HTTPS rejects informational expected status", mutate: func(p *CreateMonitorParams) {
			p.Kind, p.Target, p.TLSMode, p.ExpectedStatusCode = monitor.KindHTTPS, "https://example.com", monitor.TLSModeTLS, status(100)
		}, wantErr: true},
		{name: "HTTPS rejects expected status below 200", mutate: func(p *CreateMonitorParams) {
			p.Kind, p.Target, p.TLSMode, p.ExpectedStatusCode = monitor.KindHTTPS, "https://example.com", monitor.TLSModeTLS, status(199)
		}, wantErr: true},
		{name: "HTTPS rejects high expected status", mutate: func(p *CreateMonitorParams) {
			p.Kind, p.Target, p.TLSMode, p.ExpectedStatusCode = monitor.KindHTTPS, "https://example.com", monitor.TLSModeTLS, status(600)
		}, wantErr: true},
		{name: "HTTPS accepts differently cased TLS mode", mutate: func(p *CreateMonitorParams) {
			p.Kind, p.Target, p.TLSMode = monitor.KindHTTPS, "https://example.com", monitor.TLSMode("TLS")
		}},
		{name: "Prometheus accepts differently cased TLS mode", mutate: func(p *CreateMonitorParams) {
			p.Kind, p.Target, p.TLSMode, p.PromQuery = monitor.KindPrometheus, "https://prom.example.com", monitor.TLSMode(" TLS_IPV6 "), "up"
		}},
		{name: "heartbeat rejects long interval", mutate: func(p *CreateMonitorParams) {
			p.Kind, p.Target, p.TLSMode, p.Interval, p.Timeout = monitor.KindHeartbeat, HeartbeatTarget, monitor.TLSModeNone, 30*24*time.Hour+time.Second, 0
		}, wantErr: true},
		{name: "heartbeat rejects long grace", mutate: func(p *CreateMonitorParams) {
			p.Kind, p.Target, p.TLSMode, p.Interval, p.Timeout = monitor.KindHeartbeat, HeartbeatTarget, monitor.TLSModeNone, time.Minute, 30*24*time.Hour+time.Second
		}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			params := base
			tt.mutate(&params)
			err := validateCreateMonitorParams(params)
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestPreviewMonitorNormalizesValidationTargets(t *testing.T) {
	base := CreateMonitorParams{Name: "monitor", Interval: time.Minute, Timeout: time.Second, Enabled: true}

	tcp := base
	tcp.Kind, tcp.Target, tcp.TLSMode = monitor.KindTCP, "  example.com:443  ", monitor.TLSModeNone
	item, err := PreviewMonitor(tcp)
	if err != nil {
		t.Fatalf("PreviewMonitor TCP: %v", err)
	}
	if item.Target != "example.com:443" {
		t.Fatalf("TCP target = %q, want trimmed target", item.Target)
	}

	whois := base
	whois.Kind, whois.Target, whois.TLSMode = monitor.KindWhois, "example.com.", monitor.TLSModeNone
	item, err = PreviewMonitor(whois)
	if err != nil {
		t.Fatalf("PreviewMonitor WHOIS: %v", err)
	}
	if item.Target != "example.com" {
		t.Fatalf("WHOIS target = %q, want trailing dot removed", item.Target)
	}
	invalidWhois := whois
	invalidWhois.Target = "example.com\r\n"
	if _, err = PreviewMonitor(invalidWhois); err == nil {
		t.Fatal("PreviewMonitor accepted a WHOIS target with trailing control characters")
	}

	icmp := base
	icmp.Kind, icmp.Target, icmp.TLSMode = monitor.KindICMP, "192.0.2.1", ""
	item, err = PreviewMonitor(icmp)
	if err != nil {
		t.Fatalf("PreviewMonitor ICMP: %v", err)
	}
	if item.TLSMode != monitor.TLSModeNone {
		t.Fatalf("ICMP TLS mode = %q, want %q", item.TLSMode, monitor.TLSModeNone)
	}
}
