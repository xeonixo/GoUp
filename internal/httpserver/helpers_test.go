package httpserver

import (
	"errors"
	"os"
	"strings"
	"testing"

	"goup/internal/config"
	"goup/internal/monitor"
)

func TestNormalizeOriginSimple(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		expected string
	}{
		{"lowercase scheme", "HTTP://example.com", "http://example.com"},
		{"trailing slash removed", "http://example.com/", "http://example.com"},
		{"empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := normalizeOrigin(tt.raw)
			if got != tt.expected {
				t.Errorf("normalizeOrigin(%q) = %q, want %q", tt.raw, got, tt.expected)
			}
		})
	}
}

func TestNormalizeRefererOriginExtraction(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		contains string
	}{
		{"extracts origin from URL", "http://example.com/path", "example.com"},
		{"keeps port", "http://example.com:8080/admin", "8080"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := normalizeRefererOrigin(tt.raw)
			if got != "" && !contains(got, tt.contains) {
				t.Errorf("normalizeRefererOrigin(%q) = %q, should contain %q", tt.raw, got, tt.contains)
			}
		})
	}
}

func TestAutoTenantDBPathConstruction(t *testing.T) {
	got := autoTenantDBPath("/data", "mytenant")
	if !contains(got, "mytenant") || !contains(got, ".db") {
		t.Errorf("autoTenantDBPath should include tenant name and .db suffix, got %q", got)
	}
}

func TestSanitizeIconName(t *testing.T) {
	got := sanitizeUploadedIconName("test.png")
	if got == "" {
		t.Errorf("sanitizeUploadedIconName should not return empty for valid name")
	}
}

func TestSafePathWithinDir(t *testing.T) {
	dir := t.TempDir()
	ok, err := safePathWithinDir(dir, "abc-icon.svg")
	if err != nil {
		t.Fatalf("safe path: %v", err)
	}
	if !strings.HasPrefix(ok, dir) {
		t.Fatalf("expected under %q, got %q", dir, ok)
	}
	for _, name := range []string{"../etc/passwd", "..", "/etc/passwd", "a/../../b"} {
		if _, err := safePathWithinDir(dir, name); err == nil {
			t.Fatalf("expected reject for %q", name)
		}
	}
}

func TestSanitizeSlugBasics(t *testing.T) {
	got := sanitizeDashboardIconFileSlug("MyIcon")
	if !contains(got, "m") || !contains(got, "icon") {
		t.Errorf("sanitizeDashboardIconFileSlug should lowercase, got %q", got)
	}
}

func TestEffectiveGroupIconReferenceDoesNotInferFromGroupName(t *testing.T) {
	if got := effectiveGroupIconReference(""); got != "" {
		t.Fatalf("effectiveGroupIconReference(\"\") = %q, want empty", got)
	}
}

func TestLoadDashboardIconAssetWithoutRemoteConsentOnlyUsesLocalCache(t *testing.T) {
	server := &Server{
		cfg:        config.Config{DataDir: t.TempDir()},
		iconAssets: make(map[string]dashboardIconAsset),
	}

	_, _, err := server.loadDashboardIconAsset(t.Context(), "tenant", "nextcloud", false)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("loadDashboardIconAsset without remote consent error = %v, want os.ErrNotExist", err)
	}
}

func TestTenantIconDirKey(t *testing.T) {
	got := normalizeTenantIconDirKey("mytenant")
	if got == "" {
		t.Errorf("normalizeTenantIconDirKey should not return empty")
	}
}

func TestEqualStringSlicesEmpty(t *testing.T) {
	if !equalStringSlices([]string{}, []string{}) {
		t.Errorf("empty slices should be equal")
	}
}

func TestEqualStringSlicesEqual(t *testing.T) {
	if !equalStringSlices([]string{"a", "b"}, []string{"a", "b"}) {
		t.Errorf("equal slices should be equal")
	}
}

func TestEqualStringSlicesDifferent(t *testing.T) {
	if equalStringSlices([]string{"a", "b"}, []string{"b", "a"}) {
		t.Errorf("different order should not be equal")
	}
}

func TestSecureDNSCreatedNoticeLocalizes(t *testing.T) {
	notice := monitorCreatedNotice(monitor.KindSDNS)
	if notice != "Secure DNS-Monitor angelegt" {
		t.Fatalf("notice = %q", notice)
	}
	translations := map[string]string{"flash.monitor_created": "{kind} monitor created"}
	if got := localizeFlashMessage(translations, notice); got != "Secure DNS monitor created" {
		t.Fatalf("secure dns flash = %q", got)
	}
	if got := localizeFlashMessage(translations, monitorCreatedNotice(monitor.KindHTTPS)); got != "HTTPS monitor created" {
		t.Fatalf("https flash = %q", got)
	}
}

func contains(s, substr string) bool {
	for i := 0; i < len(s)-len(substr)+1; i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func TestDetectUploadedIconExtension(t *testing.T) {
	png := "\x89PNG\r\n\x1a\n"
	for _, tc := range []struct {
		name, payload, want string
	}{
		{"a.svg", `<svg xmlns="http://www.w3.org/2000/svg"/>`, ".svg"},
		{"a.svg", `<?xml version="1.0" encoding="ISO-8859-1"?><!-- x --><!DOCTYPE svg><svg/>`, ".svg"},
		{"a.svg", `<html><svg/></html>`, ""},
		{"a.svg", "not an image", ""},
		{"a.svg", png, ""},
		{"a.png", png, ".png"},
		{"a.png", `<svg/>`, ""},
		{"a.html", `<svg/>`, ""},
	} {
		got, ok := detectUploadedIconExtension([]byte(tc.payload), tc.name)
		if ok != (tc.want != "") || ok && got != tc.want {
			t.Errorf("%s %q = %q, %v", tc.name, tc.payload, got, ok)
		}
	}
}
