package httpserver

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"goup/web"
)

// Every page title in the source must be translatable or the same in all languages.
func TestPageTitlesAreMapped(t *testing.T) {
	catalog, err := loadTranslationCatalog(web.FS, "i18n")
	if err != nil {
		t.Fatal(err)
	}
	neutral := map[string]bool{"": true, "GoUp": true, "Dashboard": true, "Login": true, "Provider": true, "Remote Nodes": true, "System": true, "Tenant": true}
	literal := regexp.MustCompile(`Title(?:: | = ).*?"([^"]* · [^"]*)"`)
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, path := range paths {
		source, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		for _, match := range literal.FindAllStringSubmatch(string(source), -1) {
			for _, part := range strings.Split(match[1], " · ") {
				found++
				key, ok := pageTitleKeys[part]
				if prefix, isPrefix := strings.CutSuffix(part, "%s"); isPrefix {
					key, ok = pageTitlePrefixKeys[prefix]
				}
				if !ok && !neutral[part] {
					t.Errorf("%s: page title %q has no translation", path, part)
				}
				if ok && catalog.translations["en"][key] == "" {
					t.Errorf("no translation %q", key)
				}
			}
		}
	}
	if found < 40 {
		t.Errorf("found only %d title parts, the scan is broken", found)
	}
	en := catalog.translations["en"]
	for title, want := range map[string]string{
		"Einstellungen · Profil · GoUp": "Settings · Profile · GoUp",
		"Benutzer für Acme · GoUp":      "Users of Acme · GoUp",
		"Neues Passwort · Acme":         "New password · Acme",
	} {
		if got := localizePageTitle(en, title); got != want {
			t.Errorf("%q = %q, want %q", title, got, want)
		}
	}
}
