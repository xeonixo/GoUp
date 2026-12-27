package httpserver

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"goup/web"
)

// TestFlashMessagesAreMapped scans the package source for flash messages and fails for every one
// that localizeFlashMessage does not know. It sees literals in the calls, functions, variables and
// fields listed below; a message that reaches a redirect another way must be added here.
func TestFlashMessagesAreMapped(t *testing.T) {
	calls := map[string]bool{"QueryEscape": true, "redirectDashboardPath": true, "webhooksRedirect": true, "redirectWithSecretFlash": true, "fail": true}
	funcs := map[string]bool{"parseMonitorForm": true, "parseSMTPSettingsForm": true, "localUserSaveErrorMessage": true, "storeUploadedGroupIcon": true, "storeUploadedStatusLogo": true, "sendProfileEmailTest": true, "sendProfileMatrixTest": true, "persistSelectedDashboardIcon": true}
	names := map[string]bool{"notice": true, "msg": true, "message": true, "Notice": true, "Error": true}

	catalog, err := loadTranslationCatalog(web.FS, "i18n")
	if err != nil {
		t.Fatal(err)
	}
	mapped := map[string]string{}
	for key := range catalog.translations["en"] {
		if catalog.translations["de"][key] == "" {
			t.Errorf("no German translation for %q", key)
		}
		mapped[key] = "mapped"
	}
	for key := range catalog.translations["de"] {
		if catalog.translations["en"][key] == "" {
			t.Errorf("no English translation for %q", key)
		}
	}

	fset := token.NewFileSet()
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	check := func(node ast.Node) {
		ast.Inspect(node, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok && calleeName(call) == "settingsFlash" {
				return false // already translated
			}
			if _, ok := n.(*ast.CompositeLit); ok {
				return false // e.g. the header lines of a mail
			}
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			text, _ := strconv.Unquote(lit.Value)
			// Single words are form fields; ". Die gewählte …" is only the tail of a message.
			if !strings.Contains(text, " ") || strings.HasPrefix(text, ".") {
				return true
			}
			found++
			sample := strings.NewReplacer("%d", "12", "%s", "x", "%w", "x").Replace(text)
			if strings.HasSuffix(sample, " ") {
				sample += "details"
			}
			if got := localizeFlashMessage(mapped, sample); got != "mapped" {
				t.Errorf("%s: flash message %q has no translation mapping", fset.Position(lit.Pos()), text)
			}
			return true
		})
	}
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				if calls[calleeName(n)] {
					check(n)
				}
			case *ast.FuncDecl:
				if funcs[n.Name.Name] {
					ast.Inspect(n, func(inner ast.Node) bool {
						if ret, ok := inner.(*ast.ReturnStmt); ok {
							check(ret)
						}
						return true
					})
				}
			case *ast.AssignStmt:
				if id, ok := n.Lhs[0].(*ast.Ident); ok && names[id.Name] {
					check(n.Rhs[0])
				}
			case *ast.KeyValueExpr:
				if id, ok := n.Key.(*ast.Ident); ok && names[id.Name] {
					check(n.Value)
				}
			}
			return true
		})
	}
	if found < 100 {
		t.Fatalf("found only %d flash messages, the scan is broken", found)
	}
}

func calleeName(call *ast.CallExpr) string {
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return fun.Name
	case *ast.SelectorExpr:
		return fun.Sel.Name
	}
	return ""
}

func TestFlashMessagesKeepDynamicParts(t *testing.T) {
	catalog, err := loadTranslationCatalog(web.FS, "i18n")
	if err != nil {
		t.Fatal(err)
	}
	for message, want := range map[string]string{
		"SMTP-Test fehlgeschlagen: dial tcp: refused":        "SMTP test failed: dial tcp: refused",
		"Testversand fehlgeschlagen: status 500":             "Test notification failed: status 500",
		"Das neue Passwort muss mindestens 12 Zeichen haben": "The new password must be at least 12 characters",
		"Backup written to /data/backups/x":                  "Backup written to /data/backups/x",
		"Re-encrypted 3 secrets with the primary key":        "Re-encrypted 3 secrets with the primary key",
	} {
		if got := localizeFlashMessage(catalog.forLanguage("en"), message); got != want {
			t.Errorf("%q: got %q, want %q", message, got, want)
		}
	}
}
