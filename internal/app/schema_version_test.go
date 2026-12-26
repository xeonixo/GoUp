package app

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	store "goup/internal/store/sqlite"
)

// setupTooNewTenant prepares a data directory with the tenants "default" and
// "acme" and marks the database of one of them as written by a newer GoUp.
func setupTooNewTenant(t *testing.T, slug string) (dbPath string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("GOUP_DATA_DIR", dir)
	t.Setenv("GOUP_CONTROL_DB_PATH", "")
	t.Setenv("GOUP_SESSION_KEY", "test-session-key-0123456789abcdef")
	t.Setenv("GOUP_SSO_SECRET_KEY", "test-secret-key-0123456789abcdefg")
	t.Setenv("GOUP_CONTROL_PLANE_ADMIN_KEY", "test-admin-key-0123456789abcdefgh")

	cp, err := store.OpenControlPlane(t.Context(), filepath.Join(dir, "controlplane.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()
	for _, name := range []string{"default", "acme"} {
		if _, err := cp.CreateTenant(t.Context(), name, name, filepath.Join(dir, name+".db")); err != nil {
			t.Fatal(err)
		}
	}
	dbPath = filepath.Join(dir, slug+".db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`PRAGMA user_version = 99`); err != nil {
		t.Fatal(err)
	}
	return dbPath
}

func TestTooNewTenantDatabaseIsReportedAndOthersKeepRunning(t *testing.T) {
	dbPath := setupTooNewTenant(t, "acme")
	a, err := New(t.Context())
	if err != nil {
		t.Fatalf("one tenant must not stop the others: %v", err)
	}
	defer a.Close()

	a.reconcileRunners(t.Context())
	if len(a.runners) != 1 {
		t.Fatalf("runners = %d, want only the default tenant", len(a.runners))
	}
	reasons := a.Ready(t.Context())
	if len(reasons) != 1 || !strings.Contains(reasons[0], "tenant_store:acme") || !strings.Contains(reasons[0], dbPath) {
		t.Fatalf("ready reasons = %v, want the acme database", reasons)
	}
}

func TestTooNewDefaultTenantDatabaseStopsStartup(t *testing.T) {
	dbPath := setupTooNewTenant(t, "default")
	a, err := New(t.Context())
	if err == nil {
		a.Close()
		t.Fatal("started with a too new default tenant database")
	}
	if !strings.Contains(err.Error(), dbPath) {
		t.Fatalf("error %q does not name the database", err)
	}
}
