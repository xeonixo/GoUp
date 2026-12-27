package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMissingControlPlaneNextToTenantDatabasesIsRefused(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	controlPath := filepath.Join(dir, "controlplane.db")
	cp, err := OpenControlPlane(ctx, controlPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cp.CreateTenant(ctx, "acme", "Acme", filepath.Join(dir, "acme.db")); err != nil {
		t.Fatal(err)
	}
	if err := cp.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(controlPath); err != nil {
		t.Fatal(err)
	}

	for _, step := range []struct {
		name  string
		setup func() error
	}{
		{"missing", func() error { return nil }},
		{"empty", func() error { return os.WriteFile(controlPath, nil, 0o600) }},
	} {
		t.Run(step.name, func(t *testing.T) {
			if err := step.setup(); err != nil {
				t.Fatal(err)
			}
			store, err := OpenControlPlaneOf(ctx, dir, controlPath)
			if err == nil {
				store.Close()
				t.Fatal("started a new installation next to an existing tenant database")
			}
			if !strings.Contains(err.Error(), "acme.db") || !strings.Contains(err.Error(), "restore") {
				t.Fatalf("error does not name the tenant database and the fix: %v", err)
			}
			if _, statErr := os.Stat(controlPath); step.name == "missing" && !os.IsNotExist(statErr) {
				t.Fatalf("a new control plane was created: %v", statErr)
			}
		})
	}
}

func TestNewInstallationGetsAControlPlane(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	controlPath := filepath.Join(dir, "controlplane.db")
	store, err := OpenControlPlaneOf(ctx, dir, controlPath)
	if err != nil {
		t.Fatalf("a new installation must start: %v", err)
	}
	defer store.Close()
	tenants, err := store.GetAllTenants(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(tenants) != 0 {
		t.Fatalf("tenants = %d, want none", len(tenants))
	}
}
