package sqlite

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLostTenantDatabaseIsNotReplaced(t *testing.T) {
	ctx, dir := t.Context(), t.TempDir()
	cp, err := OpenControlPlane(ctx, filepath.Join(dir, "controlplane.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()
	path := filepath.Join(dir, "acme.db")
	tenant, err := cp.CreateTenant(ctx, "acme", "Acme", path)
	if err != nil {
		t.Fatal(err)
	}
	open := func() error {
		m := NewTenantStoreManager(cp, Tenant{}, nil)
		defer m.Close()
		_, err := m.StoreForTenant(ctx, tenant.ID)
		return err
	}
	if err := open(); err != nil {
		t.Fatalf("a new tenant gets its database: %v", err)
	}
	if err := os.Rename(path, path+".away"); err != nil {
		t.Fatal(err)
	}
	if err := open(); err == nil {
		t.Error("a lost database was replaced")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("a file was created: %v", err)
	}
	if missing, err := cp.TenantDBMissing(ctx, tenant); err != nil || !missing {
		t.Errorf("missing = %v %v", missing, err)
	}
	if err := os.Rename(path+".away", path); err != nil {
		t.Fatal(err)
	}
	if err := open(); err != nil {
		t.Errorf("after the restore: %v", err)
	}
}

func TestEmptiedTenantDatabaseIsNotReplaced(t *testing.T) {
	ctx, dir := t.Context(), t.TempDir()
	cp, err := OpenControlPlane(ctx, filepath.Join(dir, "controlplane.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()
	path := filepath.Join(dir, "acme.db")
	tenant, err := cp.CreateTenant(ctx, "acme", "Acme", path)
	if err != nil {
		t.Fatal(err)
	}
	open := func() error {
		m := NewTenantStoreManager(cp, Tenant{}, nil)
		defer m.Close()
		_, err := m.StoreForTenant(ctx, tenant.ID)
		return err
	}
	if err := open(); err != nil {
		t.Fatalf("a new tenant gets its database: %v", err)
	}
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	if err := open(); err == nil {
		t.Error("an emptied database was replaced by a new one")
	}
	if info, err := os.Stat(path); err != nil || info.Size() != 0 {
		t.Errorf("the emptied file must stay untouched: %v %v", info, err)
	}
	if missing, err := cp.TenantDBMissing(ctx, tenant); err != nil || !missing {
		t.Errorf("missing = %v %v", missing, err)
	}
}
