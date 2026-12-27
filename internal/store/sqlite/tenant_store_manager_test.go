package sqlite

import (
	"context"
	"path/filepath"
	"testing"
)

func TestCloseTenantClosesTheCachedStore(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cp, err := OpenControlPlane(ctx, filepath.Join(dir, "controlplane.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()
	tenant, err := cp.CreateTenant(ctx, "acme", "Acme", filepath.Join(dir, "acme.db"))
	if err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name      string
		defaultAs Tenant
		prepare   func(t *testing.T, m *TenantStoreManager) (*Store, error)
	}{
		{
			name:      "primary tenant",
			defaultAs: tenant,
			prepare: func(t *testing.T, m *TenantStoreManager) (*Store, error) {
				return cp.OpenTenantDB(ctx, tenant)
			},
		},
		{
			name: "other tenant",
			prepare: func(t *testing.T, m *TenantStoreManager) (*Store, error) {
				return m.StoreForTenant(ctx, tenant.ID)
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var manager *TenantStoreManager
			var store *Store
			if tt.defaultAs.ID > 0 {
				store, err = tt.prepare(t, nil)
				if err != nil {
					t.Fatal(err)
				}
				manager = NewTenantStoreManager(cp, tt.defaultAs, store)
			} else {
				manager = NewTenantStoreManager(cp, Tenant{}, nil)
				store, err = tt.prepare(t, manager)
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := manager.CloseTenant(tenant.ID); err != nil {
				t.Fatalf("close: %v", err)
			}
			if err := store.Healthcheck(ctx); err == nil {
				t.Error("the store is still open, so its files cannot be removed")
			}
			if got := manager.OpenStoreCount(); got != 0 {
				t.Fatalf("open stores = %d, want 0", got)
			}
			// A still existing tenant gets a new store when it is needed again.
			if _, err := manager.StoreForTenant(ctx, tenant.ID); err != nil {
				t.Fatalf("reopen: %v", err)
			}
			if err := manager.Close(); err != nil {
				t.Fatalf("close manager: %v", err)
			}
		})
	}
}
