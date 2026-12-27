package sqlite

import (
	"context"
	"fmt"
	"os"
	"sync"
)

type TenantStoreManager struct {
	control         *ControlPlaneStore
	defaultTenantID int64
	defaultStore    *Store
	mu              sync.Mutex
	stores          map[int64]*Store
}

func NewTenantStoreManager(control *ControlPlaneStore, defaultTenant Tenant, defaultStore *Store) *TenantStoreManager {
	return &TenantStoreManager{
		control:         control,
		defaultTenantID: defaultTenant.ID,
		defaultStore:    defaultStore,
		stores:          make(map[int64]*Store),
	}
}

func (m *TenantStoreManager) StoreForTenant(ctx context.Context, tenantID int64) (*Store, error) {
	if tenantID <= 0 {
		return m.defaultStore, nil
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if tenantID == m.defaultTenantID {
		if m.defaultStore != nil {
			return m.defaultStore, nil
		}
		tenant, err := m.control.GetTenantByID(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		if !tenant.Active {
			return nil, fmt.Errorf("tenant %q is inactive", tenant.Slug)
		}
		store, err := m.control.OpenTenantDB(ctx, tenant)
		if err != nil {
			return nil, err
		}
		m.defaultStore = store
		return store, nil
	}

	if store, ok := m.stores[tenantID]; ok {
		return store, nil
	}

	tenant, err := m.control.GetTenantByID(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if !tenant.Active {
		return nil, fmt.Errorf("tenant %q is inactive", tenant.Slug)
	}

	store, err := m.control.OpenTenantDB(ctx, tenant)
	if err != nil {
		return nil, err
	}
	m.stores[tenantID] = store
	return store, nil
}

// OpenStoreCount returns how many tenant SQLite stores are currently open
// (default store plus lazily opened per-tenant stores).
func (m *TenantStoreManager) OpenStoreCount() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n := len(m.stores)
	if m.defaultStore != nil {
		n++
	}
	return n
}

func (m *TenantStoreManager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	var firstErr error
	for tenantID, store := range m.stores {
		if err := store.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		delete(m.stores, tenantID)
	}
	if m.defaultStore != nil {
		if err := m.defaultStore.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// CloseTenant closes the store of a tenant that is about to be purged. SQLite
// deletes the WAL by name when it closes, so a store closed after the purge
// could take the WAL of a new tenant with the same slug.
func (m *TenantStoreManager) CloseTenant(tenantID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if tenantID == m.defaultTenantID && m.defaultStore != nil {
		store := m.defaultStore
		m.defaultStore = nil
		return store.Close()
	}
	store, ok := m.stores[tenantID]
	if !ok {
		return nil
	}
	delete(m.stores, tenantID)
	return store.Close()
}

// The control plane remembers which database file each tenant has used, so that
// a lost file is not mistaken for a tenant that has never been opened.
func tenantDBSettingKey(tenantID int64) string { return fmt.Sprintf("tenant_db:%d", tenantID) }

// OpenTenantDB opens the database of a tenant. It creates the file only for a
// tenant that has never used it: replacing a lost database with an empty one
// would look like lost data and hide that a restore is needed.
func (s *ControlPlaneStore) OpenTenantDB(ctx context.Context, tenant Tenant) (*Store, error) {
	missing, err := s.TenantDBMissing(ctx, tenant)
	if err != nil {
		return nil, err
	}
	if missing {
		return nil, fmt.Errorf("database %s of tenant %q is missing or empty: restore it from a backup (docs/operations.md, \"Missing or damaged database\")", tenant.DBPath, tenant.Slug)
	}
	store, err := Open(ctx, tenant.DBPath)
	if err != nil {
		return nil, err
	}
	if _, err := s.db.ExecContext(ctx, `
INSERT INTO system_settings (key, value) VALUES (?, ?)
ON CONFLICT(key) DO UPDATE SET value = excluded.value
`, tenantDBSettingKey(tenant.ID), tenant.DBPath); err != nil {
		store.Close()
		return nil, fmt.Errorf("remember tenant database: %w", err)
	}
	return store, nil
}

// TenantDBMissing reports whether a tenant has used its database file before
// and the file is gone or empty.
func (s *ControlPlaneStore) TenantDBMissing(ctx context.Context, tenant Tenant) (bool, error) {
	if info, err := os.Stat(tenant.DBPath); !os.IsNotExist(err) && (err != nil || info.Size() > 0) {
		return false, nil
	}
	var used int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM system_settings WHERE key = ? AND value = ?`,
		tenantDBSettingKey(tenant.ID), tenant.DBPath).Scan(&used); err != nil {
		return false, fmt.Errorf("look up tenant database: %w", err)
	}
	return used > 0, nil
}
