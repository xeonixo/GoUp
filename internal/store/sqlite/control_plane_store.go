package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
)

type ControlPlaneStore struct {
	db                 *sql.DB
	secretKey          []byte
	secretFallbackKeys [][]byte
	lastMaintenance    atomic.Pointer[MaintenanceRun]
}

func OpenControlPlane(ctx context.Context, path string) (*ControlPlaneStore, error) {
	if err := prepareUpgrade(ctx, path, controlPlaneSchemaVersion); err != nil {
		return nil, err
	}
	defer SecureDBFiles(path)
	db, err := openDB(path)
	if err != nil {
		return nil, describeDamage(path, fmt.Errorf("open control plane: %w", err))
	}
	store := &ControlPlaneStore{db: db}
	if err := store.initSchema(ctx); err != nil {
		db.Close()
		return nil, describeDamage(path, err)
	}
	return store, nil
}

// OpenControlPlaneOf opens the control plane of an installation. It refuses to
// create a new one next to existing tenant databases: GoUp would start without
// tenants, monitor nothing and look healthy.
func OpenControlPlaneOf(ctx context.Context, dataDir, path string) (*ControlPlaneStore, error) {
	info, err := os.Stat(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("stat control plane: %w", err)
	}
	if err != nil || info.Size() == 0 {
		tenantDB, err := findTenantDatabase(ctx, dataDir, path)
		if err != nil {
			return nil, err
		}
		if tenantDB != "" {
			return nil, fmt.Errorf("control plane %s is missing or empty, but the tenant database %s exists: restore the control plane from a backup or correct GOUP_CONTROL_DB_PATH (docs/operations.md, \"Missing or damaged database\")", path, tenantDB)
		}
	}
	return OpenControlPlane(ctx, path)
}

// findTenantDatabase returns a tenant database in dataDir that was used with a
// control plane, or "".
func findTenantDatabase(ctx context.Context, dataDir, controlPath string) (string, error) {
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return "", fmt.Errorf("look for tenant databases: %w", err)
	}
	for _, entry := range entries {
		path := filepath.Join(dataDir, entry.Name())
		if entry.IsDir() || filepath.Ext(path) != ".db" || path == filepath.Clean(controlPath) {
			continue
		}
		if info, err := os.Stat(path); err != nil || info.Size() == 0 {
			continue
		}
		db, err := openReadOnly(path)
		if err != nil {
			return "", fmt.Errorf("open %s: %w", path, err)
		}
		var monitors, version int
		err = db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM sqlite_master WHERE name = 'monitors'), (SELECT user_version FROM pragma_user_version)`).Scan(&monitors, &version)
		db.Close()
		if isDamagedDatabaseError(err) {
			return path, nil
		}
		if err != nil {
			return "", fmt.Errorf("read %s: %w", path, err)
		}
		if monitors == 0 {
			continue
		}
		// Before the first release GoUp had only goup.db. Such a file is taken
		// over by creating the tenant "default". Every versioned database (0.9 and
		// newer) and every other name was created through a control plane.
		if version == 0 && entry.Name() == "goup.db" {
			upgradeLogger.Warn("found a database without a control plane: create the tenant \"default\" to use it, or stop GoUp and restore controlplane.db if this is not a first installation", "database", path)
			continue
		}
		return path, nil
	}
	return "", nil
}

func (s *ControlPlaneStore) Close() error {
	return s.db.Close()
}

func (s *ControlPlaneStore) Healthcheck(ctx context.Context) error {
	return s.db.PingContext(ctx)
}
