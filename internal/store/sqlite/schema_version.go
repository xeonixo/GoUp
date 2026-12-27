package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// Schema versions, stored in PRAGMA user_version. Raise the matching one with
// every schema change that an older GoUp must not run on; databases written
// before versioning (GoUp 0.8 and older) have version 0.
const (
	controlPlaneSchemaVersion = 2
	tenantSchemaVersion       = 1
)

var (
	upgradeMu sync.Mutex
	// upgradeBackedUp holds the databases this process has already backed up, so
	// that a failing migration retried by the reconcile loop does not copy the
	// database again every time.
	upgradeBackedUp = map[string]bool{}

	upgrading     atomic.Bool
	upgradeLogger = slog.Default()
)

// SetUpgradeLogger sets where database upgrades are logged. Call it before
// opening a database.
func SetUpgradeLogger(logger *slog.Logger) { upgradeLogger = logger }

// Upgrading reports whether this process has started to upgrade a database. It
// stays true afterwards and is meant for the time until startup has finished.
func Upgrading() bool { return upgrading.Load() }

// prepareUpgrade must run before anything else opens the database at path. It
// refuses a database written by a newer GoUp without changing it, and backs up
// an existing database that is about to be migrated to the supported version.
func prepareUpgrade(ctx context.Context, path string, supported int) error {
	upgradeMu.Lock()
	defer upgradeMu.Unlock()

	info, err := os.Stat(path)
	if os.IsNotExist(err) || (err == nil && info.Size() == 0) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat database: %w", err)
	}

	db, err := openReadOnly(path)
	if err != nil {
		return fmt.Errorf("open database %s to read its schema version: %w", path, err)
	}
	defer db.Close()

	var version, backedUpFor, objects int
	err = db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version)
	if err == nil && version > supported {
		return fmt.Errorf("database %s has schema version %d, but this GoUp supports only version %d: start a newer GoUp or restore a backup made before the upgrade", path, version, supported)
	}
	if err == nil && version < supported {
		err = db.QueryRowContext(ctx, `SELECT (SELECT application_id FROM pragma_application_id), (SELECT COUNT(*) FROM sqlite_master)`).Scan(&backedUpFor, &objects)
	}
	if isMalformedSQLiteError(err) {
		// Nothing to back up; the caller reports the damage or sets the file aside.
		return nil
	}
	if err != nil {
		return fmt.Errorf("read schema version of database %s: %w", path, err)
	}
	if version == supported || objects == 0 {
		return nil
	}
	// Release the read-only handle: the backup opens the database normally.
	if err := db.Close(); err != nil {
		return fmt.Errorf("close database %s: %w", path, err)
	}

	retry := backedUpFor == supported
	if retry && upgradeBackedUp[path] {
		return nil
	}
	upgrading.Store(true)
	if err := backupBeforeUpgrade(ctx, path, version, supported, retry); err != nil {
		return fmt.Errorf("database %s was not upgraded from schema version %d to %d because its backup failed: %w", path, version, supported, err)
	}
	upgradeBackedUp[path] = true
	return nil
}

// backupBeforeUpgrade copies the database to the backups directory next to it.
// Afterwards it marks the database in PRAGMA application_id as backed up for
// the target version. A retry, meaning the marker is there but the migration
// never finished, overwrites a single second file: a crash loop then keeps the
// original backup and cannot fill the disk, and changes made in between by an
// older GoUp are still backed up. Restoring a backup also removes the marker.
func backupBeforeUpgrade(ctx context.Context, path string, version, target int, retry bool) error {
	db, err := openBackupSourceDB(path)
	if err != nil {
		return err
	}
	defer db.Close()
	size, err := ensureCopySpace(ctx, db, path)
	if err != nil {
		return err
	}

	prefix := filepath.Join(filepath.Dir(path), "backups", fmt.Sprintf("%s.pre-upgrade-v%d-", filepath.Base(path), version))
	dest := prefix + "retry.db"
	if !retry {
		dest = prefix + time.Now().UTC().Format("20060102-150405.000") + ".db"
		if _, err := os.Stat(dest); !os.IsNotExist(err) {
			return fmt.Errorf("backup destination already exists: %s", dest)
		}
	}
	// Only a complete backup gets its final name; a killed one is replaced here.
	partial := prefix + "partial.db"
	if err := os.Remove(partial); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove incomplete backup: %w", err)
	}
	start := time.Now()
	upgradeLogger.Info("backing up database before its upgrade, do not stop GoUp", "database", path, "size_mb", size>>20, "from_version", version, "to_version", target)
	if err := copyDatabase(ctx, db, partial); err != nil {
		return err
	}
	if err := os.Rename(partial, dest); err != nil {
		return fmt.Errorf("finish backup: %w", err)
	}
	if _, err := db.ExecContext(ctx, fmt.Sprintf(`PRAGMA application_id = %d`, target)); err != nil {
		return fmt.Errorf("mark database as backed up: %w", err)
	}
	upgradeLogger.Info("database backed up, upgrading it now", "database", path, "backup", dest, "duration", time.Since(start).Round(time.Millisecond))
	return nil
}

// ensureCopySpace returns the size of the database and fails when a copy next to
// it would not fit.
func ensureCopySpace(ctx context.Context, db *sql.DB, path string) (uint64, error) {
	var size uint64
	if err := db.QueryRowContext(ctx, `SELECT page_count * page_size FROM pragma_page_count, pragma_page_size`).Scan(&size); err != nil {
		return 0, fmt.Errorf("read database size: %w", err)
	}
	available, err := freeDiskSpace(filepath.Dir(path))
	if err != nil {
		return 0, fmt.Errorf("read free disk space: %w", err)
	}
	if required := size + compactionSpaceHeadroom; available < required {
		return 0, fmt.Errorf("%w: need %d MiB, have %d MiB in %s", ErrInsufficientDiskSpace, required>>20, available>>20, filepath.Dir(path))
	}
	return size, nil
}

// openReadOnly opens a database without the pragmas of sqliteDSN, which write.
func openReadOnly(path string) (*sql.DB, error) {
	values := url.Values{"mode": {"ro"}, "_pragma": {"busy_timeout(5000)"}}
	if info, err := os.Stat(path + "-wal"); err != nil || info.Size() == 0 {
		// Without WAL content the file is complete by itself. Immutable keeps
		// SQLite from creating -wal and -shm files next to it.
		values.Set("immutable", "1")
	}
	u := &url.URL{Scheme: "file", Path: filepath.Clean(path), RawQuery: values.Encode()}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

func setSchemaVersion(ctx context.Context, db *sql.DB, version int) error {
	if _, err := db.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, version)); err != nil {
		return fmt.Errorf("set schema version: %w", err)
	}
	return nil
}
