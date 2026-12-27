package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"modernc.org/sqlite"
)

// BackupDatabase writes a consistent online snapshot of db to destPath using
// SQLite's VACUUM INTO. Parent directories of destPath are created as needed.
// The destination file must not already exist.
func BackupDatabase(ctx context.Context, db *sql.DB, destPath string) error {
	if db == nil {
		return fmt.Errorf("backup database: db is nil")
	}
	return writeBackup(destPath, func(destPath string) error {
		if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, destPath); err != nil {
			return fmt.Errorf("vacuum into %s: %w", destPath, err)
		}
		return nil
	})
}

// copyDatabase writes a page-by-page copy of db to destPath. Unlike VACUUM INTO
// it does not rebuild tables and indexes, which is much faster for a large
// database, but the copy keeps the free pages.
func copyDatabase(ctx context.Context, db *sql.DB, destPath string) error {
	return writeBackup(destPath, func(destPath string) error {
		conn, err := db.Conn(ctx)
		if err != nil {
			return err
		}
		defer conn.Close()
		return conn.Raw(func(driverConn any) error {
			source, ok := driverConn.(interface {
				NewBackup(string) (*sqlite.Backup, error)
			})
			if !ok {
				return fmt.Errorf("sqlite driver has no backup support")
			}
			dest := url.URL{Scheme: "file", Path: filepath.Clean(destPath)}
			backup, err := source.NewBackup(dest.String())
			if err != nil {
				return fmt.Errorf("copy to %s: %w", destPath, err)
			}
			for more := true; more && err == nil; {
				if err = ctx.Err(); err == nil {
					more, err = backup.Step(4096)
				}
			}
			if finishErr := backup.Finish(); err == nil {
				err = finishErr
			}
			if err != nil {
				return fmt.Errorf("copy to %s: %w", destPath, err)
			}
			return nil
		})
	})
}

// writeBackup prepares destPath, lets write fill it, and makes the result durable.
func writeBackup(destPath string, write func(destPath string) error) error {
	destPath = strings.TrimSpace(destPath)
	if destPath == "" {
		return fmt.Errorf("backup database: destination path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o700); err != nil {
		return fmt.Errorf("create backup directory: %w", err)
	}
	// Created up front so that the copy is never readable by others; SQLite
	// accepts an existing empty file.
	dest, err := os.OpenFile(destPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if os.IsExist(err) {
		return fmt.Errorf("backup destination already exists: %s", destPath)
	} else if err != nil {
		return fmt.Errorf("create backup destination: %w", err)
	}
	defer dest.Close()
	if err := write(destPath); err != nil {
		_ = os.Remove(destPath)
		return err
	}
	if err := dest.Sync(); err != nil {
		_ = os.Remove(destPath)
		return fmt.Errorf("sync backup %s: %w", destPath, err)
	}
	return nil
}

// BackupAll writes online snapshots of the control-plane database and every
// tenant database into
// `{outputBaseDir}/{YYYYMMDD-HHMMSS}/`. When outputBaseDir is empty it defaults
// to `{dataDir}/backups`. Returns the created backup directory path. Tenants
// without a usable database file are named in an error once everything else is saved;
// the directory path is returned in that case too.
func BackupAll(ctx context.Context, dataDir, controlDBPath string, controlDB *sql.DB, tenants []Tenant, outputBaseDir string) (string, error) {
	dataDir = strings.TrimSpace(dataDir)
	if dataDir == "" {
		return "", fmt.Errorf("backup all: data dir is empty")
	}
	outputBaseDir = strings.TrimSpace(outputBaseDir)
	if outputBaseDir == "" {
		outputBaseDir = filepath.Join(dataDir, "backups")
	}
	stamp := time.Now().UTC().Format("20060102-150405")
	backupDir := filepath.Join(outputBaseDir, stamp)
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return "", fmt.Errorf("create backup dir: %w", err)
	}

	controlName := "controlplane.db"
	if base := filepath.Base(strings.TrimSpace(controlDBPath)); base != "" && base != "." {
		controlName = base
	}
	if err := BackupDatabase(ctx, controlDB, filepath.Join(backupDir, controlName)); err != nil {
		return "", fmt.Errorf("backup control plane: %w", err)
	}

	var failed []string
	usedNames := map[string]struct{}{controlName: {}}
	for _, tenant := range tenants {
		dbPath := strings.TrimSpace(tenant.DBPath)
		info, err := os.Stat(dbPath)
		if err != nil || info.IsDir() || info.Size() == 0 {
			failed = append(failed, tenant.Slug+" (no database file)")
			continue
		}
		name := backupTenantFileName(tenant, usedNames)
		usedNames[name] = struct{}{}

		if err := backupTenant(ctx, dbPath, filepath.Join(backupDir, name)); err != nil {
			failed = append(failed, fmt.Sprintf("%s (%v)", tenant.Slug, err))
		}
	}

	if len(failed) > 0 {
		return backupDir, fmt.Errorf("backup %s is incomplete, not saved: %s", backupDir, strings.Join(failed, "; "))
	}
	return backupDir, nil
}

func backupTenant(ctx context.Context, dbPath, destPath string) error {
	db, err := openDB(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	return BackupDatabase(ctx, db, destPath)
}

func backupTenantFileName(tenant Tenant, used map[string]struct{}) string {
	candidates := []string{}
	if base := filepath.Base(strings.TrimSpace(tenant.DBPath)); base != "" && base != "." {
		candidates = append(candidates, base)
	}
	slug := strings.TrimSpace(tenant.Slug)
	if slug != "" {
		candidates = append(candidates, slug+".db")
	}
	candidates = append(candidates, fmt.Sprintf("tenant-%d.db", tenant.ID))

	for _, name := range candidates {
		if _, exists := used[name]; !exists {
			return name
		}
	}
	return fmt.Sprintf("tenant-%d-%d.db", tenant.ID, time.Now().UnixNano())
}

// openDB opens a database with the settings all GoUp connections use.
func openDB(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", sqliteDSN(path))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open sqlite database %s: %w", path, err)
	}
	return db, nil
}

// DB returns the underlying *sql.DB for online backup tooling.
func (s *ControlPlaneStore) DB() *sql.DB {
	return s.db
}
