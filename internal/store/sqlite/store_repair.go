package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// historyTables can be rebuilt empty without losing monitors or settings.
// Hourly rollups are filled again from the raw results.
var historyTables = []string{"notification_events", "notification_retries", "monitor_hourly_rollups"}

// rebuildFailed holds databases whose rebuild failed in this process, so that
// the reconcile loop does not copy them again every time.
var rebuildFailed sync.Map

func isDamagedDatabaseError(err error) bool {
	return isMalformedSQLiteError(err) || (err != nil && strings.Contains(err.Error(), "file is not a database"))
}

// IsLockedError reports whether err means that another connection holds the
// write lock longer than the busy timeout.
func IsLockedError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "database is locked")
}

// describeDamage tells what to do if err means that the database is damaged.
// The file stays where it is: an empty replacement would look like lost data
// and hide that a restore is needed.
func describeDamage(path string, err error) error {
	if !isDamagedDatabaseError(err) {
		return err
	}
	return fmt.Errorf("database %s is damaged, restore it from a backup (docs/operations.md, \"Missing or damaged database\"): %w", path, err)
}

func damagedHistoryTables(ctx context.Context, db *sql.DB) ([]string, error) {
	var damaged []string
	for _, table := range historyTables {
		var exists int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&exists); err != nil {
			return nil, fmt.Errorf("look up %s: %w", table, err)
		}
		if exists == 0 {
			continue
		}
		// The second query reads the smallest index instead of the table.
		for _, query := range []string{`SELECT * FROM ` + table + ` NOT INDEXED LIMIT 1`, `SELECT 1 FROM ` + table + ` LIMIT 1`} {
			_, err := db.ExecContext(ctx, query)
			if isMalformedSQLiteError(err) {
				damaged = append(damaged, table)
				break
			}
			if err != nil {
				return nil, fmt.Errorf("check %s: %w", table, err)
			}
		}
	}
	return damaged, nil
}

// rebuildWithoutTables replaces the closed database at path by a rebuilt copy
// that lacks the given tables; initSchema creates them again. DROP TABLE cannot
// do this because it reads the damaged pages. The original is kept next to the
// new file, and it is not touched if anything else in it is damaged too.
func rebuildWithoutTables(ctx context.Context, path string, tables []string) error {
	if _, failed := rebuildFailed.Load(path); failed {
		return fmt.Errorf("not tried again before a restart: database disk image is malformed")
	}
	scratch, rebuilt := path+".repair-copy", path+".repair-new"
	removeScratch := func() {
		for _, file := range []string{scratch, scratch + "-wal", scratch + "-shm", rebuilt} {
			_ = os.Remove(file)
		}
	}
	removeScratch() // left over from a killed process
	defer removeScratch()

	db, err := openDB(path)
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := ensureCopySpace(ctx, db, path, 2); err != nil {
		return fmt.Errorf("the database disk image is malformed and there is no space to repair it: %w", err)
	}
	upgradeLogger.Warn("history tables are damaged, rebuilding the database without them", "database", path, "tables", strings.Join(tables, ", "))
	if err := copyWithoutTables(ctx, db, scratch, rebuilt, tables); err != nil {
		if ctx.Err() == nil {
			rebuildFailed.Store(path, true)
		}
		return err
	}
	if err := db.Close(); err != nil {
		return err
	}
	// SQLite removes the WAL with the last connection.
	if _, err := os.Stat(path + "-wal"); !os.IsNotExist(err) {
		return fmt.Errorf("database %s is in use by another process", path)
	}

	base := path + ".corrupt-" + time.Now().UTC().Format("20060102-150405")
	kept := base
	for i := 2; ; i++ {
		err := os.Link(path, kept)
		if err == nil {
			break
		}
		if !os.IsExist(err) || i > 10 {
			return fmt.Errorf("keep the damaged database: %w", err)
		}
		kept = fmt.Sprintf("%s-%d", base, i)
	}
	if err := os.Rename(rebuilt, path); err != nil {
		return fmt.Errorf("replace the damaged database: %w", err)
	}
	upgradeLogger.Error("damaged history tables were replaced by empty ones", "database", path, "tables", strings.Join(tables, ", "), "damaged_copy", kept)
	return nil
}

func copyWithoutTables(ctx context.Context, db *sql.DB, scratch, rebuilt string, tables []string) error {
	if err := copyDatabase(ctx, db, scratch); err != nil {
		return err
	}
	copied, err := openDB(scratch)
	if err != nil {
		return err
	}
	defer copied.Close()
	if _, err := copied.ExecContext(ctx, `PRAGMA writable_schema = ON`); err != nil {
		return err
	}
	for _, table := range tables {
		if _, err := copied.ExecContext(ctx, `DELETE FROM sqlite_master WHERE tbl_name = ?`, table); err != nil {
			return fmt.Errorf("remove %s: %w", table, err)
		}
		if table == "monitor_hourly_rollups" {
			// The next maintenance fills them again from the raw results.
			if _, err := copied.ExecContext(ctx, `DELETE FROM app_settings WHERE key = ?`, hourlyRollupBackfillSettingKey); err != nil {
				return fmt.Errorf("request rollup backfill: %w", err)
			}
		}
	}
	if _, err := copied.ExecContext(ctx, `PRAGMA writable_schema = RESET`); err != nil {
		return err
	}
	// Reads every remaining table, so this fails if more than the history is damaged.
	return BackupDatabase(ctx, copied, rebuilt)
}
