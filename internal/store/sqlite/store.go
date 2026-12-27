package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"goup/internal/monitor"
	_ "modernc.org/sqlite"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Store struct {
	db *sql.DB

	maintenanceMu     sync.Mutex
	maintenanceCache  monitor.MaintenanceSet
	maintenanceLoaded time.Time

	dashboardRevision atomic.Uint64
	lastMaintenance   atomic.Pointer[MaintenanceRun]

	saveFailureMu sync.Mutex
	saveFailures  int
	lastSaveError string
}

// maxConsecutiveSaveFailures is how many failed result saves in a row /readyz
// reports. One failure can be a busy lock; several mean that results and with
// them alerts are lost, for example on a full disk.
const maxConsecutiveSaveFailures = 3

// noteResultSave tracks whether monitor results can be written.
func (s *Store) noteResultSave(err error) {
	s.saveFailureMu.Lock()
	defer s.saveFailureMu.Unlock()
	if err == nil {
		s.saveFailures, s.lastSaveError = 0, ""
		return
	}
	s.saveFailures++
	s.lastSaveError = err.Error()
}

func (s *Store) saveFailureReason() string {
	s.saveFailureMu.Lock()
	defer s.saveFailureMu.Unlock()
	if s.saveFailures < maxConsecutiveSaveFailures {
		return ""
	}
	return fmt.Sprintf("%d monitor results in a row could not be saved, checks and alerts are lost: %s", s.saveFailures, s.lastSaveError)
}

type DashboardStats struct {
	MonitorCount        int
	EnabledMonitorCount int
	OpenIncidentCount   int
}

// Open opens the database of a tenant and migrates it. A damaged database is
// reported and left as it is; only damaged history tables are rebuilt.
func Open(ctx context.Context, path string) (*Store, error) {
	if err := prepareUpgrade(ctx, path, tenantSchemaVersion); err != nil {
		return nil, err
	}
	defer SecureDBFiles(path)
	db, err := openTenantDB(ctx, path)
	if err != nil {
		return nil, err
	}
	store := &Store{db: db}
	if err := store.initSchema(ctx); err != nil {
		db.Close()
		return nil, describeDamage(path, err)
	}
	return store, nil
}

// openTenantDB connects to a tenant database and rebuilds it first if one of
// its history tables is damaged.
func openTenantDB(ctx context.Context, path string) (*sql.DB, error) {
	db, err := openDB(path)
	if err != nil {
		return nil, describeDamage(path, err)
	}
	damaged, err := damagedHistoryTables(ctx, db)
	if err != nil {
		db.Close()
		return nil, describeDamage(path, err)
	}
	if len(damaged) == 0 {
		return db, nil
	}
	if err := db.Close(); err != nil {
		return nil, describeDamage(path, err)
	}
	if err := rebuildWithoutTables(ctx, path, damaged); err != nil {
		return nil, describeDamage(path, fmt.Errorf("rebuild %s: %w", strings.Join(damaged, ", "), err))
	}
	return openDB(path)
}

func (s *Store) Close() error {
	return s.db.Close()
}

// Healthcheck checks that the database answers and that results can still be
// saved. A ping alone stays fine on a full or read-only disk.
func (s *Store) Healthcheck(ctx context.Context) error {
	if err := s.db.PingContext(ctx); err != nil {
		return err
	}
	if reason := s.saveFailureReason(); reason != "" {
		return errors.New(reason)
	}
	return nil
}

func (s *Store) DashboardStats(ctx context.Context) (DashboardStats, error) {
	stats := DashboardStats{}

	queries := []struct {
		dest  *int
		query string
	}{
		{&stats.MonitorCount, `SELECT COUNT(*) FROM monitors`},
		{&stats.EnabledMonitorCount, `SELECT COUNT(*) FROM monitors WHERE enabled = 1`},
		{&stats.OpenIncidentCount, `
SELECT COUNT(*)
FROM incidents i
JOIN monitors m ON m.id = i.monitor_id
WHERE i.resolved_at IS NULL
  AND m.enabled = 1
`},
	}

	for _, item := range queries {
		if err := s.db.QueryRowContext(ctx, item.query).Scan(item.dest); err != nil {
			return DashboardStats{}, err
		}
	}

	return stats, nil
}

func (s *Store) UpsertUser(ctx context.Context, subject, email, displayName string) error {
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `
INSERT INTO users (oidc_subject, email, display_name, role, created_at, updated_at, last_login_at)
VALUES (?, ?, ?, 'admin', ?, ?, ?)
ON CONFLICT(oidc_subject) DO UPDATE SET
    email = excluded.email,
    display_name = excluded.display_name,
    updated_at = excluded.updated_at,
    last_login_at = excluded.last_login_at
`, subject, email, displayName, now, now, now)
	return err
}

func sqliteDSN(path string) string {
	values := url.Values{}
	values.Add("_pragma", "foreign_keys(1)")
	values.Add("_pragma", "busy_timeout(5000)")
	values.Add("_pragma", "journal_mode(WAL)")
	values.Add("_pragma", "synchronous(FULL)")
	values.Add("_pragma", "wal_autocheckpoint(1000)")

	u := &url.URL{
		Scheme:   "file",
		Path:     filepath.Clean(path),
		RawQuery: values.Encode(),
	}
	return u.String()
}

// SecureDBFiles restricts a SQLite database and its sidecar files to the
// owner (0600). Errors are ignored: this is best-effort hardening.
func SecureDBFiles(path string) {
	path = strings.TrimSpace(path)
	if path == "" {
		return
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if _, err := os.Stat(path + suffix); err == nil {
			_ = os.Chmod(path+suffix, 0o600)
		}
	}
}

// HardenDataDir makes the data directory owner-only (0700) and every database
// file below it owner-read/write only (0600). Best-effort.
func HardenDataDir(root string) {
	root = strings.TrimSpace(root)
	if root == "" {
		return
	}
	_ = os.Chmod(root, 0o700)
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != root && strings.Count(strings.TrimPrefix(p, root), string(os.PathSeparator)) <= 2 {
				// Tenant directories contain databases and uploaded icons.
				_ = os.Chmod(p, 0o700)
			}
			return nil
		}
		name := d.Name()
		if strings.HasSuffix(name, ".db") || strings.HasSuffix(name, ".db-wal") || strings.HasSuffix(name, ".db-shm") || strings.Contains(name, ".db.corrupt-") {
			_ = os.Chmod(p, 0o600)
		}
		return nil
	})
}
