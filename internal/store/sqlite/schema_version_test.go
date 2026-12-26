package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// versionedStores runs the same checks against both kinds of database.
var versionedStores = []struct {
	name      string
	fixture   string
	supported int
	// probe reads data written by v0.8.0.
	probe, want string
	open        func(ctx context.Context, path string) (interface{ Close() error }, error)
}{
	{
		"control plane", "testdata/v0.8.0-controlplane.sql", controlPlaneSchemaVersion,
		`SELECT t.slug || '/' || u.email || '/' || n.name FROM tenants t, users u, remote_nodes n`, "acme/alice@example.com/edge",
		func(ctx context.Context, path string) (interface{ Close() error }, error) {
			return OpenControlPlane(ctx, path)
		},
	},
	{
		"tenant", "testdata/v0.8.0-tenant.sql", tenantSchemaVersion,
		`SELECT m.name || '/' || COUNT(*) FROM monitors m JOIN monitor_results r ON r.monitor_id = m.id`, "Website/3",
		func(ctx context.Context, path string) (interface{ Close() error }, error) { return Open(ctx, path) },
	},
}

// loadFixture creates a WAL database at path from a SQL dump.
func loadFixture(t *testing.T, path, fixture string) {
	t.Helper()
	dump, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	execRaw(t, path, string(dump))
}

func execRaw(t *testing.T, path, statements string) {
	t.Helper()
	db, err := openBackupSourceDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(statements); err != nil {
		t.Fatal(err)
	}
}

func queryRaw(t *testing.T, path, query string) string {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var got string
	if err := db.QueryRow(query).Scan(&got); err != nil {
		t.Fatalf("%s: %q: %v", path, query, err)
	}
	return got
}

func upgradeBackupFiles(t *testing.T, path string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(filepath.Dir(path), "backups", "*"))
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// dirContents maps every file next to the database to its bytes.
func dirContents(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	contents := map[string]string{}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		contents[entry.Name()] = string(data)
	}
	return contents
}

func TestUpgradeFromV080BacksUpOnceAndKeepsData(t *testing.T) {
	for _, tt := range versionedStores {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "app.db")
			loadFixture(t, path, tt.fixture)

			for range 2 {
				st, err := tt.open(t.Context(), path)
				if err != nil {
					t.Fatalf("open: %v", err)
				}
				if err := st.Close(); err != nil {
					t.Fatal(err)
				}
			}

			if got := queryRaw(t, path, tt.probe); got != tt.want {
				t.Fatalf("data after upgrade = %q, want %q", got, tt.want)
			}
			if got := queryRaw(t, path, `PRAGMA user_version`); got != fmt.Sprint(tt.supported) {
				t.Fatalf("user_version = %s, want %d", got, tt.supported)
			}
			backups := upgradeBackupFiles(t, path)
			if len(backups) != 1 || !strings.Contains(backups[0], "app.db.pre-upgrade-v0-") {
				t.Fatalf("backups = %v, want exactly one from v0", backups)
			}
			if got := queryRaw(t, backups[0], tt.probe); got != tt.want {
				t.Fatalf("backup data = %q, want %q", got, tt.want)
			}
			if got := queryRaw(t, backups[0], `PRAGMA user_version`); got != "0" {
				t.Fatalf("backup user_version = %s, want 0", got)
			}
			info, err := os.Stat(backups[0])
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("backup mode = %v, want 0600", info.Mode().Perm())
			}

			// Rolling back means restoring that file; a later upgrade needs its own backup.
			data, err := os.ReadFile(backups[0])
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			st, err := tt.open(t.Context(), path)
			if err != nil {
				t.Fatalf("open restored backup: %v", err)
			}
			st.Close()
			if backups := upgradeBackupFiles(t, path); len(backups) != 2 {
				t.Fatalf("backups after rollback and second upgrade = %v, want 2", backups)
			}
		})
	}
}

func TestNewDatabaseGetsVersionWithoutBackup(t *testing.T) {
	for _, tt := range versionedStores {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "app.db")
			st, err := tt.open(t.Context(), path)
			if err != nil {
				t.Fatal(err)
			}
			st.Close()
			if got := queryRaw(t, path, `PRAGMA user_version`); got != fmt.Sprint(tt.supported) {
				t.Fatalf("user_version = %s, want %d", got, tt.supported)
			}
			if backups := upgradeBackupFiles(t, path); len(backups) != 0 {
				t.Fatalf("unexpected backups: %v", backups)
			}
		})
	}
}

func TestNewerDatabaseIsRefusedUnchanged(t *testing.T) {
	for _, tt := range versionedStores {
		for _, journal := range []string{"WAL", "DELETE", "uncheckpointed WAL"} {
			t.Run(tt.name+"/"+journal, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "app.db")
				loadFixture(t, path, tt.fixture)
				switch journal {
				case "uncheckpointed WAL":
					// As left behind by a killed process: the version is only in the WAL.
					db, err := openBackupSourceDB(path)
					if err != nil {
						t.Fatal(err)
					}
					defer db.Close()
					if _, err := db.Exec(`PRAGMA user_version = 99`); err != nil {
						t.Fatal(err)
					}
					copied := filepath.Join(t.TempDir(), "app.db")
					for _, suffix := range []string{"", "-wal"} {
						data, err := os.ReadFile(path + suffix)
						if err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(copied+suffix, data, 0o600); err != nil {
							t.Fatal(err)
						}
					}
					path = copied
				default:
					execRaw(t, path, `PRAGMA user_version = 99; PRAGMA journal_mode = `+journal)
				}
				before := dirContents(t, filepath.Dir(path))

				st, err := tt.open(t.Context(), path)
				if err == nil {
					st.Close()
					t.Fatal("newer database was opened")
				}
				for _, want := range []string{path, "99", fmt.Sprintf("version %d", tt.supported), "newer GoUp"} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("error %q does not mention %q", err, want)
					}
				}

				after := dirContents(t, filepath.Dir(path))
				delete(after, "app.db-shm") // rebuilt by any reader of a WAL, holds no data
				if len(after) != len(before) {
					t.Errorf("files changed from %d to %d", len(before), len(after))
				}
				for name, data := range before {
					if after[name] != data {
						t.Errorf("%s changed", name)
					}
				}
			})
		}
	}
}

func TestFailedBackupPreventsMigration(t *testing.T) {
	for _, tt := range versionedStores {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "app.db")
			loadFixture(t, path, tt.fixture)
			// A file in place of the backup directory makes every backup fail.
			blocker := filepath.Join(filepath.Dir(path), "backups")
			if err := os.WriteFile(blocker, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			const schemaQuery = `SELECT group_concat(sql) FROM (SELECT sql FROM sqlite_master ORDER BY name)`
			before := queryRaw(t, path, schemaQuery)

			st, err := tt.open(t.Context(), path)
			if err == nil {
				st.Close()
				t.Fatal("database was opened without a backup")
			}
			if !strings.Contains(err.Error(), path) {
				t.Errorf("error %q does not name the database", err)
			}
			if got := queryRaw(t, path, `PRAGMA user_version`); got != "0" {
				t.Errorf("user_version = %s, want 0", got)
			}
			if queryRaw(t, path, schemaQuery) != before {
				t.Error("schema was migrated")
			}

			if err := os.Remove(blocker); err != nil {
				t.Fatal(err)
			}
			st, err = tt.open(t.Context(), path)
			if err != nil {
				t.Fatalf("open after fixing the backup directory: %v", err)
			}
			st.Close()
		})
	}
}

func TestFailingMigrationDoesNotPileUpBackups(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.db")
	loadFixture(t, path, "testdata/v0.8.0-tenant.sql")
	// A view under a table name the migration needs to index makes it fail each time.
	execRaw(t, path, `DROP TABLE monitor_state_events; CREATE VIEW monitor_state_events AS SELECT 1 AS checked_at, 1 AS id`)

	for i := range 6 {
		if i%2 == 0 {
			upgradeBackedUp = map[string]bool{} // process restart
		}
		if st, err := Open(t.Context(), path); err == nil {
			st.Close()
			t.Fatal("migration unexpectedly succeeded")
		}
		if got := queryRaw(t, path, `PRAGMA user_version`); got != "0" {
			t.Fatalf("user_version = %s after a failed migration, want 0", got)
		}
	}
	// The original from before the first attempt, and the state before the latest one.
	backups := upgradeBackupFiles(t, path)
	if len(backups) != 2 || !strings.HasSuffix(backups[1], "app.db.pre-upgrade-v0-retry.db") {
		t.Fatalf("backups = %v, want the first one and one retry", backups)
	}
}

func TestCanceledBackupLeavesNothingBehind(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.db")
	loadFixture(t, path, "testdata/v0.8.0-tenant.sql")
	db, err := openBackupSourceDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	dest := filepath.Join(t.TempDir(), "copy.db")
	if err := copyDatabase(ctx, db, dest); err == nil {
		t.Fatal("canceled copy succeeded")
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatalf("incomplete copy left behind: %v", err)
	}
}
