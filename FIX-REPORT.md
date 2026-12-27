# Storage area — fix report

Base: 7d63213. Branch: one WIP commit reviewed, then split into topic commits
(feature work kept, tightened and finished).

## Findings

### crash.md 2 / silent.md 2 — a damaged tenant database started as an empty one
**Fixed** (cb88b55). `Store.Open` no longer renames the database and creates a
fresh one. Only the three history tables (`notification_events`,
`notification_retries`, `monitor_hourly_rollups`) are rebuilt: the database is
copied page by page, those tables are removed from the copy, the copy is
compacted into a new file, the damaged original is kept as
`<name>.corrupt-<time>` and the rebuild is logged as ERROR. Every other damage
is reported with the path and "restore it from a backup" (log and `/readyz`);
the file is not touched. The old silent `DROP TABLE` path in
`repairCorruptedHistoryTables` is gone. An emptied (0 byte) database file now
counts as lost when the control plane remembers it (TenantDBMissing), so it is
reported instead of recreated. Test: `TestDamagedHistoryTableIsRebuiltWithMonitorDataKept`,
`TestDamagedMonitorTableIsReportedAndNotReplaced`, `TestEmptiedTenantDatabaseIsNotReplaced`
(all seen failing with the fix temporarily reverted: 0 monitors / integrity
malformed / empty file replaced).

### crash.md 8 — missing or empty controlplane.db started a new installation
**Fixed** (89ac2bd). `OpenControlPlaneOf` refuses to create a control plane when
a non-empty `*.db` with a monitors table exists in the data directory; the
error names the tenant database and the fix. A pre-0.9 `goup.db` without a
schema version does not block. Used by app startup, `goup backup` and
`goup rekey-secrets`. Test: `TestMissingControlPlaneNextToTenantDatabasesIsRefused`,
`TestNewInstallationGetsAControlPlane`.

### crash.md 6 — one damaged tenant aborted `goup backup`
**Fixed** (cb42b39). Each tenant is tried; the error at the end names every
tenant that could not be saved, everything else is in the backup. An empty
file is reported like a missing one. Test:
`TestBackupAllContinuesPastDamagedTenant`.

### crash.md 5 — /healthz waited for a database
**Fixed** (86ee45a). `/healthz` only says the process answers; `/readyz` covers
the databases. Test: `TestHandleHealthzDoesNotUseTheDatabase` (503 before).

### crash.md 7 — a short write lock at startup made GoUp exit
**Fixed** (9c120cc). Opening the control plane and the primary tenant database
retries for up to a minute while another process holds the lock; other errors
(too new, damaged) stay fatal, so `TestTooNewDefaultTenantDatabaseStopsStartup`
still holds.

### crash.md 3 / silent.md 3 / alerts.md 3 — full disk and failed result saves stayed invisible
**Partly fixed** (e8e069f); sending the alert despite a save error is the
dispatch side. Repeated failed `SaveMonitorResult` calls (3 in a row) are
reported by `Store.Healthcheck`, so `/readyz` answers 503 with the reason; a
successful save clears it. The data directory is rated every 5 minutes (log)
and on `/readyz` when it is almost full; Admin → System shows a warning banner.
Tests: `TestHealthcheckReportsFailedResultSaves` (real SQLITE_FULL via
`PRAGMA max_page_count`), `TestRateDiskSpace`, `TestAppReadyReportsFullDisk`.
Not done: an admin mail that avoids the full disk.

### silent.md 8 — one failing maintenance step stopped the rest
**Fixed** (e8e069f). Maintenance steps run independently, errors are joined,
and steps that delete the only source of an earlier step (raw results before
rollups, hourly rollups before daily ones) still wait for it. The last run per
database (time, failed steps, skipped compaction) is kept in memory and shown
in Admin → System instead of only in the log. Control-plane maintenance does
the same. Test: `TestMaintenanceRunsOtherStepsWhenOneFails`.

### time.md 4 — first hours of a new tenant counted twice
**Fixed** (b3408ca). The live path writes `2026-12-27 08:00:00 +0000 UTC`, the
backfill wrote `2026-12-27 08:00:00`, so `ON CONFLICT` never matched and
readers added both rows. The backfill now writes the live format. One repair
per database (`rollup_bucket_format_v1_completed_at`): an exact duplicate is
deleted; rows that cover different, non-overlapping parts of the same hour or
day are merged with all counters and the range added (the production
"complementary" rows are therefore kept, never dropped blindly); rows whose
overlap is unclear stay untouched. Readers use a text bucket bound so old
short-format rows at the boundary are still included. Tests:
`TestRollupBackfillDoesNotDuplicateLiveRollups` (2 rows/120 checks before),
`TestRollupBucketFormatRepairKeepsComplementaryRows`,
`TestRollupReadersIncludeBucketsWithoutSuffix`. Also made the latency-min
repair seek the results index instead of reading a monitor's whole history.

### endoflife.md minor — the store of a purged tenant stayed open
**Fixed** (fef956f). Purging deactivates the tenant, closes its store (the
primary tenant included) and then deletes the data. Test:
`TestCloseTenantClosesTheCachedStore`. Deactivation alone still keeps the
store (needed for reactivation); that belongs to the node/tenant work.

### Wrong or out-of-area claims
- crash.md 1 / alerts.md 1, 2, 5–7, 8: dispatcher/notifier work, not storage.
- crash.md 4 (process-wide dispatch lock), silent.md 1 (SMTP deadlines),
  silent.md 5 (future timestamps), time.md 7 (SLA report), time.md 8, ui.md:
  other areas.
- The time.md 4 format claim was checked against the real driver and is
  correct (live rows carry the ` +0000 UTC` suffix).

## Behaviour changes users notice
- Damaged history tables: ERROR in the log, `<name>.corrupt-<time>` file,
  events/retries of that table lost, hourly rollups refilled from raw results.
- A damaged or emptied primary tenant database, or a damaged control plane,
  stops the start; any other damaged tenant is reported by `/readyz` and the
  rest keeps running.
- Missing/empty `controlplane.db` next to tenant databases stops the start.
- `/healthz` no longer checks the database (use `/readyz` for that).
- `/readyz` 503 when less than min(200 MiB, 2 % of the volume) is free or when
  three result saves in a row failed.
- Rollup values of hours/days before the first maintenance are corrected on
  upgrade (higher counts and lower uptime than before were wrong).
- `goup backup` names all failed tenants and still saves the others.
- Admin → System shows the last maintenance (including failures) and disk
  warnings. New German and English texts.

## Migrations
No schema change. One data repair setting
(`rollup_bucket_format_v1_completed_at`); the rebuild of a damaged history
table recreates those tables through the normal schema initialisation.

## Files touched outside the storage area
`internal/httpserver/{routes.go,readyz_test.go,admin_system_*.go,admin_tenants.go}`,
`web/templates/admin_system.tmpl`, `web/i18n/{de,en}.json`, `cmd/goup/main.go`,
`internal/app/*`, `internal/store/sqlite/monitor_store_results.go`,
`control_plane_tenants.go`, `remote_node_store_events.go`,
`maintenance_store_rollups.go`, `monitor_store_*_rollups.go`.
`routes.go` and `admin_tenants.go` are a few lines each (named here).

## Not tested / limited
- A real full disk: simulated with `PRAGMA max_page_count` (SQLITE_FULL).
- Real bad sectors/truncation: simulated by overwriting table and index root
  pages on real SQLite files.
- The repair against a copy of the production database: only synthetic
  duplicate/complementary/overlapping rows.
- Docker HEALTHCHECK behaviour with the new `/healthz`, Windows (hardlink and
  open-file semantics), and a multi-process race on the same data directory.
- Did not run the app end to end on a corrupted primary database; covered at
  store/app test level.

## Test results (as run)
- `go build ./...`, both binaries: ok.
- `go vet ./...`: clean.
- `gofmt -l` on all changed Go files: clean.
- `go test -race ./internal/store/sqlite/ ./internal/app/`: ok (61.9 s / 7.2 s).
- `go test ./internal/httpserver/`: ok (16.8 s).
- `go test ./...` (TMPDIR=/private/tmp, GOMAXPROCS=3, -p 2): all packages ok.
- Every fix's test was run with the fix temporarily reverted and failed.
