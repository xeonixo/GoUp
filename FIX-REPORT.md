# Fix report - area dispatch (clone `fix/dispatch`, base 7d63213)

Scope: `internal/monitor/dispatch*.go`, `runner.go`, `maintenance.go`, the
dispatcher part of `internal/httpserver/api_v1.go` (`runMonitorCheckNow`), the
heartbeat path, the retry store, `internal/store/sqlite/monitor_latest_columns.go`,
plus the remote-report path the area owns.

## Findings

### alerts.md

1. **A hanging SMTP server stops all monitoring for the tenant** - not my area
   (notify). Not touched.
2. **"Check now" swallows the alert** - FIXED, `63de4e0`. `runMonitorCheckNow`
   now dispatches the manual result through the tenant dispatcher
   (`heartbeatDispatcher`) instead of saving result + state itself, so the
   transition, incident, mute, maintenance and reminders all apply. Without a
   tenant context or when the notifier set cannot be built, the previous direct
   save is kept (a manual check must still show its result). Test:
   `TestCheckNowAnnouncesTheOutage` (`internal/httpserver`), seen failing (0
   notifications) without the fix.
3. **Remote node dying while the server is down is never reported** - nodes
   area (`internal/app/remote_nodes.go` first-sweep seeding). Not changed; only
   related piece in my files: `7b25e40` (see time.md 2).
4. **Two Matrix users, one broken** - notify area. Not touched.
5. **Outages never announced are treated as known** - FIXED, `347184f`.
   New per-monitor `monitors.announced_status`: every transition is compared
   with the status the routes last learned about. Covers (a) unconfirmed failure
   before a mute/window (the catch-up marker now holds the announced status, not
   the raw previous result), (b) first check ever down (announced with previous
   "unknown"), (c) lowered "alert after N" (the pending streak is announced),
   (d) reminders after a recovery hidden by a window (the reminder timestamp is
   only cleared by an announced non-down status), (e) recovery after an announced
   "unknown". Successful deliveries, queued quiet-hours alerts and skipped routes
   all record the announced status; a change no route wants is adopted silently
   without starting a reminder series. Seed on upgrade = current status.
   Tests: `TestMuteCatchUpAnnouncesUnconfirmedFailure`,
   `TestFirstCheckEverDownIsAnnounced`, `TestLoweredConfirmAfterAnnouncesPendingFailure`,
   `TestRemindersResumeAfterRecoveryInsideMaintenanceWindow`,
   `TestRecoveryAfterAnnouncedUnknownIsSent`,
   `TestAnnouncedStatusSeededOnUpgrade`; all seen failing against the old logic.
   `TestBuildConfirmedTransition` was rewritten: its table conflated "last raw
   result" with "announced", and the "recovery from unannounced failure is
   silent" case only made sense with `announced=up`.
6. **Remote reminders never fire; catch-up arrives in multiples** - FIXED,
   `53c853f`. The report path now dispatches with the snapshot config (which has
   reminders, last alert and announced status) and reloads it after every
   accepted result, so a report with N buffered results announces once and the
   reminder series does not restart; `ListMonitorsByExecutor` also selects the
   reminder/announced columns. Tests:
   `TestRemoteNodeReportRemindsMonitorsWithReminders` (fails with 0 without the
   columns/snapshot config) and `TestRemoteNodeReportAnnouncesBufferedResultsOnce`
   (fails with 4 notifications without the reload).
7. **Mass outage on a rate-limited channel** - PARTLY FIXED, `aa8f6b3`. The
   `RetryAfter() time.Duration` contract is honoured: the failed delivery is
   queued at the requested time and a rate-limited retry is postponed without
   using up an attempt (`RescheduleNotificationRetry`, new store method). NOT
   DONE: bundling several monitors into one message. That is a product decision
   (message format in five notifiers); the conservative option (one message per
   monitor, correct schedule) is in place.
8. **Restart while an alert is being sent loses it** - FIXED twice over,
   `aa8f6b3` (state and notification tail after the save run on
   `context.WithoutCancel` with a 30 s deadline) and `347184f` (a later result
   still sees the unannounced change, so it announces it). Test:
   `TestDispatchTailSurvivesShutdown` (fake store fails enqueues on a canceled
   context), seen failing without the detached context.
   Minor: a queued down alert was still sent after a mute - FIXED, `aa8f6b3`
   (all queued transitions respect mute and maintenance), plus `6ae7267`: a
   queued alert dropped by a mute/window was never delivered, so the drop arms
   the catch-up marker with the status before it. Tests:
   `TestMutedMonitorDropsQueuedAlert` (both the drop and the marker).

### silent.md

1. **Hanging SMTP** - notify. Not touched.
5. **One result with a future timestamp freezes a monitor** - FIXED,
   `120b17e`. A stored `last_checked_at` more than 10 minutes ahead of now no
   longer blocks the freshness gate or the latest-column update. Test:
   `TestFutureLastResultDoesNotFreezeTheMonitor`, seen failing.
8. **One failing maintenance step stops all later cleanup** - storage area. Not
   touched.
Also not touched: damaged DB handling, SQLITE_FULL alerting, channel warning,
web push accounting (storage / notify).

### time.md

1. **Clock step back stops monitoring** - FIXED, `6b7b87d` (local runner: a
   `nextDue` further ahead than one interval is re-derived) and `120b17e`
   (freshness, see silent.md 5). Tests: `TestRunnerResumesAfterClockStepBack`,
   `TestFutureLastResultDoesNotFreezeTheMonitor`, both seen failing.
   NOT DONE: the same scheduling in `internal/remotenode/agent_schedule.go`
   (nodes area; the server-side gate is fixed, so an agent with a backward
   clock steps at most one interval - there it can be much longer).
2. **Remote node with a forward clock stays up after it dies** - FIXED,
   `7b25e40`. `dispatchRemoteNodeUnknownResults` gives the unknown marker a
   timestamp after the stored (possibly future) result, so the freshness gate
   accepts it. Test: `TestUnknownMarkerBeatsFutureResultOfForwardClock`, seen
   failing (status stayed `up`).
3. **Maintenance judged by arrival time** - FIXED, `bdf0ff1`. `inMaintenance`
   is evaluated at `result.CheckedAt`; mute and reminders keep the current time.
   Test: `TestMaintenanceIsJudgedAtTheCheckTime`, seen failing.
5. **Quiet hours: an outage at night is never announced** - FIXED, `aa8f6b3`.
   A route that blocks only because of quiet hours queues the transition for the
   end of the window (`notification_retries`, `RetryAfter`-style reschedule) and
   records a suppressed event; a recovery supersedes the queued down alert and
   is itself queued, so exactly one message describes the night. Tests:
   `TestQuietHoursAlertIsQueuedForTheirEnd`, `TestQuietHoursRecoveryIsQueued`,
   both seen failing. NOTE: the quiet hours the UI offers live in the per-webhook
   route config and are applied inside `internal/notify/webhook` (notify area,
   label "Quiet hours (suppress)"); that path still suppresses. The dispatcher
   fix covers the kind-level routes (email/Matrix/Web Push), which is the case
   the finding proved.
6. **Recurring windows end early/late around clock changes** - FIXED,
   `ddd0bd1`. The occurrence end keeps the local wall-clock time and calendar
   day offset of the first occurrence. Tests:
   `TestMaintenanceWindowKeepsWallClockEndAcrossDST`,
   `TestMaintenanceFullDayCoversTheWholeDSTDay`,
   `TestMaintenanceWindowDoesNotOverrunOnSpringDST`, all seen failing.

### ui.md (below the cut, touches my area)

- **A new monitor with a daily interval waits up to 24 h for its first check** -
  FIXED, `6b7b87d` (a never-checked monitor is due immediately). Test:
  `TestRunnerChecksNeverCheckedMonitorImmediately`, seen failing.

### Other reports

crash.md 3/4/5/7/8 are storage/http, endoflife.md is nodes/server, input.md and
the rest of ui.md are server/ui - none touched.

## Behaviour changes users will notice

- A monitor that was never healthy is announced when its first result is a
  failure (previously silent). Existing installations are seeded with the
  current status, so the upgrade itself announces nothing.
- A result is compared with what the notification channels were actually told:
  outages hidden by a mute, a window, a confirmation threshold or a route
  filter are announced once they are visible again; recoveries of announced
  outages are always announced (if recovery notices are on).
- Manual "Check now" can now send an alert, open an incident and start
  reminders; it respects maintenance windows.
- Maintenance windows are judged by the check time, so buffered remote results
  no longer alert for downtime inside a window (and no longer hide downtime
  after it).
- Quiet-hours-blocked alerts (kind routes) are delivered at the end of the
  window instead of being dropped.
- Queued alerts are dropped for muted monitors and monitors in maintenance; a
  summary follows after the mute/window.
- A channel that answers 429 with `Retry-After` gets retried when it asks
  instead of after 5 minutes; a rate-limited retry does not use up an attempt.
- Recurring maintenance windows keep their local end time across DST changes.
- A monitor with a wrong-clock result no longer freezes; new monitors are
  checked immediately; a backward clock step costs at most one interval.

## Migrations

One new tenant column: `monitors.announced_status TEXT NOT NULL DEFAULT ''`
(inline `ensureColumn` in `store_migrations.go`, also in the CREATE TABLE). On
an existing database it is seeded once with `last_status`, so no re-announce
after the upgrade. Downgrade: an older binary ignores the column.

## Files touched outside my area (small, named here)

- `internal/notify/route/route.go`: `SuppressedByQuietHours`, `QuietHoursEnd`
  (notify area, ~40 lines, needed to distinguish "quiet" from "no match").
- `internal/httpserver/remote_node_report_notify_test.go`,
  `internal/httpserver/monitor_check_now_test.go`: new tests in the nodes
  server files, no production code there changed beyond the report handler.
- `internal/app/remote_nodes.go`: 6 lines (unknown-marker timestamp).
- `internal/store/sqlite/monitor_store_scan.go`, `monitor_store_snapshots.go`,
  `store_migrations.go`, `store_schema.go`, `notification_store.go`,
  `maintenance_windows_store_state.go`: column, scan, seed, two store methods
  (storage/nodes area, all additive).

## What I could not test

- The rate-limit contract end to end: there is no notifier returning
  `RetryAfter()` in this clone yet (notify agent); tested with a stub error.
- Quiet hours through the webhook notifier's own filter (notify area).
- Duplicate queued quiet-hours alerts: if a monitor flaps during quiet hours,
  several retries for the same final status can be queued; each is
  individually correct, and stale ones are dropped, but duplicates are
  possible. Bundling would fix it (see alerts 7).
- A real shutdown during a slow send (tested with a canceled context and a
  store that fails on a dead context, not with SIGTERM).
- No browser run (no user-visible UI change besides behaviour).

## Final gates (as they really ran)

- `gofmt -l` on all changed files: clean (pre-existing unformatted files not
  touched).
- `go vet ./...`: clean.
- `TMPDIR=/private/tmp GOMAXPROCS=3 go test -p 2 ./... -count=1`: all packages
  pass.
- `-race`: `internal/monitor`, `internal/app`, `internal/notify` pass;
  `internal/httpserver` was run without `-race` as RULES says.
