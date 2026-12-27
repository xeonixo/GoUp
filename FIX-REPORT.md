# Fix Reports (integration of six areas)

# Area: dispatch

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

# Area: nodes

# FIX-REPORT — area "nodes" (internal/app/remote_nodes.go, internal/remotenode, remote_node_*.go, tenant store manager, control-plane auth/providers/memberships/users, stale-result warning)

Clone: `/private/tmp/claude-501/s/481393862667/scratchpad/fix/nodes`, base `7d63213`, branch `main` (no push).
The previous session left one WIP commit; I reviewed it, made it compile and covered it with tests. It was split into three topic commits. Protocol v1 (features, assignment hash, gzip, telemetry) is untouched.

## WIP review (was 25 files, one commit, did not compile: tests called changed signatures, one template used an undefined `replace` function)

| Topic | Commit | What it does | Test (seen failing without the fix) |
|---|---|---|---|
| SSO identities were tied to the provider key, not the issuer | `21f94e6` | `user_identities.issuer` (migration adopts the provider's current issuer, control-plane schema 1→2); lookups and uniqueness by issuer; removed users stay blocked across providers of the same issuer; deleting a provider bumps session versions and drops its secret when the issuer changes; `OIDCSessionAllowed` ends sessions of a provider that disappeared or changed issuer; provider forms explain it and require the new secret. | `control_plane_issuer_test.go` (3 tests), each mutation-checked (issuer in lookup, secret drop, session bump, cross-provider block) |
| Last tenant admin could leave | `d3bbc9d` | store-level guard (`ErrLastTenantAdmin`) in role change, local-user update and removal, so all callers are covered; flash text DE/EN. | `control_plane_last_admin_test.go`, mutation-checked |
| Removed/demoted member's API tokens kept working silently | `d3bbc9d` | `api_tokens.created_by_user_id` (additive column), `CountAPITokensCreatedBy` (also matches legacy name), warning with count and link on the users pages. Tokens still keep working - the warning is the point. | `control_plane_user_tokens_test.go`, `user_tokens_warning_test.go` |
| Saving a local user re-enabled a deleted "Local Login" | `d3bbc9d` | `EnsureLocalAuthProvider`: only creating a local user turns it on, with a notice. | `TestEnsureLocalAuthProvider`, mutation-checked |
| Password trimmed inconsistently | `71c33db` | reset/change keep the password as typed; current password compared as typed, then trimmed as a legacy fallback. | `TestPasswordIsUsedExactlyAsEntered`, mutation-checked |

## Remaining findings of my area

| Finding | State | Commit / why not |
|---|---|---|
| Dead node while GoUp was down (or a monitor moved to a never-connecting node) keeps monitors green | **fixed** | `85e35b8`: a server sweep (every minute, 3 min startup grace) reads all active tenants' stores and marks an enabled monitor unknown when its last result is older than max(5× interval, 5 min), then warns tenant admins once per episode. It uses neither runner nor dispatcher, skips already-unknown monitors, maintenance windows and mutes, and handles results stamped into the future by a node clock. Tests `TestStaleMonitorWatchMarksGreenMonitorsUnknown`, `TestStaleMonitorWatchMarksFutureDatedResultStale` (hysteresis mutation-checked). |
| New bootstrap key must disconnect existing node tokens at once | **fixed** | `904abde`: the rotation UPDATE also clears current and previous access-token fingerprint/ciphertext/expiry. The running agent gets 401, fails to bootstrap with the old key and exits. Notice + `remote-node/README.md` say the node needs the new key. `TestBootstrapKeyRotationRevokesAccessTokens` (mutation-checked). |
| Disabled tenant kept accepting node results and mailing | **fixed** | `5ed3ab1`: `StoreForTenant` checks `active` before returning a cached store (also the default store), so poll and report are refused immediately; the heartbeat watch also skips nodes of inactive tenants instead of logging errors every 30 s. `TestDeactivatedTenantRejectsNodeResults` (mutation-checked). |
| Remote monitors never sent reminders | **fixed** | `de40e36`: the report path hands the dispatcher the snapshot (which has `remind_every_minutes`/`last_alert_at`) instead of the executor list, and reloads it after each accepted result so buffered results of one outage produce one reminder. `TestRemoteNodeReportSendsDueReminder` (both mutations checked). |
| A node that goes offline while GoUp is down still produces no *node-level* alert, and a restart can emit `status_online` without a preceding `status_offline` | **not done** | Its monitors are now covered by the stale sweep; a correct node-level seed from the last persisted event plus grace period is a separate change I did not want to rush next to the stale detection. Report only. |
| Failed "remote node offline" admin alerts are neither recorded nor retried | **not done** | The retry queue and the 429 contract are dispatcher-owned; adding a second queue here would duplicate it. Report only. |
| `TenantStoreManager` never closes the store of a deactivated/purged tenant (file stays open until restart) | **not done** | Closing a store that request handlers and in-flight node reports share needs a lifecycle/refcount design; a naive close while `StoreForTenant` returns cached handles would break running requests. Report only. |
| With `GOUP_AUTH_MODE=oidc`, a deleted `oidc-primary` comes back at every start | **not a bug** | It is the documented env-driven provider (`EnsureDefaultOIDCProvider`); deleting it while the env still demands OIDC is contradictory config. Left as is. |
| API/import accept a monitor assigned to a deleted node | not my area | Already fixed by the server agent (`f4bdc1e` in their clone). |

## Migrations

- Control-plane schema 1 → 2: `user_identities` is rebuilt with an `issuer` column and `UNIQUE(tenant_id, provider_key, issuer, provider_subject)`; existing rows adopt the issuer of their provider row (`''` if none). Backup-before-upgrade path is the existing one.
- `api_tokens.created_by_user_id INTEGER NOT NULL DEFAULT 0` added in place (0 = predates the column, matched by creator name when unambiguous).

## Behaviour changes users notice

- Monitors whose results stopped turn **unknown** in the UI/incidents and tenant admins get one warning per episode.
- The last unblocked admin cannot demote or remove themselves; the UI shows the reason in DE/EN.
- Removing/demoting a member with valid API tokens shows how many still work, with a link to revoke them.
- Rotating a bootstrap key disconnects the running node (agent exits, needs the new key).
- A deactivated tenant's nodes get errors and spool; nothing is stored or mailed for it until reactivation.
- Saving a local user no longer resurrects a deleted local login; only creating one does.
- Passwords with leading/trailing spaces now work for reset/change.
- Changing a provider's issuer requires the new client secret and signs out everyone who used the old issuer.

## Files outside my area touched (small)

- `internal/httpserver/i18n_flash.go`, `internal/httpserver/rendering.go`, `internal/httpserver/settings_handlers.go`, `internal/httpserver/settings_status_page.go` — only the user-management warning/flash wiring (no other agent owns these).
- `internal/httpserver/remote_node_api_handlers_test.go` restored to its base formatting (the base file is not gofmt-clean); only my new test is appended.
- Docs: `docs/documentation.md` (remote-node flow steps 7–8), `remote-node/README.md` (rotation).

## Not tested / open

- No browser check of the new notices (templates were rendered by the httpserver template tests).
- Stale monitors are **not** surfaced in `/readyz` or the dashboard hero; that needs the storage/UI areas. The safety net is the unknown status plus the admin warning.
- The agent binary was not run against a rotated key end to end; the store behaviour and the agent's existing 401-exit path are covered by tests/README only.
- A large worker backlog can briefly mark a monitor unknown once; the next completed result recovers it.

## Final gate results (as run, at HEAD `85e35b8` working tree + this report)

- `go build ./...` OK, `go vet ./...` OK.
- `go test -race -count=1 ./internal/app/` ok 6.9s
- `go test -count=1 ./internal/store/sqlite/` ok 4.3s
- `go test -count=1 ./internal/httpserver/` ok 17.2s
- `go test -count=1 ./internal/remotenode/` ok 3.4s
- `go test -count=1 ./internal/monitor/` ok 4.8s
- `go test -count=1 ./web/` (no test files)
- `gofmt -l` on changed files: only `internal/httpserver/remote_node_api_handlers_test.go`, which is also unformatted at base `7d63213` (verified on the base copy). Other unformatted files in the repo (`internal/config/config.go`, ...) were not touched.
- No processes started, no browser session opened.
