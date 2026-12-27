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

# Area: server

# FIX-REPORT — area server

Clone: `/private/tmp/claude-501/s/481393862667/scratchpad/fix/server`, base `7d63213`.
Eight topic commits, all with the RULES trailer. The previous session's WIP (IDN work on
`internal/monitor`) was reviewed, found sound and finished as `b3cd54d`.

## Findings of my scope

### 1. Umlaut / international domains accepted but always DOWN (input #2) — FIXED `b3cd54d`
- `internal/monitor/idn.go`: `asciiHost`, `asciiHostPort`, `asciiURL` convert a Unicode host with
  `idna` (underscores allowed, so `_dmarc.müller.de` works) at check time. Wired into HTTP(S),
  Prometheus, TCP, gRPC, SMTP, IMAP, ICMP, DNS (host and resolver), secure DNS (query name, SNI,
  endpoint) and UDP (incl. WireGuard tunnel probe). Stored targets stay as typed.
- Test `TestCheckersReachInternationalDomain` (local DNS + TLS server): verified failing by
  reverting the call sites — all checkers then reported "no addresses found" / "no such host".
- `TestASCIIHost` covers mappings, credentials, ports, IPv4/IPv6 literals and `_` names.
- docs/monitors.md: one bullet.

### 2. Renaming a group disconnects routes and maintenance windows (input #3, endoflife #5) — FIXED `27a083e`
- `RenameMonitorGroup` updates `maintenance_window_targets.group_name` and every endpoint's
  `config_json` route group in the same transaction; `DeleteMonitorGroup` removes both. A filter
  whose last target disappears gets `match_none: true` instead of silently matching everything.
  Group matching/dedup is now case-sensitive (`Web` ≠ `web`). Maintenance cache invalidated.
- Test `TestGroupRenameAndDeleteFollowTargets` (store): rename, old name, delete, unrelated group,
  monitor-ID filter untouched. Verified failing with the store hunk reverted (webhook, system
  route and window kept the old name).
- docs/monitors.md; i18n `settings.maintenance.no_targets` (de/en).

### 3. Webhook route form accepts invalid values silently (input #4, ui #3) — FIXED `28e2e56`
- Groups and monitors are ticked from a list (`settings_webhooks_form.go`), so names with commas
  and case variants work; unknown IDs/groups, contradictions with "All monitors", invalid IANA
  time zone, `29:00`, equal start/end, out-of-range timeout and invalid URL are refused with
  `400`, the field named and the form kept as typed. Stored but gone targets stay visible and can
  be unticked. Old broken configs are flagged in the list. `route.QuietHours.InvalidField`.
- Tests `TestWebhookFilterFormRejectsInvalidValues`, `TestWebhookFilterFormKeepsNamesAndUnknownEntries`,
  `TestStoredWebhookFormShowsBrokenFilter`. Verified failing by putting the old permissive parser
  back (302/303 redirect and the invalid configs were stored).
- docs/notifications.md; de/en texts; template/JS reworked.

### 4. JSONPath with a numeric object key never matches (input #7) — FIXED `c070b43`
- Numeric segments keep the raw text as map key; arrays still use the index.
- Test `TestEvalSimpleJSONPathNumericKeys`; verified failing without the hunk (`missing key ""`).

### 5. `GOUP_BASE_URL` with a path is accepted but cannot work (input #8) — FIXED `c4829eb`
- `Config.BaseURLPath()` plus an ERROR line at startup naming the path; docs/configuration.md
  documents "scheme, host and optional port only". Deliberately not a startup refusal: existing
  installations run this way and a refusal would stop their monitoring on update (conservative
  option, stated in the code comment).
- Test `TestBaseURLPath` (the helper is new, so the old code cannot even compile it); the startup
  log line itself was checked by reading `App.New`, not by starting a binary.

### 6. API/import accept a remote node that no longer exists (endoflife #8) — FIXED `b3a84f2`
- API `POST` and `PUT` answer `400` when `executor_kind=remote` names an unknown node or none at
  all; import falls back to `local` and says how many monitors it did that for.
- Test `TestAPIAndImportCheckRemoteNode`; verified failing with the PUT check removed (200 and a
  monitor on the missing node).
- docs/api.md.

### 7. SLA report omits incidents that began before the period (time #7, ui #8) — FIXED `221cf7b`
- `ListIncidentsOverlapping` returns incidents started in the period, still open, or resolved
  inside it. MTTR keeps the full duration (decision from the report). The existing test was
  changed to the new behaviour (it asserted the old one) and now seeds an open old incident, a
  crossing one and a settled one. Verified failing with the old query.
- `TestIncidentIndexesSeekInsteadOfScanning` updated: the OR query walks the `(started_at,id)`
  index in order (no table scan of a sort key, no temp b-tree); documented why.

### 8. Status page says "All systems operational" without checked services (ui #7) — FIXED `34fc236`
- Unknown and paused services no longer count as up; an open incident rules out OK;
  all-paused/never-checked → "No current checks", partly unknown → "Status partly unknown"
  (neutral `is-none`), all down still "Outage".
- Test `TestStatusPageOverallWithoutCheckedServices`; verified failing before the change (four
  cases returned `is-ok`).
- i18n de/en `status_page.overall.unknown`, `status_page.overall.no_checks`; docs/monitors.md.

## Not a bug / not done
- endoflife #6 (disabled status page still mails subscribers) is `internal/notify/statuspage`,
  owned by the notify agent — not touched here.
- Quiet-hours delivery semantics (suppressed alerts are dropped, not queued) were not changed;
  only the form validation/config display was in my findings.

## Behaviour changes users will notice
- IDN targets work as typed (previously DOWN with a misleading message).
- Group rename/delete follows maintenance windows and webhook/e-mail routes; a target-less filter
  sends nothing instead of everything, and is flagged on the settings page.
- Webhook save answers `400` with the form kept for invalid input (was: redirect + notice).
- API rejects remote monitors without a valid node; import runs them locally with a notice.
- SLA reports count incidents that overlap the period; MTTR uses the full duration.
- Status page banner distinguishes paused/unknown/open-incident from healthy.
- Base URL with a path now logs an error at startup (still starts).

## Migrations
None. No SQLite schema change; `match_none` is a new optional JSON field, ignored by older
configs and written only when a filter loses its last target.

## Files outside my area (kept small)
- `internal/notify/route/route.go` (notify): `MatchNone`, exact group dedup, `InvalidField`.
- `web/templates/settings_webhooks.tmpl`, `web/static/settings-webhooks.js`, `web/i18n/*`,
  `internal/httpserver/rendering.go` (ui): webhook form markup/texts.
- docs/api.md, docs/configuration.md, docs/monitors.md, docs/notifications.md.

## Not tested
- No browser session: no visual check of the new webhook form (handler tests render the real
  templates; JS toggle not exercised in a browser).
- IDN against real public DNS/TLS servers (local fake DNS + httptest TLS only); SMTP/IMAP/grpc IDN
  via local TLS servers.
- Base URL at a real startup (unit test plus placement in `App.New`).
- Webhook delivery effect of `match_none` beyond `route.Matches` store tests.

## Final gates (actually run, in this clone)
- `TMPDIR=/private/tmp GOMAXPROCS=3 go build ./...` — ok.
- `TMPDIR=/private/tmp GOMAXPROCS=3 go vet ./...` — ok.
- `go test -race -count=1 ./internal/monitor/ ./internal/notify/route/ ./internal/config/` — ok
  (12.5 s / 1.3 s / 1.3 s).
- `go test -count=1 ./internal/store/sqlite/ ./internal/app/ ./internal/httpserver/` — ok
  (4.3 s / 0.8 s / 16.7 s, no race on httpserver as required).
- `gofmt -l .` lists 14 files that are already unformatted in base `7d63213` under gofmt 1.27
  (checked file by file); my new files and hunks introduce no new offender.

# Area: notify

# Fix report — area `notify`

Clone: `scratchpad/fix/notify`, base `7d63213`. Branch `fix-notify`, six commits, nothing pushed.
Every claim below was checked in the code. Where a "fails without the fix" check was run, it
ran in a separate worktree of the base commit (`/private/tmp/goup-notify-base`, thrown away
afterwards) with the same test body adapted to the old API.

## Findings

### 1. A hanging SMTP server stops all monitoring for the tenant (alerts #1, silent #1) — FIXED
Commit `c05e20d` plus `e97f366` (status page mail uses the same sender).

- There is now one SMTP implementation, `internal/notify/email.Send`, used by alerts, password
  resets, status page confirmation and subscription mail, and the admin SMTP test. It dials with
  the caller's `context` and ends on the context by putting a deadline on the connection, so the
  dispatcher's 5 s context is respected. `SendText`'s goroutine workaround is gone.
- Additional corrections found while doing this: `starttls` used to send in cleartext when the
  server did not offer STARTTLS; it now refuses and says so. The status page had its own copy of
  the sender; it is gone.
- Tests: `TestSendStopsWithItsContext` (200 ms context, silent listener, all three TLS modes) and
  `TestSendRefusesMissingSTARTTLS`. Verified on the base code: the old `sendSMTPMail` was still
  blocked after 3 s with nothing listening beyond `accept()`.

### 2. Two Matrix users, one broken: the healthy one is spammed or never told (alerts #4) — FIXED
Commit `ff95fb0`.

- The recipients of a channel are now served with bounded concurrency, each with its own attempt
  and its own context (the deadline is divided between rounds when a channel has many recipients),
  and a message is remembered per recipient so a retry reaches only those still missing it.
- New package `internal/notify/delivery` (`Each`, `Parallel`, `Join`, `Key`, `Delivered`) is used
  by Matrix, email, webhooks and status page mail. The Matrix notifier keeps one shared guarded
  HTTP client instead of one per target.
- Test: `TestNotifyServesHealthyTargetWhileAnotherHangs` (two real control-plane targets, the
  first homeserver accepts TCP and never answers). On the base code it fails with "healthy user
  got 0 messages"; with the fix the healthy user gets exactly one message, and the retry asks only
  the still-missing user.
- Email retries: `TestNotifyRetryOnlyReachesMissingRecipients` (one address rejected by the server,
  second round must not mail the four who already got it). Webhook fan-out is now concurrent
  (`NotifyAll`), covered by the `delivery` tests and the existing webhook tests.

### 3. 429 / rate limit is not handled by the notifiers (alerts #7, contract half) — FIXED
Commit `ff95fb0`.

- `delivery.RateLimited` turns an HTTP 429 into an error implementing
  `interface{ RetryAfter() time.Duration }`: Matrix `retry_after_ms` first, then the `Retry-After`
  header (seconds or HTTP date), capped at one hour, one minute when nothing is given. Wired into
  the Matrix client, webhooks and the push sender. A partly finished round reports
  `RetryLater{After: 1s}` so the order is continued instead of failed.
- Tests: `TestRateLimited` (delivery), `TestSendReportsRateLimitWait` (Matrix body and header),
  `TestDeliverReportsRateLimitWait` (webhook, 42 s from the header). Base code returns a plain
  error without `RetryAfter` (webhook test verified failing there).
- The dispatcher half (reschedule without using up an attempt) belongs to the `dispatch` agent;
  this side only provides the error type.

### 4. The channel warning is blind when stored secrets cannot be decrypted (silent #6) — FIXED
Commit `c64c81f`.

- `channelInUse` no longer aborts the whole check. Undecryptable Matrix tokens, push device keys
  and the SMTP password count as "channel in use and broken"; other channels are still checked;
  a failing check for one channel keeps what is known about the others. The fault is recorded
  (so it reaches the dashboard and the hourly retry) although the warning itself cannot be
  delivered with the wrong key. Undecryptable Matrix targets are also no longer silently skipped
  by the notifier: they are reported as a failed recipient.
- Recovery needs one successful delivery (`LastOKID > 0`) before a channel counts as working
  again; an unreadable secret fails before anything was sent.
- Test: `TestCheckChannelsReportsUnreadableSecrets` (key changed after storing the SMTP password;
  e-mail reported, Matrix still checked; then both unreadable, both reported, no error). On the
  base code it fails with `decrypt smtp password: cipher: message authentication failed` and zero
  faults — exactly the reported behaviour.

### 5. Web Push records alerts as delivered when nobody got them (silent #7) — FIXED
Commit `757ee02`.

- A category no device wants is `monitor.ErrNoRecipients` instead of nil; a round in which every
  targeted device is gone (410) is an error instead of "delivered"; the duplicate protection moved
  into `delivery` so retries still do not push twice.
- Tests: existing `TestNotifyGoneSubscriptionIsDeleted` and
  `TestNotifyRecoveryNormalUrgencyWithDowntimeAndCategoryFilter` changed — they asserted the old
  behaviour (a 410 counts as delivered; a filtered category returns nil) and now expect the error
  and `ErrNoRecipients`.
- Not done: telling the user on another channel when their last device expires. That needs a new
  outbound mail/Matrix path inside the sender plus new texts; I kept the change small and left the
  idea in the report. A dashboard notice would be the cheaper fix (UI area).

### 6. Raw UTF-8 mail headers (input #1) — PARTLY A BUG, the "mail is lost" part is UNPROVEN
Commit `c05e20d`.

Verified on the base code, from the bytes of a real send:

- `From: Müller, GoUp <goup@example.org>` is not a valid address list — `net/mail` rejects it
  (`missing '@' or angle-addr`). A display name with a comma is realistic.
- No `Date`, no `Message-ID`.
- Subject and body are raw 8-bit, no `Content-Transfer-Encoding`; monitor names have no length
  limit, so a long name gives a subject line beyond the 998-character limit.
- The claim that a raw UTF-8 subject *loses* the mail is **not proven** and cannot be proven
  here: it depends on what the next hop does with SMTPUTF8.
- Also unproven-but-corrected assumption: encoding the headers does **not** stop the envelope
  flag. Go's `net/smtp` sends `MAIL FROM:<...> BODY=8BITMIME SMTPUTF8` whenever the relay
  advertises the extension, independent of the content — verified on the base code and on the new
  code. So this fix is about valid, decodable headers, not about the envelope.

What is fixed: RFC 2047 encoding of subject and display name with encoded words spread over
separate lines, quoted display names via `mail.Address`, `Date` and `Message-ID`, header length
cap, quoted-printable body, punycode for umlaut domains in envelope and header addresses.
Test: `TestSendProducesPortableMail` (parses the received mail with `net/mail`, checks every line
of the raw mail is ASCII and ≤ 300 bytes, subject/from/envelope/IDN, dot-stuffing, body round
trip).

### 7. Disabling the status page does not stop mail to its subscribers (endoflife #6) — FIXED
Commit `e97f366`.

- `Notify` now reads the status page settings and returns `monitor.ErrNoRecipients` while the page
  is disabled. Confirmed subscribers are served by the shared sender, concurrently, and a
  permanently rejected address no longer fails the delivery for everybody else — only a list where
  nobody could be reached is an error.
- The unsubscribe link answers with its own page (`status_unsubscribe.tmpl`) instead of redirecting
  into the status page, which may be disabled or protected; that page is now part of the parsed
  template set.
- Tests: `TestNotifierSkipsDisabledStatusPage` (no mail, `ErrNoRecipients`;
  base sends the mail because it never asks), `TestNotifierHandlesRejectedSubscriberAddresses`.
- Dropped from the WIP as out of scope: a subscriber list plus delete route in the status page
  settings (a new admin feature, not a fix).

### Not done / not mine
- `ui #5` (last part): a successful Matrix test with unsaved values clears the "channel is broken"
  warning for the tenant. `markChannelWorking` is called from the profile test handler; the fix
  belongs to the test-button work (`ui`/`server`). The notifier side now reports unreadable
  secrets, so the warning is rebuilt on the next check.
- `alerts #5`, `#6`, `#8` and the dispatch half of `#7` are `dispatch` work.
- `input #2` (umlaut domains in monitor targets) is checker work (`server`).

## Behaviour changes users will notice
- A hanging mail server now costs at most the call's deadline; alerts and checks continue.
- `starttls` refuses to send when the server does not offer STARTTLS (before: cleartext).
- Mail headers are encoded and complete (Date, Message-ID), long subjects are shortened with `…`,
  umlaut domains are converted.
- The admin SMTP test mail has the subject `[TEST] GoUp SMTP Test: UP → DOWN`, so it exercises the
  same header path as a real alert.
- Each recipient is served on its own: one broken Matrix room or mail address no longer blocks the
  other recipients, and a retry no longer repeats them.
- Retries wait for the time a rate-limited channel asks for.
- A channel with unreadable secrets is shown as broken instead of producing an error every five
  minutes with no warning; the warning repeats hourly until another channel carries it.
- A disabled status page sends no incident mail to subscribers; the unsubscribe link has its own
  confirmation page.
- Recovery alerts for a push category that is switched off are no longer recorded as delivered.

## Migrations
None. Schema unchanged; the store changes are additive fields and error wrapping.

## Files touched outside my area
- `internal/store/sqlite/control_plane_secrets.go`, `control_plane_notification_recipients.go`,
  `control_plane_smtp.go`, `push_store.go` — `ErrSecretUnreadable`, `Unreadable` flags, one removed
  early return. Additive; `nodes`/`storage`/`server` also touch this package.
- `internal/httpserver/admin_smtp_handlers.go`, `password_reset_handlers.go`,
  `settings_profile.go`, `status_page_subscriptions.go`, `rendering.go` — mail call sites moved to
  the shared sender, unsubscribe page.
- `web/i18n/de.json`, `web/i18n/en.json` — one new key each (`status_page.subscribe.unsubscribe_title`).
- `web/templates/status_unsubscribe.tmpl` (new), `docs/notifications.md`.

## What I could not test
- Real relays: whether a specific Postfix/Exchange chain drops mail with SMTPUTF8 (no external
  hosts, no network). Only the bytes Go produces were checked.
- The dispatcher honouring `RetryAfter` end to end — the other agent's half was not in this clone.
- The unsubscribe page in a browser; only the render path and the HTTP tests.
- The status page subscriber flow against a real SMTP server; `sendMail` is replaced in tests.

## Final test results (as run)
```
go build ./...                                     ok (also for every commit in the series)
gofmt -l <changed files>                           empty
go vet ./...                                       ok
go test -race -p 2 ./internal/notify/... -count=1  all ok
go test -p 2 ./internal/store/sqlite/ ./internal/httpserver/ ./internal/app/ ./internal/monitor/ -count=1
                                                   all ok
```

# Area: storage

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

# Area: ui

# Fix report — area UI

Clone: `scratchpad/fix/ui`, base `7d63213`. Five commits, no push. Findings from
`reports/ui.md` (2, 4, 5, 6), `reports/input.md` (6) and `reports/time.md` (8).
Everything else in those reports belongs to other areas.

## 1. Stale green data after a lost connection (ui.md #2a, #2b) — fixed

Commit `7e0b182` `fix(dashboard): resync live data after a reconnect and show how old it is`.

- `web/static/dashboard/live.js`: on every reconnect (`open` after a close that
  had been connected) the client reloads the full snapshot (`stats, board,
  state_events, notification_events, group_options`). The server starts a new
  baseline on connect, so the gap was never sent before.
- `web/static/dashboard/snapshot.js`: a non-OK snapshot response now throws, so
  the pending parts are kept and retried instead of dropped (live.js already
  requeues on failure).
- Staleness banner: new `#live-staleness` element above the headline
  (`dashboard.tmpl`, `.live-staleness` in `10-forms-buttons-board.css`), filled by
  `live.js` with `dashboard.live.stale` = "Keine Verbindung · Stand {time}" /
  "No connection · data from {time}". It is outside the board sections that live
  updates replace and at every width, so a phone no longer hides "Offline" in
  the collapsed menu.

Check (browser, `agent-browser --session goup-fix-ui`, 390×844): monitor UP,
GoUp stopped, banner shown as "Keine Verbindung · Stand 02:00" next to the
headline (screenshot `02-offline-mobile.png`). Then a DOWN result was inserted
into the tenant DB while the page was disconnected; after GoUp started again the
page changed from `status-UP` to `status-DOWN` / "1 Monitor ausgefallen" without
any interaction, which only the reconnect resync can do (the server had no
change to announce after the new baseline). Banner gone, indicator "Live".

## 2. Lost updates when saving an edit (ui.md #4) — fixed

Commit `49fb339` `fix(monitors): keep the dialog input on save errors and refuse stale edits`.

- `monitorView.UpdatedAtRaw`, `data-updated-at` on the edit button, hidden
  `updated_at` in the dialog (`dom.js`, `monitor-dialog.js` set/clear it).
- `store.UpdateMonitorParams.ExpectedUpdatedAt` (zero = no check) makes the
  UPDATE a compare-and-set (`AND updated_at = ?`); a miss returns the new
  `store.ErrMonitorChanged`, telling it apart from a deleted monitor.
- `handleSaveMonitor` maps that to the localized flash message
  `flash.monitor_changed_concurrently` ("… wurde inzwischen von jemand anderem
  geändert. Lade die Seite neu …", de + en).

Test: `TestUpdateMonitorRejectsStaleUpdatedAt` (store) and
`TestSaveMonitorRejectsConcurrentEdit` (`internal/httpserver`); both were seen
failing without the guard (the store test with the condition disabled, the
handler test with `ExpectedUpdatedAt` not passed).

Browser check: dialog open, the monitor was paused behind its back (DB
`enabled=0`, `updated_at` bumped), save → the dialog stays open with the German
message and the typed name; the DB keeps `enabled=0` and the old name.

## 3. Test buttons threw the typed values away (ui.md #5) — fixed

Commit `0435f78` `fix(settings): save and test in place so the values and the result stay`.

- SMTP (`admin_smtp_handlers.go`): the test stores the settings first
  (`UpsertGlobalSMTPSettings`), then tests the stored configuration. New
  messages `flash.smtp_saved_and_test_sent` and the prefix
  `flash.smtp_saved_test_failed`; the button is "Speichern und testen" /
  "Save and test" (`admin.dashboard.smtp.test_button`).
- Matrix (`settings_profile.go`): `saveProfileMatrixFromForm` stores the card
  exactly like the save button, then the test uses the stored values, so a
  successful test can no longer clear the channel warning for a configuration
  that is not in use. Messages `flash.notification_saved_test_sent` /
  `flash.notification_saved_test_failed`.
- The Matrix test answers `Accept: application/json` (new
  `profileTestOutcome`, same pattern as `dashboardActionRedirect`) and
  `web/static/settings-profile.js` posts it by fetch: the result appears in the
  card (`#matrix-test-result`), the card stays open and the fields keep their
  values even when the homeserver URL is rejected before anything is saved.

Tests: `TestAdminSMTPTestSavesSettingsBeforeSending` (seen failing against the
old handler: the settings were not stored). Browser: SMTP host 127.0.0.1:1 →
"SMTP settings saved, but the test message failed: … connection refused" with
the typed host/port kept; Matrix with a blocked URL → error inside the open
card, all three values kept; Matrix with an unreachable public host →
"Gespeichert, aber Testversand fehlgeschlagen …", values kept, row stored
(`user_notification_channels` shows the saved config).

## 4. Typed monitor data lost on server errors and session expiry (ui.md #6) — fixed

Commit `49fb339` (same as 2).

- The dialog now posts by fetch (urlencoded, `Accept: application/json`); errors
  appear in `#monitor-form-error` above the buttons (`role="alert"`), the dialog
  stays open and nothing is retyped. Only a successful save navigates to the
  redirect target (`dashboardActionRedirect` now returns it as `redirect`).
- `session_expired` on the live socket with an open dialog no longer navigates:
  live.js dispatches `goup:session-expired`, the dialog shows
  `dashboard.mf.session_expired` with a login link in a new tab, and the page
  banner behind it says `dashboard.live.session_expired` with the same link.

Browser: request header `NoColonHere` → store error shown in the dialog, name
and header kept (screenshot `03-save-error-inline.png`); session invalidated in
the DB while the dialog was open → no navigation, dialog open with the notice and
the link, banner "Sitzung abgelaufen · Stand 02:02 Neu anmelden"
(`04-session-expired-dialog.png`).

## 5. Editing drops URL credentials (input.md #6) — fixed

Commit `f034042` `fix(dashboard): keep credentials in the URL when editing an HTTPS monitor`.

`parseHTTPURLTarget` returns the (still percent-encoded) userinfo, the dialog
keeps it aside (`setHTTPUserinfo`) and `composeHTTPSMonitorTarget` puts it back,
so an unrelated save no longer rewrites `https://user:p%40ss@host/x?y=1`.

Check: node round trip with a DOM stub (script in `scratchpad/fix/tmp-ui`):
new code composes the input unchanged, the old module composes
`https://host.example/x?y=1`.

## 6. Trend detail shows the wrong day/month west of UTC (time.md #8) — fixed

Commit `9ab520b` `fix(dashboard): show day and month buckets in UTC`.

New `formatBucket` in `formatting.js` (date and month with `timeZone: 'UTC'`),
used by `formatTrendBars` and by the trend-detail `period()`. Hour buckets keep
local time (they stand for a real instant); `formatters.date` is unchanged
because it also formats certificate expiry instants.

Check: node with `TZ=America/New_York`, 2026-12-01T00:00Z → "Dec 1, 2026" and
2027-01-01T00:00Z → "Jan 2027"; the old formatters give "Nov 30, 2026" and
"Dec 2026".

## Behaviour changes users will notice

- Reconnects reload the whole dashboard; "Save and test" now stores the values.
- The SMTP and Matrix test buttons are labelled "Speichern und testen" /
  "Save and test".
- Editing a monitor that another admin changed is refused with an explanation
  instead of overwriting it.
- A save error keeps the dialog open; an expired session no longer navigates
  away from an open dialog.

## Migrations

None. No schema change; `updated_at` already existed.

## Files outside my area

`internal/store/sqlite/monitor_store.go` (compare-and-set in `UpdateMonitor`)
and `internal/httpserver/*` — needed for findings 2 and 5, small and covered by
tests. `internal/httpserver/i18n_flash.go` shows a wide diff because gofmt
realigns the whole map after an insertion.

## Not fixed / open

- Checker validation errors (e.g. `invalid request header line …`) still appear
  in English on the German UI. Localizing all checker errors is a separate
  change and was not part of the finding's fix.
- `e2e/` (chromedp) was not run: its module dependencies are not in the local
  module cache and there is no network here.

## Final results

- `gofmt -l` on all `.go` files touched by my commits: clean.
- `go vet ./...`: clean.
- `TMPDIR=/private/tmp GOMAXPROCS=3 go test -p 2 ./internal/httpserver/ ./internal/store/sqlite/ -count=1`: ok (15.2 s / 3.6 s).
- `go build ./...`: ok.
- JS checks: `creds-check.mjs` and `bucket-check.mjs` in `scratchpad/fix/tmp-ui`: OK.
- Browser session `goup-fix-ui` closed at the end, test server stopped, the
  target server stopped, nothing left listening on 18080/18099.
