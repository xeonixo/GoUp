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
