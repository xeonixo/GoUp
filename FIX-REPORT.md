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
