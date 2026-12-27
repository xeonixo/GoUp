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
