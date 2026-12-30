# Notifications

[← Back to the README](../README.md)

## Email

Email delivery is configured in the admin UI by the control-plane admin.

GoUp sends notifications to tenant users who have email notifications enabled.

The SMTP mode decides how the connection is encrypted: `tls` connects with TLS, `starttls` requires the server to offer STARTTLS (if it does not, the mail is not sent and the failure shows up as a broken channel) and `none` sends unencrypted. Every mail carries `Date` and `Message-ID`, non-ASCII subjects and sender names are encoded as required by the mail standards, and umlaut domains are converted to their ASCII form. A server that accepts the connection and never answers is given up after the deadline of the call and counts as a failed delivery, so it cannot block monitoring.

Each recipient is tried on its own. A rejected address therefore fails only for itself, and a retry reaches only the recipients that are still missing the message. A status page subscriber whose address the mail server permanently rejects does not make the delivery fail, but a list where nobody could be reached does.

**Save and test** stores the SMTP settings shown in the form and then sends a test message with that saved configuration. If the message fails, the settings are still stored and the page says so.

## Matrix

Each user can configure Matrix settings in their profile at `/{tenantSlug}/settings/profile`, including:

- homeserver URL
- room ID
- access token

Every user is tried on its own homeserver, so one unreachable or rejecting homeserver does not keep the others from their alert; a retry only reaches the users who are still missing it.

**Save and test** in the profile stores the Matrix fields shown in the form and then sends a test message with that saved configuration, so the page keeps your input when the test fails.

GoUp keeps one message per outage: reminders and the recovery edit the original alert. Matrix clients normally do not notify about edits, so only the first alert makes a sound. Use another channel as well if you rely on being notified about reminders or recoveries.

## Web Push

Web Push registrations are independent per tenant and user. The same browser endpoint can therefore receive alerts from several tenants; enabling or disabling it in one tenant does not remove another tenant's registration. Within one tenant, a different user who enables the same browser endpoint takes over that tenant's row, so a shared browser does not keep showing the previous user's alerts.

**Disable** removes only the current tenant user's row. If the server already has no row for this tenant, it still reports whether another tenant uses the endpoint; the browser is unsubscribed only when no row remains anywhere. A failed enable with the same key leaves an existing browser subscription alone. If the push service reports the endpoint as gone (HTTP 404 or 410), GoUp removes that endpoint's rows in all tenants. Subscription-change events re-register the new endpoint for each tenant saved by the browser. The VAPID key is global, so an old key is dead for every tenant: **Enable** compares the key bytes and replaces the browser subscription when the key differs or is missing, never when it is the same. After a replacement, GoUp also tries to register the new endpoint with the other tenant configurations saved by the browser.

## Broken channels

If three notifications in a row cannot be delivered through a channel, retries included, GoUp considers it broken. This covers Matrix, email, Web Push and webhooks.

- All tenant admins get an email, **even if they switched email alerts off**. If email is not set up, broken or fails, GoUp uses Matrix and then Web Push.
- The warning repeats every day until a notification gets through or a test message succeeds. Then GoUp reports once that the channel works again.
- The dashboard shows a warning the whole time.
- If no other channel can deliver the warning, GoUp logs an error and tries again every hour. Set up at least two channels so that a warning can reach you.

A channel that nobody uses any more, or a disabled webhook, does not cause warnings. Status page subscriptions are not covered. Subscribers of a disabled status page get no incident mail. When a muted, paused or maintenance retry is dropped, another channel's delivery since dispatch keeps the announced baseline; otherwise the previous baseline is restored for catch-up. After the initial three attempts, a still-current alert is retried hourly; a still-current recovery is given up after 24 hours. Reminders are abandoned at the attempt limit, and notifications whose transition is no longer current, whose monitor was paused or whose endpoint is gone or disabled are not sent later.

A channel whose stored secrets cannot be read (for example after a changed `GOUP_SSO_SECRET_KEY`) counts as broken: nothing can be delivered through it, and the warning says so. The other channels are still checked, and the warning is retried every hour until another channel can carry it.

When a channel answers with HTTP 429 and asks for a wait (`Retry-After` or Matrix `retry_after_ms`), GoUp waits that long before the next attempt instead of using up one of the three retries right away. The requested wait is capped at one hour.

## Webhooks

Tenant admins can configure webhooks at `/{tenantSlug}/settings/webhooks`.

For a local verification receiver, see [webhook_receiver_example.md](webhook_receiver_example.md).

Current behavior:

- webhooks are configured per tenant and fan out to all enabled endpoints in that tenant
- secrets are encrypted in the control-plane database
- only `https` targets are accepted
- redirects are blocked
- loopback, private, link-local, multicast, and other non-public target ranges are blocked to reduce SSRF risk
- each endpoint can be tested directly from the UI with **Send test**

### Filter and quiet hours

- **Send alerts for** is either *All monitors* or *Selected groups and monitors*. A monitor matches if its group or the monitor itself is ticked.
- Group names are compared exactly: `Web` and `web` are two groups.
- Renaming a group updates the filter. Deleting a group removes it from the filter. A filter that has no target left sends nothing, and the page says so.
- Ticked groups and monitors that no longer exist stay visible until you untick them.
- **Quiet hours** need an IANA time zone (empty = UTC) and two different times from 00:00 to 23:59. Alerts in that time are dropped, not sent later.
- Invalid values are refused with a message that names the field. Values stored by an older version that cannot work, such as the time zone `Berlin`, are marked in the list; until you correct them, those quiet hours have no effect.

### Payload

GoUp sends JSON payloads like this for monitor state changes:

```json
{
  "event_type": "status_transition_webhook",
  "tenant_id": 7,
  "endpoint_id": 3,
  "occurred_at": "2026-05-05T12:00:00Z",
  "monitor": {
    "id": 42,
    "name": "Public API",
    "kind": "https",
    "target": "https://api.example.com/health",
    "group": "production"
  },
  "transition": {
    "previous": "down",
    "current": "up",
    "checked_at": "2026-05-05T11:59:58Z",
    "result_detail": "HTTP 200 in 143ms"
  }
}
```

While a monitor stays down and a reminder interval is configured, GoUp repeats the alert with `event_type = "status_reminder_webhook"`: `transition.previous` and `transition.current` are both `down`, `transition.reminder` is `true` and `transition.outage_seconds` holds the outage duration. The summary sent after a mute or maintenance window has `transition.catch_up = true`.

Manual test sends use the same shape but with `event_type = "test_notification_webhook"` and a synthetic monitor like `GoUp Webhook Test`.

### Headers and signature

Each webhook request includes these headers:

- `Content-Type: application/json`
- `User-Agent: GoUp-Webhook/1.0`
- `X-GoUp-Event: <event type>`
- `X-GoUp-Tenant-ID: <tenant id>`
- `X-GoUp-Endpoint-ID: <endpoint id>`
- `X-GoUp-Timestamp: <RFC3339 timestamp>`
- `X-GoUp-Signature: v1=<hex hmac sha256>`

The signature input is:

```text
<timestamp>.<raw-request-body>
```

The HMAC key is the configured webhook secret and the hash algorithm is SHA-256. A new secret applies immediately: every delivery is signed with the new secret at once, so change the receiver at the same time; leaving the secret field empty keeps the current secret.

Minimal verification example in Go:

```go
mac := hmac.New(sha256.New, []byte(secret))
mac.Write([]byte(timestamp))
mac.Write([]byte("."))
mac.Write(body)
expected := "v1=" + hex.EncodeToString(mac.Sum(nil))
valid := hmac.Equal([]byte(signature), []byte(expected))
```

## Outage reminders

Each monitor has a **Repeat outage alert** setting (advanced section of the monitor dialog; also part of monitor export/import as `remind_every_minutes`): off (default), 15, 30 min, 1, 2, 4, 12 or 24 h.

- Applies only while the monitor is **down** (not degraded) and its down alert was actually announced (respecting "alert after N failures").
- The interval is measured from the last announcement (the down alert or the previous reminder). The timestamp is stored in the database (`monitors.last_alert_at`), so a restart neither loses nor duplicates reminders. It is cleared as soon as the monitor is no longer down.
- No reminders while the monitor is muted or inside a maintenance window. When a mute or window ends and the outage continues, the next reminder follows as soon as it is due.
- All channels receive it: email ("[STILL DOWN] name: down for 2 h 15 min"), Matrix, Web Push (own "Reminders" preference per device) and webhooks (`event_type: status_reminder_webhook`, see above).
- A failed delivery is queued for retry at most once per reminder and channel; an older queued reminder is dropped when a newer one is queued, and a queued delivery is dropped when the monitor recovered, was muted or entered maintenance (for reminders also when they were switched off).
