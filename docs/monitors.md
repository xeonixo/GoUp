# Monitors, maintenance and status pages

[← Back to the README](../README.md)

## Monitor types and targets

| Type | Expected target format | Example |
|---|---|---|
| `https` | `https://` or `http://` URL | `https://example.com/health` |
| `tcp` | `host:port` | `db.internal:5432` |
| `icmp` | Hostname or IP address | `192.168.1.1` |
| `smtp` | `host:port` | `mail.example.com:587` |
| `imap` | `host:port` | `mail.example.com:993` |
| `dns` | Hostname | `example.com` |
| `sdns` | `name\|type\|endpoint\|sni` | `example.com\|a\|https://dns.example/dns-query/client-id` |
| `udp` | `host:port` | `ntp.example.com:123` |
| `whois` | Domain name | `example.com` |
| `heartbeat` | None; your job calls a secret URL | See [Heartbeat](#heartbeat-push-monitors) |
| `prometheus` | Prometheus base URL plus a query | `https://prometheus.example.com` |
| `grpc` | `host:port` (gRPC health service) | `api.internal:50051` |

Additional behavior:

- HTTPS monitors extract TLS certificate metadata automatically
- SMTP and IMAP support both direct TLS and STARTTLS
- Existing legacy URL-style HTTPS monitor entries remain supported

### Heartbeat (push monitors)

GoUp waits for your job to report in instead of checking a target. The monitor dialog shows the secret URL.

```bash
# successful run
curl -fsS https://goup.example.com/hb/{tenantSlug}/{token}
# failed run, marks the monitor down
curl -fsS https://goup.example.com/hb/{tenantSlug}/{token}/fail
```

`GET`, `POST` and `HEAD` are accepted. Treat the URL as a password; it can be regenerated in the UI.

### IPv4, IPv6, and dual-stack

For `https`, `tcp`, `icmp`, `udp`, and secure DNS (`sdns`), the UI can select the IP family when a hostname is used:

- `IPv4`
- `IPv6`
- `Dual Stack`

When the target is already a literal IP address, no family selection is required.

Secure DNS checks a hostname on IPv4 and IPv6 in parallel when dual stack is selected. Both families up is up, one family up is degraded, both down is down. A literal resolver address is contacted on that address only.

### Secure DNS (DoH, DoT, DoQ, DoH3)

`sdns` monitors resolve a name through an encrypted resolver and can require the answer to contain keywords, the same way a plain DNS monitor does. The certificate on the encrypted session is recorded and can mark the monitor degraded before it expires.

| Transport | Mode prefix | Default port | What is checked |
|---|---|---|---|
| DNS over HTTPS (RFC 8484) | `doh` | 443 | HTTP/1.1 or HTTP/2 |
| DNS over TLS (RFC 7858) | `dot` | 853 | TLS, ALPN `dot` |
| DNS over QUIC (RFC 9250) | `doq` | 853 | QUIC, ALPN `doq` |
| DNS over HTTP/3 | `doh3` | 443 | HTTP/3, same DNS message as DoH |

DoH and DoH3 support both request styles from RFC 8484:

- `POST` sends the DNS wire message as `application/dns-message`
- `GET` puts those same bytes in the `dns` query parameter, base64url-encoded without padding

The resolver URL is used as entered, including a client id in the path (`https://dns.example/dns-query/<client-id>`). An empty path becomes `/dns-query`.

Stored target form is `name|recordType|endpoint|sni`. The TLS server name is optional and is meant for resolvers you dial by IP whose certificate is issued to a hostname. Address family and certificate verification live in `tls_mode`, for example `doh_get_ipv6` or `dot_insecure`.

### HTTP and HTTPS input model

The UI uses separate fields for:

- host or IP
- port
- path and query

If no port is specified, GoUp uses:

- `443` for HTTPS
- `80` for HTTP

### UDP probe modes

Current UDP monitors support the following active probe types in the UI:

- DNS reachability
- NTP check

Suggested default ports:

- DNS: `53`
- NTP: `123`

Legacy UDP monitor modes remain backend-compatible, but only the current supported modes are exposed in the create/edit UI.

## Dashboard behavior

The dashboard is meant to be readable without a heavy client-side app.

Notable UI behavior:

- “Last updated” timestamps are rendered client-side as compact relative durations such as `10 sec.`, `1 min. 25 sec.`, or `1 h 45 min.`
- Relative time labels adapt to the browser locale
- Each monitor shows a cycle indicator for the expected next check time

### One-shot checks

Admins and operators can trigger an immediate one-off monitor run from the dashboard.

- The cycle icon next to the status becomes clickable for them
- Clicking it triggers exactly one immediate check
- The normal interval schedule remains unchanged afterward
- Running checks are shown visually in the UI

Permission behavior:

- In tenants with authentication enabled, only admins and operators can trigger one-shot checks
- For viewers, the indicator remains informational only

## Maintenance windows

Tenant admins and operators manage windows under **Settings → Maintenance windows** (`/{slug}/settings/maintenance`).

- A window has a title, optional internal description, start and end, an IANA **timezone** (default UTC), a repetition (**one time**, **daily**, **weekly**, **monthly**) and a scope: all monitors, selected groups, or selected monitors.
- Recurring windows keep the same local wall-clock time in the window's timezone (calendar day / week / month). A recurring window must not be longer than its period (24 h / 7 d / 31 d).
- **Time zone:** start and end are wall-clock times in the selected IANA timezone and are stored as UTC instants. Operators can download an `.ics` calendar of all windows from the settings page.
- While a window covers a monitor, checks keep running and are stored with `in_maintenance = 1`. They count towards `total_checks` and `maintenance_checks` of the hourly rollup but not towards up/down/degraded, so they do not lower uptime. No notifications are sent, no incident or state-change event is created for downtime inside the window, and no reminders are sent.
- When the window ends, one summary notification is sent if the monitor's status differs from its status before the window (same mechanism as the mute catch-up; the marker is `monitors.mute_start_status`).
- The dashboard card, group header and detail page show a "Maintenance" status; the monitor menu has a quick action **Start maintenance (1 h)**.
- The public status page lists running and upcoming windows (within the tenant's `announce_hours`, default 24) that affect at least one shown monitor (title and time range only) and shows "Maintenance" for covered monitors.
- Prometheus: `goup_monitor_in_maintenance` is 1 while a window covers the monitor.
- The server caches the windows for up to 30 seconds; changes made through the UI take effect immediately.

## Public status page

Each tenant can publish an opt-in status page at `/{slug}/status`. It needs no login and is disabled by default.

1. Sign in as a tenant admin and open **Settings → Status & metrics**.
2. Enable the page, set a title and optional description, tick the monitors to show and give each a public display name (defaults to the monitor name). Use **Copy public URL** to share the link.
3. Optional branding: logo, brand color, custom CSS (size-capped, sanitized, injected only as a `<style>` block on the public page), and a custom domain.

### Custom domain

Set **Custom domain** to a hostname such as `status.example.com`. When a request’s `Host` matches that hostname and the status page is enabled, GoUp serves the page at `/` (and `/status`) without a tenant slug in the path. Asset/feed paths under `/status/...` work the same way.

The hostname of `GOUP_BASE_URL` and a domain another tenant already uses are refused.

The reverse proxy in front of GoUp must route that hostname to the GoUp process and forward the original `Host` header (SNI/TLS termination for the custom domain is also the proxy’s job). Example (Caddy):

```caddy
status.example.com {
  reverse_proxy goup:8080
}
```

The page shows an overall banner, each monitor's current status, 90-day daily uptime bars with the percentage (computed from the hourly rollups, so unknown and maintenance checks do not count) and the time of the last update. It never exposes targets, hosts, URLs, error messages or latencies. If a selected monitor belongs to a monitor group, the group name is shown as a heading. The response is cached on the server for 30 seconds and sent with `Cache-Control: public, max-age=30`, so changes appear after at most about 30 seconds. A disabled page or an inactive tenant returns 404.
