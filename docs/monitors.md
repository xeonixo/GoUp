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

- International domain names (IDN) such as `müller.de` can be entered as typed; checks use their punycode form for DNS, TLS and HTTP
- HTTPS monitors extract TLS certificate metadata automatically
- SMTP and IMAP support both direct TLS and STARTTLS
- Existing legacy URL-style HTTPS monitor entries remain supported
- A check result is discarded when its monitor was paused, deleted or had check-affecting settings edited while the check was in flight. Name, group, mute and sort-order edits do not discard it. Remote nodes echo a check-settings fingerprint with buffered results, so results from an old target or protocol are not applied to the edited monitor; legacy agents without that fingerprint must be upgraded for this protection
- If SQLite refuses result writes or recent-status reads, unsaved failures still count toward `confirm_after` and a confirmed outage is attempted once; after a read error the in-memory streak starts at one and an UP result resets it. A small bounded in-memory record tracks the streak (reset by an UP result) and the announced state until writes recover, preventing duplicates across local, manual and remote dispatchers without letting a streak-only record overwrite newer database state; canceled checks do not alert and results are not replayed from memory

### Heartbeat (push monitors)

GoUp waits for your job to report in instead of checking a target. The monitor dialog shows the secret URL.

```bash
# successful run
curl -fsS https://goup.example.com/hb/{tenantSlug}/{token}
# failed run, marks the monitor down
curl -fsS https://goup.example.com/hb/{tenantSlug}/{token}/fail
```

`GET`, `POST` and `HEAD` are accepted. Treat the URL as a password; it can be regenerated in the UI.

A heartbeat that has never produced an up, degraded or down result stays unknown without opening an incident. Unknown after a known result keeps the normal incident behavior, including when a remote node is offline or a monitor becomes stale.

### IPv4, IPv6, and dual-stack

For `https`, `tcp`, `grpc`, `icmp`, `smtp`, `imap`, `udp`, and secure DNS (`sdns`), the UI can select the IP family when a hostname is used:

- `IPv4`
- `IPv6`
- `Dual Stack`

When the target is already a literal IP address, no family selection is required.

For the dual-stack aggregators used by HTTPS, TCP, SMTP/IMAP, ICMP, UDP, and secure DNS, a family with zero resolved addresses is neutral `n/a`, not down. At least one working family with no failed family is up. One working family plus one family that resolved but failed to connect or complete its protocol check is degraded; no working family is down. Once a family has resolved, using up the monitor's own timeout is a failure, not `n/a`; budget exhaustion stays neutral only for caller cancellation or when the name lookup itself consumes the budget.

Secure DNS checks a hostname on IPv4 and IPv6 in parallel when dual stack is selected, using the aggregation contract above. A literal resolver address is contacted on that address only.

TCP checks both hostname families concurrently under one absolute deadline. Literal IPv4 and IPv6 addresses, including scoped IPv6 addresses such as `[fe80::1%lo0]:443`, are checked only on their own family.

### TCP TLS modes

TCP supports `none` (plaintext), `tls` (verified immediate TLS), and `tls_insecure` (immediate TLS without certificate verification). The `_ipv4` and `_ipv6` suffixes select a family, for example `tls_insecure_ipv4`.

The legacy `starttls` and `starttls_insecure` values are aliases for **immediate TLS without certificate verification**. They do not perform STARTTLS negotiation or a plaintext protocol upgrade. Prefer `tls_insecure` for new monitors; the aliases remain only for backward compatibility.

### gRPC health checks

A gRPC target must implement `grpc.health.v1.Health`. GoUp calls `Health/Check` with the optional configured service name. A server without the health service reports that it does not implement `grpc.health.v1.Health`; an unknown service name reports that the service is not registered.

The persisted IPv4/IPv6 family is enforced. The create/edit UI exposes the IPv4/IPv6/Dual Stack family selector and the certificate-expiry warning row for gRPC monitors. In dual-stack mode gRPC reports up when either family can serve the health check; unlike TCP, it does not report degraded merely because the other resolved family fails. TLS modes use the same values as TCP, and peer certificate metadata is recorded so certificate-expiry warnings can mark a healthy endpoint degraded. Each check has its own deadline, defaulting to 10 seconds when the monitor timeout is not positive. The literal `host:port` is passed to the guarded dialer without gRPC scheme parsing or a separate gRPC name-resolution pass, so a host literally named `dns` is handled correctly.

### ICMP echo checks

ICMP sends three echo probes per target and reports up when at least one reply arrives. Latency is the time to the first valid reply; after that reply, GoUp waits at most 100 ms for the others, never beyond the check deadline, and still reports the actual reply count. It uses privileged ICMP sockets when available and falls back to unprivileged `udp4`/`udp6` sockets on permission errors. Targets refused by the monitor network policy are not probed. IPv6 literals keep their scope zone (for example `fe80::1%en0`), so a link-local target is probed on the named interface when the network policy allows private targets; a zone on an IPv4 address is rejected.

### Plain DNS

For A, AAAA, MX, TXT and SRV lookups made through Go's resolver, a target containing a dot is queried as a fully qualified name only; search domains from the host configuration are not appended. Single-label targets such as compose service names and `localhost` keep the system search behavior and `/etc/hosts` resolution. The internal trailing dot is omitted from results and error messages.

Raw DNS queries, including the parent-NS lookup, divide one absolute check timeout across the configured servers so every server gets a turn. A single server gets two tries within that budget so one lost UDP packet is retransmitted; a truncated UDP response is retried over TCP within the same try's budget.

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

When an expected HTTP status is set, exactly that response status is required. An expected 3xx response is evaluated without following its `Location` header, and keyword and JSONPath assertions still apply. Without an expected status, redirect and status handling is unchanged.

TLS certificate-only checks do not follow redirects and evaluate the configured host. Full HTTP checks follow the configured redirect policy and use the earliest leaf-certificate expiry across all TLS hops for expiry metadata and warnings.

### UDP probe modes

Current UDP monitors support the following active probe types in the UI:

- DNS reachability
- NTP check

DNS probes validate the response with the DNS wire parser, including its transaction ID, QR flag, opcode, and question name/type/class. A matching `REFUSED` response intentionally counts as reachable because it proves that a DNS service answered; malformed and mismatched packets are down.

NTP probes send a version-4 client request with a random nonzero transmit timestamp. The response must also use NTP version exactly 4; legacy version-3 servers are down. It must be a synchronized server response with a nonzero stratum, a matching originate timestamp, and a nonzero transmit timestamp.

Legacy `wireguard` modes remain backend-compatible, but only the current supported modes are exposed in the create/edit UI. The WireGuard-named probe is a **generic UDP reachability probe, not a WireGuard handshake**: any received datagram counts as a UDP response, while a timeout or recognized refusal is down. An optional TCP/HTTP tunnel probe is AND-combined with that UDP result: up requires both probes to succeed, tunnel success cannot make a failed UDP probe up, and tunnel failure degrades an otherwise responsive UDP probe. Tunnel HTTP probes do not use environment proxies.

For hostnames, plain and explicit dual modes use the same parsed family behavior. IPv4 and IPv6 attempts run concurrently under one absolute deadline. A family with zero resolved addresses is `n/a`, not down: at least one working family with no failed family is up, one working family plus one failed family is degraded, and no working family is down. Scoped IPv6 literals are checked only as IPv6 literals.

Suggested default ports:

- DNS: `53`
- NTP: `123`

### WHOIS domain expiry

WHOIS resolves the authoritative server through IANA and caches the referral per TLD for 24 hours. Concurrent cold-cache lookups for the same TLD share one IANA query. If a reply contains a `Domain:` or `Domain Name:` field, it must name the queried domain in punycode or original IDN form; a mismatch is down and its expiry is not trusted. When the field value is empty, the next non-empty line is used as the value, as in Nominet `.uk` and `.gg`/`.je` replies.

An IANA transport or referral failure remains down, but its message starts with `WHOIS IANA referral lookup failed` so operators can distinguish check infrastructure from domain state. Registry variants such as `.br` compact `YYYYMMDD` expiry values, `.it` `Expire Date` fields and `.pl` dotted dates with a time are recognized; compact values must be valid calendar dates. Ambiguous numeric slash dates are interpreted as DD/MM/YYYY; a registrar using MM/DD/YYYY can therefore produce a wrong expiry.

## Dashboard behavior

The dashboard is meant to be readable without a heavy client-side app.

Notable UI behavior:

- “Last updated” timestamps are rendered client-side as compact relative durations such as `10 sec.`, `1 min. 25 sec.`, or `1 h 45 min.`
- Relative time labels adapt to the browser locale
- Each monitor shows a cycle indicator for the expected next check time
- Pausing a monitor closes its open incident at the later of the incident start and pause time without sending a recovery notification, so the pause does not count as outage time or inflate MTTR. If the monitor is still down after resuming, its next down result opens a new incident.

On upgrade, GoUp also closes legacy open incidents once: an initial-unknown incident is resolved at its start only when retained results, rollups, state events and monitor state contain no known status, and a paused monitor's incident is resolved at the later of its start and pause time. The cleanup never deletes incidents, changes their last state or sends notifications.

### One-shot checks

Admins and operators can trigger an immediate one-off monitor run from the dashboard.

- The cycle icon next to the status becomes clickable for them
- Clicking it triggers exactly one immediate check; its result is announced like a scheduled one (transition, incident, mute, maintenance and reminders apply)
- Scheduled and one-shot checks re-read announcement, mute and reminder state before dispatch, so parallel checks do not announce the same transition twice
- The normal interval schedule remains unchanged afterward
- Running checks are shown visually in the UI

Permission behavior:

- In tenants with authentication enabled, only admins and operators can trigger one-shot checks
- For viewers, the indicator remains informational only

## Maintenance windows

Tenant admins and operators manage windows under **Settings → Maintenance windows** (`/{slug}/settings/maintenance`).

- A window has a title, optional internal description, start and end, an IANA **timezone** (default UTC), a repetition (**one time**, **daily**, **weekly**, **monthly**) and a scope: all monitors, selected groups, or selected monitors.
- Recurring windows keep the same local wall-clock time in the window's timezone (calendar day / week / month). Monthly windows starting on the 29th, 30th or 31st use the last day of shorter months; the `.ics` export encodes the same rule. A recurring window must not be longer than its period (24 h / 7 d / 31 d).
- **Time zone:** start and end are wall-clock times in the selected IANA timezone and are stored as UTC instants. Operators can download an `.ics` calendar of all windows from the settings page.
- While a window covers a monitor, checks keep running and are stored with `in_maintenance = 1`. They count towards `total_checks` and `maintenance_checks` of the hourly rollup but not towards up/down/degraded, so they do not lower uptime. No notifications are sent, no incident or state-change event is created for downtime inside the window, and no reminders are sent.
- A window is judged by the check time, not by the arrival time: a result a remote node buffered inside the window is still maintenance even when it arrives after the window ended.
- Average and P95 latency on the monitor detail page use only up/degraded results outside maintenance windows.
- Renaming a group also renames it in maintenance windows and webhook filters. Deleting a group removes it there; a window or webhook filter that has no target left matches nothing.
- When the window ends, one summary notification is sent if the monitor's status differs from the last status the notification channels were told about (same mechanism as the mute catch-up; the marker is `monitors.mute_start_status`, the comparison uses `monitors.announced_status`).
- The dashboard card, group header and detail page show a "Maintenance" status; the monitor menu has a quick action **Start maintenance (1 h)**.
- The public status page lists running and upcoming windows (within the tenant's `announce_hours`, default 24) that affect at least one shown monitor (title and time range only) and shows "Maintenance" for covered monitors.
- Prometheus: `goup_monitor_in_maintenance` is 1 while a window covers the monitor.
- The server caches the windows for up to 30 seconds; changes made through the UI take effect immediately.

## Public status page

Each tenant can publish an opt-in status page at `/{slug}/status`. It needs no login and is disabled by default.

The banner only says "All systems operational" while every shown service is enabled, has a result and is up or degraded. Paused, never-checked or unknown services and an ongoing incident produce a neutral or partial banner instead.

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

The page shows an overall banner, each monitor's current status, 90-day daily uptime bars with the percentage (computed from the hourly rollups, so unknown and maintenance checks do not count) and the time of the last update. It never exposes targets, hosts, URLs, error messages or latencies. If a selected monitor belongs to a monitor group, the group name is shown as a heading. The response is cached on the server for 30 seconds and sent with `Cache-Control: public, max-age=30`, so changes appear after at most about 30 seconds. A disabled page or an inactive tenant returns 404. The page and its feed always include every open incident alongside the newest resolved incidents, newest first.

Uptime bars, trends, metrics, SLA reports and aggregated latency history ignore rollup buckets that start in the future. Daily buckets start at midnight UTC, so a future result later today cannot be separated from earlier results in the same daily bucket.
