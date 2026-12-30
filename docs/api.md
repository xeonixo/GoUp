# API and metrics

[← Back to the README](../README.md)

## JSON API

The API lives under `/{tenantSlug}/api/v1` and accepts bearer tokens only, no session cookies. Tenant admins create tokens under **Settings → Status & metrics**. A token is shown once and carries one of these scopes:

| Scope | Allows |
|---|---|
| `monitors:read` | Read monitors, incidents and results |
| `monitors:write` | Everything in `monitors:read`, plus create, update, delete and check now |
| `metrics` | Prometheus metrics only |

```bash
curl -H "Authorization: Bearer $GOUP_TOKEN" \
  https://goup.example.com/prod/api/v1/monitors
```

| Method and path | Purpose |
|---|---|
| `GET /monitors` | List all monitors |
| `POST /monitors` | Create a monitor |
| `GET /monitors/{id}` | Read one monitor |
| `PUT /monitors/{id}` | Replace a monitor |
| `DELETE /monitors/{id}` | Delete a monitor (`204`) |
| `GET /monitors/{id}/incidents?limit=50&before={incidentID}` | Incidents, newest first (default 50, at most 500). For the next page, pass the `id` of the last incident as `before`; an empty list is the end. |
| `GET /monitors/{id}/results?limit=100` | Latest results, newest first (at most 500) |
| `POST /monitors/{id}/check-now` | Run one check now and store the result (`409` for remote-node and paused monitors) |

Create a monitor:

```bash
curl -X POST -H "Authorization: Bearer $GOUP_TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"Website","group":"Shop","kind":"https","target":"https://example.com/","tls_mode":"tls","interval_seconds":60,"timeout_seconds":10,"enabled":true,"notify_on_recovery":true}' \
  https://goup.example.com/prod/api/v1/monitors
```

Good to know:

- `PUT` replaces the whole monitor. Read it first, change the fields and send everything back; leaving out `enabled` pauses the monitor. `id` may stay in the body and is ignored. Pausing closes an open incident at the update time without sending a recovery notification.
- `cert_warning_days` (1 to 365, default 7) is the one exception: a `PUT` without it keeps the stored value.
- For `heartbeat` monitors, `timeout_seconds` is the grace period. An explicit `0` is valid; an omitted field defaults to `300` seconds on both POST and PUT. As with other fields except `cert_warning_days`, PUT does not preserve an omitted heartbeat grace value. Other monitor kinds keep the 5-second default for omitted or non-positive values.
- `executor_ref` must name an existing remote node when `executor_kind` is `remote`; otherwise the answer is `400`. The import page instead lets such monitors run locally and says how many.
- Unknown fields are rejected with `400` and named in the error, so typos do not go unnoticed. New response fields may be added at any time; clients should ignore fields they do not know.
- Errors from the API are JSON: `{"error":"..."}`. `401` means the token is missing, invalid or lacks the scope. `429` follows repeated failed attempts from one address and carries `Retry-After`.

## Prometheus metrics

`GET /{slug}/metrics` serves tenant metrics in the Prometheus text exposition format (0.0.4). The endpoint requires a bearer token:

1. In **Settings → Status & metrics → API tokens for metrics** a tenant admin creates a token. It is shown once; only its SHA-256 hash is stored. Tokens can be revoked at any time.
2. Add a scrape job:

```yaml
scrape_configs:
  - job_name: goup-acme
    scheme: https
    metrics_path: /acme/metrics
    authorization:
      type: Bearer
      credentials: goup_xxxxxxxxxxxxxxxx   # or credentials_file: /etc/prometheus/goup.token
    static_configs:
      - targets: ["goup.example.com"]
```

(Older Prometheus versions use `bearer_token` / `bearer_token_file` instead of `authorization`.)

Exposed series, labelled with `monitor`, `monitor_id`, `kind` and `group`:

| Metric | Meaning |
| --- | --- |
| `goup_monitor_up` | 1 for up/degraded, 0 for down (absent without a verdict) |
| `goup_monitor_status{status=...}` | one-hot: `up`, `degraded`, `down`, `unknown`, `paused` |
| `goup_monitor_latency_milliseconds` | latency of the last up/degraded check |
| `goup_monitor_cert_expiry_timestamp_seconds` | certificate expiry (Unix time), if known |
| `goup_monitor_uptime_ratio{window="24h\|7d\|30d"}` | uptime ratio 0-1 from the hourly rollups |
| `goup_monitor_paused`, `goup_monitor_muted` | 1 if the monitor is paused / muted |
| `goup_monitor_in_maintenance` | 1 while a maintenance window covers the monitor |
| `goup_monitor_last_check_timestamp_seconds` | time of the last check |
| `goup_build_info{version=...}` | build information |

Repeated requests with an invalid token are rate limited per client IP (HTTP 429). Monitor targets and hosts are never part of the output.

### Process-level metrics

Process observability (goroutines, memory stats, open DB count, remote-node last-seen summary, notification retry queue depth) is available separately so it does not conflict with tenant `/{slug}/metrics`:

| Endpoint | Access |
| --- | --- |
| `GET /admin/system/metrics` | Control-plane admin session required |
| `GET /metrics-internal` | Unauthenticated, loopback peers only |

Every HTTP response also includes `X-Request-ID` (accepted from the client or generated). Request logs include that ID when present.
