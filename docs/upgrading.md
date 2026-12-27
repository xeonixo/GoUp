# Upgrading and compatibility

[← Back to the README](../README.md)

## Upgrading from 0.x to 1.0

**1. Read the changes.** Go through [Breaking changes](#breaking-changes) and adjust API clients first.

**2. Back up.** Database migrations run automatically at startup, and going back to an older version is only possible with a backup.

```bash
docker compose exec goup goup backup
```

`goup backup` exists since 0.7.2; older versions ignore the argument and try to start a second server. There, copy the stopped data directory instead:

```bash
docker compose stop goup
sudo cp -a data data-before-1.0
```

Copy the backup, `data/icons` and `.env` to another machine. See [Backup](operations.md#backup) for what each of them contains.

**3. Choose the image tag.** The supplied `docker-compose.yml` uses `latest`, which also moves to the next major version. From 1.0 on you can choose a narrower tag:

| Tag | Moves to |
|---|---|
| `latest` | Every stable release |
| `1` | Every stable 1.x release (from 1.0 on) |
| `1.0` | Every stable 1.0.x release |
| `v1.0.0` | Never |
| `v1.0.0-rc.1` | Never; a release candidate does not move `latest`, `1` or `1.0` |

```yaml
image: ghcr.io/xeonixo/goup:1
```

**4. Update.**

```bash
docker compose pull
docker compose up -d
```

**5. Check.**

```bash
docker compose ps
docker compose logs --tail=50 goup
curl -s http://localhost:8080/readyz
```

`/readyz` must answer `{"status":"ok"}`. Then sign in to the admin area and to one tenant.

GoUp also copies each database by itself before it upgrades it, see [Automatic backup before a database upgrade](operations.md#automatic-backup-before-a-database-upgrade). That does not replace step 2: the copies are on the same volume and contain neither icons nor keys. With large databases the first start takes several minutes; GoUp shows a maintenance page until it is done. Do not restart it.

**6. Update remote nodes.** Agents from 0.8 keep working with the new server, so they can follow one at a time. Always update the server first, see [Updating remote nodes](operations.md#updating-remote-nodes).

### Restore history that 0.8.0 to 0.9.4 deleted

These versions delete hourly values older than 90 days. If your data is older than version 0.7.2, that was the only copy of the older history, and the 12-month view and the 365-day uptime start only about 30 days before you installed 0.7.2. Version 0.9.5 keeps the history, but cannot bring back what is already gone.

A backup from before the deletion still has it. If you came from 0.7 or older straight to 0.9, GoUp made one itself: `backups/<tenant>.db.pre-upgrade-v0-….db` in the data directory. For each tenant, stop GoUp, copy the current database, and add the missing days with the `sqlite3` tool (as root or the owner of the files). Days that exist are not changed, so you can repeat it:

```bash
docker compose stop goup
cp -p data/TENANT.db data/TENANT.db.before-restore
sqlite3 -bail data/TENANT.db <<'SQL'
ATTACH 'data/backups/BACKUP.db' AS b;
INSERT INTO monitor_daily_rollups (monitor_id, day_bucket, total_checks, up_checks, down_checks, degraded_checks, unknown_checks, maintenance_checks, latency_sum_ms, latency_min_ms, latency_max_ms, first_checked_at, last_checked_at)
SELECT h.monitor_id, substr(h.hour_bucket, 1, 10) || ' 00:00:00 +0000 UTC', sum(h.total_checks), sum(h.up_checks), sum(h.down_checks), sum(h.degraded_checks), sum(h.unknown_checks), sum(h.maintenance_checks), sum(h.latency_sum_ms),
  coalesce(min(CASE WHEN h.up_checks + h.degraded_checks > 0 THEN h.latency_min_ms END), 0), max(h.latency_max_ms), min(h.first_checked_at), max(h.last_checked_at)
FROM b.monitor_hourly_rollups h
JOIN main.monitors m ON m.id = h.monitor_id
JOIN b.monitors old ON old.id = m.id AND old.created_at = m.created_at
WHERE NOT EXISTS (SELECT 1 FROM main.monitor_daily_rollups d WHERE d.monitor_id = h.monitor_id AND d.day_bucket >= substr(h.hour_bucket, 1, 10) AND d.day_bucket < substr(h.hour_bucket, 1, 10) || '~')
GROUP BY h.monitor_id, substr(h.hour_bucket, 1, 10);
SELECT changes() || ' days restored';
SQL
docker compose start goup
```

### Going back

An older version is not supported on a database that a newer version has opened. Set the old image tag in `docker-compose.yml` and [restore the backup](operations.md#restore) you made before the update. Everything recorded since then is lost.

## Breaking changes

Changes since 0.8.0:

| Area | Before | Now | What to do |
|---|---|---|---|
| `/api/v1`: `POST` and `PUT` | Unknown fields were ignored | `400`, the error names the field | Remove or correct the field. `id` may stay in the body. |
| `/api/v1`: `limit` | Invalid values were ignored | `400` unless it is a positive number | Send a positive number or leave it out |
| `/api/v1`: errors | `401` and `429` were plain text, unknown paths redirected to the login page | Always JSON: `{"error":"..."}`, unknown paths are `404` | Adjust clients that read the error text or follow the redirect |
| Check results of heartbeat, `.de` WHOIS and one SMTP message | German | English, like all other results | Adjust filters that match the text of notifications or webhooks |
| `goup backup` | Tenants without a database file were skipped silently | The command fails and names them; the rest is saved | Check scripts that run backups |
| `/readyz` | Reasons contained the full error of a tenant database | A short note; details are in the server log | Adjust monitoring that reads the text |

Deprecated, but still accepted:

- `GOUP_AUTH_MODE=disabled` and `GOUP_AUTH_MODE=local` have no effect. Remove the variable unless you use `oidc`. Tenant pages always require a login.

## What stays stable from 1.0 on

Within 1.x, the following only changes by addition. Anything that breaks it waits for 2.0.

| Interface | Stable | Reference |
|---|---|---|
| JSON API | Paths, methods, scopes, field names and their meaning under `/{tenantSlug}/api/v1` | [API](api.md#json-api) |
| Environment variables | Names, accepted values and meaning of the documented variables | [Configuration](configuration.md), [remote nodes](../remote-node/README.md) |
| Webhooks | Payload fields, `event_type` values, `X-GoUp-*` headers and the `v1` signature | [Webhooks](notifications.md#webhooks) |
| Tenant metrics | Names, labels and units of the metrics at `/{slug}/metrics` | [Metrics](api.md#prometheus-metrics) |
| Monitor export | JSON files with `"version": 1` can be imported by every 1.x release | Export and import in the monitor list |

Additions can come with any release: new API fields and endpoints, webhook fields and event types, metrics, optional variables. Clients should ignore what they do not know.

Not covered:

- HTML pages, their URLs and form fields
- the database schema; use the API or the export instead of reading the files
- process metrics at `/admin/system/metrics` and `/metrics-internal`
- log messages and the wording of error texts
- everything in a release candidate

A security fix may need an exception. The release notes will say so.
