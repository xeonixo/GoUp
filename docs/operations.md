# Operations

[← Back to the README](../README.md)

## Health endpoints

```text
http://localhost:8080/healthz
http://localhost:8080/readyz
```

`/healthz` is a shallow liveness check: it only says that the process answers, so a busy, large or damaged database does not restart the container. `/readyz` also pings the control-plane DB, active tenant stores, and monitor runners (JSON `{"status":"ok"}` or `503` with reasons). It reports a nearly full disk and a tenant whose monitor results cannot be saved any more, for example on a full or read-only disk. While GoUp starts, `/healthz` is already `ok` and everything else answers `503`.

**Admin → System** shows the free space, the last maintenance run per database and which steps failed.

## Updating

Take a [backup](#backup) first: database migrations run automatically at startup, and going back to an older version is not supported without one.

```bash
docker compose pull
docker compose up -d
```

[Upgrading and compatibility](upgrading.md) lists breaking changes, image tags and the steps from 0.x to 1.0.

### Updating remote nodes

Update the GoUp server first, then the remote-node agents. Within a major version every older agent keeps working with a newer server, so agents can follow later and one at a time. This includes agents from 0.8.

If an agent uses a newer protocol than the server supports, the server refuses it and the agent logs "update the GoUp server first, then the remote node". An agent refused at startup exits after five attempts; with a restart policy, as in the supplied Compose example, it reconnects once the server has been updated.

## ICMP / ping requirements

ICMP checks require the container capability `NET_RAW`.

The provided Compose files already include that capability.

## Data storage

GoUp stores everything inside `GOUP_DATA_DIR` (`/data` in the container, `./data` on the host with the supplied Compose file).

| Path | Purpose |
|---|---|
| `controlplane.db` | Tenants, auth providers, users, admin account, SMTP settings, audit and operational metadata |
| `<tenant>.db` | Tenant-specific monitors, results, and notification events. The tenant `default` uses `goup.db`. |
| `icons/` | Uploaded and downloaded icons per tenant |
| `backups/` | Default target of the online backup |

The control plane stores the full path of each tenant database. **Admin → Tenants** shows it as **DB Path**. New tenants always get a file in `GOUP_DATA_DIR`; other paths only exist if someone changed them by hand.

### Missing or damaged database

GoUp never replaces a database with an empty one silently, because that would look like a tenant without monitors and hide that a restore is needed.

- A tenant database that is missing or **0 bytes** after it was used before is reported by `/readyz` (`503`). GoUp does not create a new file; restore the tenant from a backup.
- A damaged tenant database is named in the log and in `/readyz`. If only a history table is damaged (`notification_events`, `notification_retries`, `monitor_hourly_rollups`), GoUp rebuilds the database without those tables, keeps the damaged file as `<name>.corrupt-<time>` next to it and logs an error. Monitors, settings, rollups and raw results stay; the events and retries of that table are lost, and the hourly rollups are filled again from the raw results.
- Any other damage is reported with the file path. Restore from a backup. If the control plane or the primary tenant is affected, GoUp does not start.
- If `controlplane.db` is missing or empty while tenant databases exist, GoUp refuses to start: a new installation would monitor nothing and look healthy. Restore the control plane or set `GOUP_CONTROL_DB_PATH`.

A database that another process briefly locks is retried for up to a minute at startup instead of failing the start.

## Backup

Use the built-in online backup (SQLite `VACUUM INTO`) while GoUp is running. Do not copy live `.db`, `-wal` and `-shm` files.

```bash
docker compose exec goup goup backup
```

The command prints the new folder: `/data/backups/{YYYYMMDD-HHMMSS}/` (UTC) with `controlplane.db` and one file per tenant database. **Admin → System → Create online backup** does the same.

What you need to know:

- **The default target is on the same volume as the data.** Copy each backup to another machine. `goup backup -o <dir>` writes elsewhere, but `<dir>` must be a writable mount in the container.
- **Old backups are never deleted.** Remove them yourself, or the volume fills up.
- **Icons and `.env` are not included.** Save them separately.
- **A tenant whose database file is missing, empty or unreadable makes the command fail**; every such tenant is named in the error at the end. Everything else is still backed up. A new tenant has no database until someone opens it for the first time, so it is reported too.

Pack one backup together with the icons, using the folder name printed above:

```bash
sudo tar -C data -czf goup-backup.tar.gz backups/20261226-214446 icons
```

### Keys

The keys are only in `.env`, never in the backup. Store them in a password manager, not next to the backup: together they give access to all stored credentials.

| Lost key | Effect after a restore |
|---|---|
| `GOUP_SSO_SECRET_KEY` | Stored credentials are unreadable: admin TOTP, SMTP password, OIDC client secrets, webhook secrets, Matrix tokens and Web Push. **Nobody can sign in to the admin area.** See [Lost `GOUP_SSO_SECRET_KEY`](#lost-goup_sso_secret_key). |
| `GOUP_SESSION_KEY` | Tenant users must sign in again and open password-reset links stop working. Very old installations may also have credentials encrypted with this key. |
| `GOUP_CONTROL_PLANE_ADMIN_KEY` | The admin must sign in again |

Monitors, history, local tenant logins and API tokens do not depend on these keys.

### Automatic backup before a database upgrade

GoUp upgrades its databases at startup. Before it changes an existing one, it writes a complete copy to the `backups` directory next to that database, for example `/data/backups/controlplane.db.pre-upgrade-v0-20261226-214801.689.db`.

- Without that copy the database is not upgraded. It needs free space of about the database size plus 64 MiB.
- **This can take several minutes for large databases, and no checks run in the meantime.** GoUp shows a maintenance page, `/healthz` stays `ok` and `/readyz` reports `database upgrade in progress`. Heartbeat pings and remote-node reports get `503`; each remote node keeps its last 100 results and sends them later. Agents older than 0.9.2 can need up to 15 more minutes to reconnect after an interruption of more than five minutes; restarting the agent helps. The log names each database, its size and when its backup is done. Do not stop GoUp during this time.
- If an upgrade fails and is tried again after a restart, the first copy is kept and a single file ending in `-retry.db` is overwritten.
- These copies are never deleted automatically, not even when a tenant is purged. They hold the same sensitive data as the databases, so remove them once you no longer need them.

To return to the older version, use the backup made with `goup backup` before the update (see [Upgrading](upgrading.md)) and follow [Restore](#restore). The automatic pre-upgrade copies are only an additional safety net: only databases whose schema version changes get one, so use one only if its time stamp belongs to this upgrade, and never combine it with older copies of other databases.

GoUp refuses to open a database written by a newer version and names the file in the log. If this affects the control plane or the primary tenant, GoUp does not start. With any other tenant the rest keeps running and `/readyz` reports the problem. Versions up to 0.8 lack this check.

## Restore

A restore replaces the control plane and all tenants together. Tenants, users and monitors created after the backup are gone afterwards.

You need the backup folder and the `.env` file with the keys from that time. On a new machine, set up `docker-compose.yml` and `.env` first and put the backup into `data/backups/` and the icons into `data/icons/`. Use the same GoUp version as the backup or a newer one.

**1. Stop GoUp**

```bash
docker compose stop goup
```

**2. Move the current databases away and copy the backup in**

The data directory is only readable for the container user, so open a root shell in the Compose project folder:

```bash
sudo sh
```

Set `backup` to your folder and run the rest unchanged:

```bash
cd data
backup=backups/20261226-214446
old=replaced-$(date +%Y%m%d-%H%M%S)
mkdir "$old"
for f in *.db *.db-wal *.db-shm; do
  if [ -e "$f" ]; then mv "$f" "$old/"; fi
done
cp "$backup"/*.db .
```

The old `-wal` and `-shm` files must not stay behind. SQLite would apply the old `-wal` file to the restored database and bring back the state you want to get rid of, without an error.

**3. Only for tenants with their own database path**

If all databases are directly in `data/`, skip this step. The restored control plane lists the paths (needs `sqlite3` on the host):

```bash
sqlite3 -readonly controlplane.db "SELECT id, slug, db_path FROM tenants"
```

For each tenant with another path, move the old `.db`, `-wal` and `-shm` files there away and move the restored file from `data/` to that path. The backup names files after the original file name. If two tenants share a file name, the second one is called `<slug>.db`, or `tenant-<id>.db` if that is taken too.

`db_path` is a full path inside the container. If the data is mounted somewhere else than before, the paths no longer match, so keep the same mount.

**4. Fix the owner and leave the root shell**

```bash
chown -R 100:101 .
exit
```

`100:101` is the user `goup` in the image. Database files are only readable for their owner, so GoUp cannot open files that still belong to root. Do the same for database paths outside `data/`. Docker Desktop on macOS does not need this step.

**5. Start and check**

```bash
docker compose up -d
docker compose exec goup goup rekey-secrets --dry-run
curl -s http://localhost:8080/readyz
```

- `decryptable secrets: 0` means that `GOUP_SSO_SECRET_KEY` is wrong, unless you never stored any credentials (the admin's TOTP secret counts as one). Stop GoUp and correct `.env` before anyone saves settings.
- If some secrets cannot be decrypted, the command says how many and fails. Enter those credentials again.
- `/readyz` must say `ok`; right after the start this can take up to 30 seconds. If it reports `cannot be opened` for a tenant, its database file is missing, and the log names it. Copy the file from the backup and restart GoUp.
- Sign in to the admin area and **open every tenant**. GoUp only recognizes a missing database if it has opened that tenant with version 0.9.3 or newer before the backup. Otherwise it creates an empty one, and the tenant shows no monitors.

When everything works, delete the `replaced-...` folder.

### Lost `GOUP_SSO_SECRET_KEY`

GoUp starts normally with a wrong key, and `/readyz` reports `ok`. Local tenant logins, monitors and checks work. The admin login fails with "TOTP secret cannot be read", and notifications that need a stored credential are not delivered.

If you still have the right key, put it back. Anything encrypted with the wrong key in the meantime has to be entered again.

If the key is gone for good, stop GoUp, make a backup copy of `controlplane.db` and remove the unreadable TOTP secret as root on the host:

```bash
sqlite3 data/controlplane.db "UPDATE control_plane_admins SET totp_enabled = 0, totp_secret_ciphertext = ''"
chown 100:101 data/controlplane.db*
```

Start GoUp with a new key. The admin can now sign in with the password alone. Then:

1. Turn TOTP on again under `/admin/security`.
2. Enter the SMTP password and the OIDC client secrets again.
3. Delete each webhook and create it again. Replacing only the secret fails.
4. Ask users to enter their Matrix token again.
5. Rotate the VAPID keys under **Admin → System** and ask users to turn on Web Push again.

## How many monitors

With the default of 4 workers, one tenant can run about **2,000 checks per minute** if targets answer within 100 ms. Slow targets matter more than the number of monitors: a check that runs into its timeout blocks a worker for that long.

| Monitors, every 60 s | Targets that time out after 5 s | Checks done |
|---|---|---|
| 500 | none | 100 % |
| 2,000 | none | 99 % |
| 500 | 5 % | 100 % |
| 1,500 | 5 % | 44 % |

Measured with version 0.9.3 on two CPU cores and a local target. Plan for `monitors × average check duration ÷ interval` busy workers, with room for outages, when many checks time out at once. Raise `GOUP_MONITOR_WORKERS` if the log says `monitor checks delayed: worker capacity exhausted` or the backlog under **Admin → System** stays above 0. Up to version 0.9.2, only as many checks as there are workers started every 5 seconds: 48 per minute with 4 workers.

GoUp itself needs about 100 to 130 MB of memory. If you limit the container, allow at least 256 MB: the rest is used to cache the database, and without it every page reads from the disk again.

## Secret rekey

After rotating `GOUP_SSO_SECRET_KEY`, set `GOUP_SSO_SECRET_KEY_PREVIOUS` to the old value and re-encrypt stored secrets:

```bash
docker compose exec goup goup rekey-secrets --dry-run   # count decryptable rows
docker compose exec goup goup rekey-secrets             # rewrite ciphertext under the new primary key
```

Secrets that none of the keys can decrypt are left unchanged. The command then lists how many there are per table and exits with an error, after re-encrypting all others. Enter those credentials again.

Then remove `GOUP_SSO_SECRET_KEY_PREVIOUS`. The same rekey action is available under **Admin → System**.
