# Configuration

[← Back to the README](../README.md)

## Configuration reference

Configuration is provided through environment variables, typically via `.env` and Docker Compose.

### Core settings

| Variable | Default | Description |
|---|---|---|
| `GOUP_ADDR` | `:8080` | Bind address for the HTTP server |
| `GOUP_BASE_URL` | `http://localhost:8080` | External base URL used for CSRF validation, OIDC callbacks, and generated links. Scheme, host and optional port only: GoUp cannot run below a path such as `/goup`. With a path it logs an error at startup and links in mails and SSO logins do not work |
| `GOUP_DATA_DIR` | `/data` | Directory containing all SQLite database files |
| `GOUP_CONTROL_DB_PATH` | `$GOUP_DATA_DIR/controlplane.db` | Path of the control-plane database |
| `GOUP_LOG_LEVEL` | `info` | Log level: `debug`, `info`, `warn`, `error` |
| `GOUP_LOG_FORMAT` | `text` | Log format: `text` or `json` (structured `slog` JSON handler) |
| `GOUP_MONITOR_WORKERS` | `4` | Maximum number of local monitor checks running concurrently, per tenant. See [How many monitors](operations.md#how-many-monitors) |
| `GOUP_TRUSTED_PROXIES` | _(empty)_ | Comma separated CIDRs/IPs of reverse proxies whose `X-Forwarded-For`, `X-Real-IP` and `X-Forwarded-Proto` headers are trusted. See [Running behind a reverse proxy](#running-behind-a-reverse-proxy). |
| `GOUP_SETUP_TOKEN` | _(random)_ | Token required for the initial `/admin/setup` form. If unset, a random token is generated at startup and written to the server log while setup is pending. |
| `GOUP_MONITOR_ALLOW_PRIVATE` | `true` | Allow monitors to reach private/loopback networks. Cloud metadata addresses (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`) are always blocked. **Set to `false` when hosting untrusted tenants** — tenant users could otherwise probe your internal network. The server logs a warning at startup when this stays enabled on a non-loopback bind. |
| `GOUP_ALLOW_PRIVATE_INTEGRATIONS` | `false` | Allow the Matrix homeserver URL and OIDC issuer URLs to point at private/loopback addresses. Default is public https only (SSRF protection). **Set to `true` if your Keycloak/Matrix runs on your LAN.** |
| `GOUP_AUDIT_RETENTION_DAYS` | `90` | How long control-plane `audit_events` are retained before maintenance prunes them |
| `GOUP_REMOTE_NODE_ALLOW_INSECURE` | `false` | Remote-node agent only: permit a plain `http://` control-plane URL (otherwise https is required, except `localhost`/`127.0.0.1`). |

### Security-related settings

| Variable | Description |
|---|---|
| `GOUP_SESSION_KEY` | Required HMAC key for tenant session cookies and password-reset tokens. |
| `GOUP_SSO_SECRET_KEY` | Required encryption key for stored secrets, including OIDC client secrets, TOTP secrets, notification secrets, and remote-node secrets. |
| `GOUP_SSO_SECRET_KEY_PREVIOUS` | Optional previous SSO encryption key used only while rotating to a new `GOUP_SSO_SECRET_KEY`. Prefer this over relying on the legacy session-key decrypt fallback. |
| `GOUP_CONTROL_PLANE_ADMIN_KEY` | Required HMAC key for control-plane admin cookies under `/admin/*`. |
| `GOUP_AUTH_MODE` | Only needed as `oidc`, which registers the optional global provider (`GOUP_OIDC_*`) for the default tenant. `disabled` (default) and `local` have no effect, are deprecated and stay accepted. Tenant pages always require a login. |
| `GOUP_OIDC_ISSUER_URL`, `GOUP_OIDC_CLIENT_ID`, `GOUP_OIDC_CLIENT_SECRET` | Optional global OIDC provider, only used with `GOUP_AUTH_MODE=oidc`. Set all three or none. |
| `GOUP_TLS_CERT_FILE`, `GOUP_TLS_KEY_FILE` | Optional certificate and key so that GoUp serves HTTPS itself. Set both or none. |
| `GOUP_REMOTE_NODE_MTLS_CA_FILE`, `GOUP_REMOTE_NODE_MTLS_REQUIRE` | Optional client certificates for remote nodes. See [Optional mTLS](../remote-node/README.md#optional-mtls). |

All three keys must be at least 32 characters, must be different from each
other and must not be the `replace-with-...` placeholders from the example
file. GoUp refuses to start otherwise and prints which key is invalid.

Generate each key independently with 32 random bytes encoded as hex:

```bash
openssl rand -hex 32
```

Example `.env` values:

```env
GOUP_SESSION_KEY=1f2d8c3b9a4e6f00112233445566778899aabbccddeeff001122334455667788
GOUP_SSO_SECRET_KEY=9c7e1a5b3d2f4c6e8899aabbccddeeff00112233445566778899aabbccddeeff
GOUP_CONTROL_PLANE_ADMIN_KEY=6b8d0f2a4c1e3d5f77889900aabbccddeeff00112233445566778899aabbcc
```

Keep these values stable across restarts and backups. Do not reuse the same
value for multiple keys. If keys are added or changed after GoUp has already
stored data, the effects are:

- Changing `GOUP_SESSION_KEY` invalidates existing tenant session cookies and password-reset tokens.
- Changing `GOUP_SSO_SECRET_KEY` can make encrypted stored secrets unreadable unless you set `GOUP_SSO_SECRET_KEY_PREVIOUS` to the old key and run `goup rekey-secrets` (or the Admin → System rekey action) before removing the previous key.
- Changing `GOUP_CONTROL_PLANE_ADMIN_KEY` invalidates current control-plane admin cookies; admins can log in again.

Treat key loss as credential loss for encrypted secrets stored in the database.

## Authentication model

GoUp separates **control-plane administration** from **tenant access**.

### Control-plane admin

The admin area under `/admin/*` has its own login independent of tenant users.

- Initial setup: `/admin/setup`
- Login: `/admin/access`
- TOTP management: `/admin/security`

### Tenant authentication

Authentication is configured per tenant.

| Tenant state | Result |
|---|---|
| No auth providers or tenant users configured | No tenant login is available |
| Local users configured | Sign in with username and password |
| OIDC provider configured | Sign in via the configured OIDC provider |
| Both configured | The tenant login page offers both options |

Auth providers are managed in the admin UI under **Tenants → Providers**. Local users are managed under **Tenants → Users**.

### OIDC / Authentik note

For an OIDC provider such as Authentik:

- **Issuer URL** must match the OpenID Connect issuer
- **Redirect URI** must point to `https://your-domain/{tenantSlug}/auth/callback`

### OIDC access policy

Each OIDC provider has a *role for new users* (default `viewer`), optional
*allowed email domains* and optional *allowed groups* (matched against the
`groups` claim). Groups are split at commas, semicolons and newlines only, so
group names may contain spaces. Email domains keep accepting spaces as
separators too. Policy checks use the ID token's email and groups claims, never
the editable profile address. When **Require a verified email** is enabled,
`email_verified` must be present and true. Existing members keep their role on
later logins. Users removed from a tenant are blocked
(not deleted) so they cannot silently rejoin via SSO; use "Re-add" in the user
list to allow them again.

### Initial setup token

While no control-plane admin exists, `/admin/setup` requires a setup token:
either `GOUP_SETUP_TOKEN` or the random token printed to the log at startup
(`CONTROL-PLANE SETUP PENDING`). This prevents anyone who can reach a fresh
instance from claiming the admin account.

## Running behind a reverse proxy

GoUp validates `Origin` and `Referer` on state-changing browser requests against `GOUP_BASE_URL`. The bearer-token API (`/{slug}/api/v1`), remote-node and heartbeat endpoints are exempt.

That means:

- `GOUP_BASE_URL` must be set to the public external URL
- the reverse proxy must forward the correct `Host` header
- HTTPS deployments automatically enable secure cookies and HSTS behavior

Minimal Nginx example:

```nginx
location / {
  proxy_pass http://127.0.0.1:8080;
  proxy_set_header Host $host;
  proxy_set_header X-Real-IP $remote_addr;
  proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
  proxy_set_header X-Forwarded-Proto $scheme;
}
```

Set `GOUP_TRUSTED_PROXIES` to the address(es) of the proxy as seen by GoUp
(for example `GOUP_TRUSTED_PROXIES=172.19.27.1/32` or the Docker network CIDR).
Only then are forwarded headers used for the client IP (rate limits, login
lockouts, audit log, remote-node events) and for deciding that the connection
is HTTPS (`Secure` admin cookies, HSTS). The rightmost untrusted
`X-Forwarded-For` hop is used; IPv6 clients are rate-limited per `/64`.
Without `GOUP_TRUSTED_PROXIES` every client appears with the proxy's IP, so
a single attacker can lock out all users of a tenant; configure it.

Session cookies are marked `Secure` based on `GOUP_BASE_URL` (use an `https://`
base URL behind a TLS-terminating proxy).
