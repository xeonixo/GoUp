<p align="center">
  <img src="assets/logo_goup_github.png" alt="GoUp" width="220">
</p>

<p align="center">
  Self-hosted uptime monitoring for teams and customers.<br>
  One Go process with SQLite, no database server.
</p>

<p align="center">
  <a href="https://github.com/xeonixo/GoUp/releases"><img src="https://img.shields.io/github/v/release/xeonixo/GoUp?label=release" alt="Latest release"></a>
  <a href="https://go.dev"><img src="https://img.shields.io/badge/Go-1.26-00ADD8?logo=go" alt="Go 1.26"></a>
  <a href="https://ghcr.io/xeonixo/goup"><img src="https://img.shields.io/badge/Docker-amd64%20%7C%20arm64-2496ED?logo=docker" alt="Docker image for amd64 and arm64"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-you-can-monitor">Monitor types</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="docs/roadmap-1.0.md">Road to 1.0 (German)</a>
</p>

![GoUp dashboard on desktop and phone, showing one monitor down and one with an expiring certificate](docs/images/hero.png)

GoUp checks your services, keeps their history and tells you when something changes. Each team, customer or environment gets its own tenant with separate data, users and status page.

## Why GoUp

- **Little to operate.** One container and a data directory. No Postgres, no Redis, no message queue.
- **Built for more than one team.** Every tenant has its own database file, users and login providers.
- **Reaches private networks.** A small agent runs checks on site and only needs outbound HTTPS.
- **Quiet when it should be.** Confirmation after several failures, maintenance windows, mute, quiet hours and routing by group or monitor.

![Create dialog with a live test result: up, 70 ms, certificate valid for 58 days](docs/images/test.png)

![Monitor page with uptime for four periods, 90 days of availability and a latency chart](docs/images/history.png)

![Public status page with an outage, a planned maintenance window and 90-day bars](docs/images/status.png)

<sub>Screenshots show fictional demo data.</sub>

## What you can monitor

| Area | Checks |
|---|---|
| Web | HTTP and HTTPS with status, text, headers and JSONPath; TLS certificates; Prometheus queries; gRPC health |
| Network | TCP, ping (ICMP), UDP (DNS and NTP) |
| DNS and domains | DNS records, encrypted DNS (DoH, DoT, DoQ, DoH3), domain expiry via WHOIS |
| Mail | SMTP and IMAP, with TLS or STARTTLS |
| Jobs | Heartbeat URLs for cron jobs and backups |

## What else is included

| Area | Details |
|---|---|
| Alerts | Email, Matrix, signed webhooks and Web Push, with optional outage reminders |
| Access | Local users, OIDC per tenant, TOTP for the control-plane admin; roles `admin`, `operator` and `viewer` |
| Status page | Optional per tenant, with branding, custom domain, incidents, feed and email subscriptions |
| Reports | Uptime, incidents and recovery times with CSV export |
| Automation | JSON API with scoped tokens, Prometheus metrics, monitor import and export |
| Operations | Online backup, key rotation, audit log, health endpoints |
| Interface | English and German, light and dark, installable on phones |

## Quick start

You need Docker with Compose. The supplied [docker-compose.yml](docker-compose.yml) creates an IPv6 network and sets fixed addresses, so check its network and port settings first.

**1. Get the files**

```bash
git clone https://github.com/xeonixo/GoUp.git
cd GoUp
cp .env.example .env
```

**2. Set three different keys in `.env`**

Run `openssl rand -hex 32` once for each key. GoUp does not start with the placeholders.

```dotenv
GOUP_BASE_URL=http://localhost:8080
GOUP_SESSION_KEY=<first key>
GOUP_SSO_SECRET_KEY=<second key>
GOUP_CONTROL_PLANE_ADMIN_KEY=<third key>
```

**3. Start GoUp**

On Linux, make the data directory writable for the container user first:

```bash
mkdir -p data && sudo chown -R 100:101 data
```

```bash
docker compose up -d
docker compose logs goup | grep "SETUP PENDING"
```

The log line contains the one-time setup token.

**4. Create the admin, a tenant and a user**

1. Open <http://localhost:8080/admin/setup>, enter the token and create the admin account.
2. Under **Tenants**, create a tenant, for example with the slug `prod`.
3. Add a local user or an OIDC provider to that tenant.
4. Sign in at <http://localhost:8080/prod/> and choose **+ Monitor**.

A new tenant starts running checks within about 30 seconds.

**Before you go public**, put GoUp behind HTTPS, set `GOUP_BASE_URL` to the public address and configure `GOUP_TRUSTED_PROXIES`. See [Running behind a reverse proxy](docs/configuration.md#running-behind-a-reverse-proxy).

## How it works

```mermaid
flowchart LR
  subgraph server[GoUp server]
    ui[Web UI and API]
    runner[Check runner per tenant]
    control[(Control plane DB)]
    tenants[(One DB per tenant)]
  end
  user[Team or customer] --> ui
  ui --> control
  ui --> tenants
  runner --> tenants
  runner --> public[Reachable services]
  runner --> alerts[Email, Matrix, webhooks, Web Push]
  agent[Remote node] -- outbound HTTPS --> ui
  agent --> private[Private network]
```

The control plane stores tenants, users, login providers and shared settings. Monitors and their results stay in the tenant's own SQLite file.

To check services in a network GoUp cannot reach, create a remote node in the UI and start the same image there with `GOUP_MODE=remote-node`. The [remote node guide](remote-node/README.md) has the details.

## Documentation

| Page | Content |
|---|---|
| [Configuration](docs/configuration.md) | Environment variables, keys, login, OIDC, reverse proxy |
| [Monitors and status pages](docs/monitors.md) | Target formats, heartbeat, encrypted DNS, maintenance windows, status page |
| [Notifications](docs/notifications.md) | Email, Matrix, webhook payload and signature, outage reminders |
| [API and metrics](docs/api.md) | JSON API, tokens, Prometheus |
| [Operations](docs/operations.md) | Updates, health endpoints, backup and restore, key rotation, ping permissions |
| [Upgrading and compatibility](docs/upgrading.md) | From 0.x to 1.0, breaking changes, image tags, what stays stable |
| [Remote nodes](remote-node/README.md) | Agent setup and variables |
| [Security policy](SECURITY.md) | Supported versions, reporting a vulnerability |

## Development

```bash
go build -o /tmp/goup ./cmd/goup
go test ./...        # quick check
scripts/test.sh      # everything GitHub Actions checks
```

`scripts/test.sh` runs vet, race tests, govulncheck and a browser smoke test (needs Chrome). With Docker running, it also tests installation, restore and upgrade with Docker Compose. `scripts/test.sh go`, `browser` or `docker` runs one part.

The server starts in [cmd/goup](cmd/goup), the agent in [cmd/remote-node](cmd/remote-node). Templates and assets in [web](web) are embedded in the binary.

GoUp is still before 1.0, so details may change between minor versions. The [1.0 plan (German)](docs/roadmap-1.0.md) lists what is left.

## License

[MIT](LICENSE). Pull requests are welcome.
