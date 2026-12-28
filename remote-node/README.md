# GoUp Remote Node Agent

This folder documents the **Remote Node Agent** that is part of the same GoUp repository.

## What problem this solves

Some checks must run inside private networks that the main GoUp instance (Control Plane) cannot directly reach.

The Remote Node Agent runs in that internal network, executes assigned monitors (for example internal DNS, APIs, containers), and sends encrypted results back to the Control Plane.

## How the connection to the Control Plane works

The design is intentionally simple and firewall-friendly:

- The Remote Node opens **outbound HTTPS only**.
- The Control Plane never needs to open an inbound connection to the Remote Node.
- Communication is based on a **bootstrap + poll + report** cycle.

### 1) Bootstrap (initial trust)

The agent starts with:

- `REMOTE_NODE_ID`
- `REMOTE_NODE_BOOTSTRAP_KEY`
- `REMOTE_NODE_CONTROL_PLANE_URL` (base URL, for example `https://example.com`; must be `https://` unless it points at `localhost`/`127.0.0.1` or `GOUP_REMOTE_NODE_ALLOW_INSECURE=true` is set)

It authenticates once against the Control Plane bootstrap endpoint and receives a short-lived access token.

### 2) Poll (get work)

At a fixed interval (`REMOTE_NODE_POLL_SECONDS`, default 20s; the server can override it via `poll_interval_seconds`, clamped to a minimum of 5s), the agent calls `/node/poll` using the current access token.

The poll response contains:

- monitor assignments for this node
- token rotation data (new short-lived token)
- the effective poll interval
- per monitor (optional, newer control planes): `retry_count`, `retry_interval_seconds` and `cert_warning_days` — when absent, the agent keeps its previous behavior (no retries, default certificate warning threshold)

If a poll fails with 5xx/429 or a network error, the agent backs off exponentially (up to 5× the base interval, honoring a server `Retry-After` header) and resets the backoff after the next successful poll. On a 401 the agent re-authenticates via bootstrap once and retries the missed poll with the fresh token.

If the control plane rejects bootstrap with 401/403 (node deleted or bootstrap key rotated/invalid), the agent exits with a clear error instead of retrying in an endless loop.

### 3) Execute + Report (send results)

The agent executes assigned checks locally (checks that neither set a timeout get the same 60s default as the local runner) and sends **batched** results to `/node/report`:

- Results are collected in memory and flushed once per scheduler tick in batches of at most **100 results per request** (the control-plane limit).
- If a flush fails (network error, 5xx), results stay in a bounded in-memory pending buffer (capacity 100, FIFO; on overflow the oldest result is dropped with a warning) and are re-sent on the next tick — transient outages no longer leave silent gaps in your SLA history.
- The agent evaluates the report response (`accepted`/`received`/`rejected`, where provided) and logs a warning — escalating to an error across consecutive cycles — when the control plane accepts none of the sent results.
- The control plane processes one report per node at a time with bounded, context-aware waiting. A retry whose `monitor_id` and `checked_at` are already stored is acknowledged as accepted, so the agent drops it without another result row or alert.

### Optional persistent result spool

The pending buffer is in memory by default, so a hard crash can lose up to 100 buffered results. `REMOTE_NODE_DATA_DIR` enables a persistent spool of unsent results:

| Variable | Purpose |
|---|---|
| `REMOTE_NODE_DATA_DIR` | Directory for the persistent pending-results spool (`pending-results.spool`, JSONL). Empty (default) = in-memory buffer only, exactly as before. |

When set, the agent appends every buffered result to `<REMOTE_NODE_DATA_DIR>/pending-results.spool` (one JSON object per line), reloads the still-pending entries into the buffer on startup (buffer capacity applies; overflow is dropped oldest-first with a warning), and prunes the sent entries after a report batch was accepted (HTTP 2xx) by rewriting the file atomically. Invalid lines are skipped with a warning. On any spool I/O error the agent logs a warning and degrades to in-memory-only mode — the spool never takes the agent down.

On shutdown (SIGTERM/SIGINT) the agent waits up to 5s for in-flight checks and performs a final report flush. Results that finished before shutdown are delivered; checks interrupted by shutdown are discarded instead of being reported as down.

The Control Plane stores those results in the same internal flows used for local checks:

- results
- states
- incidents
- notifications

## Authentication and transport security

- **TLS is required** for all traffic.
- **mTLS is optional** and additive to bootstrap-key / bearer-token auth.
- Access tokens are short-lived and rotated regularly (on poll responses).
- Bootstrap keys and tokens are encrypted at rest in the Control Plane database.

### TLS vs. mTLS in one sentence

- TLS: only the server proves its identity.
- mTLS: server and client both present certificates.

### Optional mTLS

Mutual TLS lets the control plane verify a client certificate on `/node/bootstrap`, `/node/poll`, and `/node/report`. Token auth is unchanged; mTLS is an extra transport check.

**Control plane** (GoUp must terminate TLS for client-cert verification to apply):

| Variable | Purpose |
|---|---|
| `GOUP_TLS_CERT_FILE` / `GOUP_TLS_KEY_FILE` | Server certificate so GoUp listens with HTTPS (`ListenAndServeTLS`) |
| `GOUP_REMOTE_NODE_MTLS_CA_FILE` | PEM CA used to verify remote-node client certificates |
| `GOUP_REMOTE_NODE_MTLS_REQUIRE` | When `true`, `/node/*` requires a verified client certificate |

When the CA file is set, the HTTP server uses `VerifyClientCertIfGiven` so the UI still works without a browser client cert. Require mode is enforced only on the three `/node/*` API paths.

**Remote node agent:**

| Variable | Purpose |
|---|---|
| `REMOTE_NODE_TLS_CERT_FILE` / `REMOTE_NODE_TLS_KEY_FILE` | Client certificate presented to the control plane |
| `REMOTE_NODE_TLS_CA_FILE` | Optional PEM CA to verify the control-plane server certificate |

Example agent env additions:

```bash
REMOTE_NODE_TLS_CERT_FILE=/certs/node.crt
REMOTE_NODE_TLS_KEY_FILE=/certs/node.key
# REMOTE_NODE_TLS_CA_FILE=/certs/server-ca.crt
```

## Repository components

- Agent binary: `cmd/remote-node/main.go`
- Agent logic: `internal/remotenode/agent.go`
- Control Plane API + UI: `internal/httpserver/remote_node_handlers.go`, `internal/httpserver/server.go`, `web/templates/dashboard.tmpl`
- Persistence: `internal/store/sqlite/remote_node_store.go` and monitor executor fields in the tenant DB

## Quick start

1. In the tenant dashboard (admin), create a Remote Node.
2. Copy the generated values:
   - `REMOTE_NODE_ID`
   - `REMOTE_NODE_BOOTSTRAP_KEY`
   - `REMOTE_NODE_CONTROL_PLANE_URL` as the **base URL** of your GoUp instance (for example `https://example.com`, not `.../node/bootstrap`)
3. Start the container with these environment variables.

Example:

- `GOUP_MODE=remote-node`
- `REMOTE_NODE_CONTROL_PLANE_URL=https://example.com`
- `REMOTE_NODE_ID=rn_xxx`
- `REMOTE_NODE_BOOTSTRAP_KEY=...`
- `REMOTE_NODE_POLL_SECONDS=20`

Important:

- The container image includes both server and agent.
- By default it starts the regular GoUp server.
- Set `GOUP_MODE=remote-node` to run the agent.

If `.../node/bootstrap` is configured by mistake, the agent normalizes it to the base URL automatically.

For ICMP monitors, the container also needs `NET_RAW` (Compose: `cap_add: [NET_RAW]`).

## Monitor assignment

When at least one Remote Node exists, the monitor form shows an **Execution** field:

- Control Plane (local)
- Remote: `<node_id>`

Only monitors with executor `remote:<node_id>` are executed by that agent.

## Heartbeat and offline status

- `last_seen_at` is updated on poll/report.
- The UI shows ONLINE/OFFLINE based on configured heartbeat timeout.
- This status can be used for inactivity alerting.

## Bootstrap key rotation

- You can rotate the bootstrap key per node in the tenant dashboard.
- Rotation ends the access of the running node at once: its access token is rejected, and its next bootstrap with the old key fails and the agent exits.
- Give the new key to the node (the dialog shows the matching environment variables) and start it again; only the new key can bootstrap future sessions.
