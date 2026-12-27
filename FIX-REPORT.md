# FIX-REPORT — area "nodes" (internal/app/remote_nodes.go, internal/remotenode, remote_node_*.go, tenant store manager, control-plane auth/providers/memberships/users, stale-result warning)

Clone: `/private/tmp/claude-501/s/481393862667/scratchpad/fix/nodes`, base `7d63213`, branch `main` (no push).
The previous session left one WIP commit; I reviewed it, made it compile and covered it with tests. It was split into three topic commits. Protocol v1 (features, assignment hash, gzip, telemetry) is untouched.

## WIP review (was 25 files, one commit, did not compile: tests called changed signatures, one template used an undefined `replace` function)

| Topic | Commit | What it does | Test (seen failing without the fix) |
|---|---|---|---|
| SSO identities were tied to the provider key, not the issuer | `21f94e6` | `user_identities.issuer` (migration adopts the provider's current issuer, control-plane schema 1→2); lookups and uniqueness by issuer; removed users stay blocked across providers of the same issuer; deleting a provider bumps session versions and drops its secret when the issuer changes; `OIDCSessionAllowed` ends sessions of a provider that disappeared or changed issuer; provider forms explain it and require the new secret. | `control_plane_issuer_test.go` (3 tests), each mutation-checked (issuer in lookup, secret drop, session bump, cross-provider block) |
| Last tenant admin could leave | `d3bbc9d` | store-level guard (`ErrLastTenantAdmin`) in role change, local-user update and removal, so all callers are covered; flash text DE/EN. | `control_plane_last_admin_test.go`, mutation-checked |
| Removed/demoted member's API tokens kept working silently | `d3bbc9d` | `api_tokens.created_by_user_id` (additive column), `CountAPITokensCreatedBy` (also matches legacy name), warning with count and link on the users pages. Tokens still keep working - the warning is the point. | `control_plane_user_tokens_test.go`, `user_tokens_warning_test.go` |
| Saving a local user re-enabled a deleted "Local Login" | `d3bbc9d` | `EnsureLocalAuthProvider`: only creating a local user turns it on, with a notice. | `TestEnsureLocalAuthProvider`, mutation-checked |
| Password trimmed inconsistently | `71c33db` | reset/change keep the password as typed; current password compared as typed, then trimmed as a legacy fallback. | `TestPasswordIsUsedExactlyAsEntered`, mutation-checked |

## Remaining findings of my area

| Finding | State | Commit / why not |
|---|---|---|
| Dead node while GoUp was down (or a monitor moved to a never-connecting node) keeps monitors green | **fixed** | `85e35b8`: a server sweep (every minute, 3 min startup grace) reads all active tenants' stores and marks an enabled monitor unknown when its last result is older than max(5× interval, 5 min), then warns tenant admins once per episode. It uses neither runner nor dispatcher, skips already-unknown monitors, maintenance windows and mutes, and handles results stamped into the future by a node clock. Tests `TestStaleMonitorWatchMarksGreenMonitorsUnknown`, `TestStaleMonitorWatchMarksFutureDatedResultStale` (hysteresis mutation-checked). |
| New bootstrap key must disconnect existing node tokens at once | **fixed** | `904abde`: the rotation UPDATE also clears current and previous access-token fingerprint/ciphertext/expiry. The running agent gets 401, fails to bootstrap with the old key and exits. Notice + `remote-node/README.md` say the node needs the new key. `TestBootstrapKeyRotationRevokesAccessTokens` (mutation-checked). |
| Disabled tenant kept accepting node results and mailing | **fixed** | `5ed3ab1`: `StoreForTenant` checks `active` before returning a cached store (also the default store), so poll and report are refused immediately; the heartbeat watch also skips nodes of inactive tenants instead of logging errors every 30 s. `TestDeactivatedTenantRejectsNodeResults` (mutation-checked). |
| Remote monitors never sent reminders | **fixed** | `de40e36`: the report path hands the dispatcher the snapshot (which has `remind_every_minutes`/`last_alert_at`) instead of the executor list, and reloads it after each accepted result so buffered results of one outage produce one reminder. `TestRemoteNodeReportSendsDueReminder` (both mutations checked). |
| A node that goes offline while GoUp is down still produces no *node-level* alert, and a restart can emit `status_online` without a preceding `status_offline` | **not done** | Its monitors are now covered by the stale sweep; a correct node-level seed from the last persisted event plus grace period is a separate change I did not want to rush next to the stale detection. Report only. |
| Failed "remote node offline" admin alerts are neither recorded nor retried | **not done** | The retry queue and the 429 contract are dispatcher-owned; adding a second queue here would duplicate it. Report only. |
| `TenantStoreManager` never closes the store of a deactivated/purged tenant (file stays open until restart) | **not done** | Closing a store that request handlers and in-flight node reports share needs a lifecycle/refcount design; a naive close while `StoreForTenant` returns cached handles would break running requests. Report only. |
| With `GOUP_AUTH_MODE=oidc`, a deleted `oidc-primary` comes back at every start | **not a bug** | It is the documented env-driven provider (`EnsureDefaultOIDCProvider`); deleting it while the env still demands OIDC is contradictory config. Left as is. |
| API/import accept a monitor assigned to a deleted node | not my area | Already fixed by the server agent (`f4bdc1e` in their clone). |

## Migrations

- Control-plane schema 1 → 2: `user_identities` is rebuilt with an `issuer` column and `UNIQUE(tenant_id, provider_key, issuer, provider_subject)`; existing rows adopt the issuer of their provider row (`''` if none). Backup-before-upgrade path is the existing one.
- `api_tokens.created_by_user_id INTEGER NOT NULL DEFAULT 0` added in place (0 = predates the column, matched by creator name when unambiguous).

## Behaviour changes users notice

- Monitors whose results stopped turn **unknown** in the UI/incidents and tenant admins get one warning per episode.
- The last unblocked admin cannot demote or remove themselves; the UI shows the reason in DE/EN.
- Removing/demoting a member with valid API tokens shows how many still work, with a link to revoke them.
- Rotating a bootstrap key disconnects the running node (agent exits, needs the new key).
- A deactivated tenant's nodes get errors and spool; nothing is stored or mailed for it until reactivation.
- Saving a local user no longer resurrects a deleted local login; only creating one does.
- Passwords with leading/trailing spaces now work for reset/change.
- Changing a provider's issuer requires the new client secret and signs out everyone who used the old issuer.

## Files outside my area touched (small)

- `internal/httpserver/i18n_flash.go`, `internal/httpserver/rendering.go`, `internal/httpserver/settings_handlers.go`, `internal/httpserver/settings_status_page.go` — only the user-management warning/flash wiring (no other agent owns these).
- `internal/httpserver/remote_node_api_handlers_test.go` restored to its base formatting (the base file is not gofmt-clean); only my new test is appended.
- Docs: `docs/documentation.md` (remote-node flow steps 7–8), `remote-node/README.md` (rotation).

## Not tested / open

- No browser check of the new notices (templates were rendered by the httpserver template tests).
- Stale monitors are **not** surfaced in `/readyz` or the dashboard hero; that needs the storage/UI areas. The safety net is the unknown status plus the admin warning.
- The agent binary was not run against a rotated key end to end; the store behaviour and the agent's existing 401-exit path are covered by tests/README only.
- A large worker backlog can briefly mark a monitor unknown once; the next completed result recovers it.

## Final gate results (as run, at HEAD `85e35b8` working tree + this report)

- `go build ./...` OK, `go vet ./...` OK.
- `go test -race -count=1 ./internal/app/` ok 6.9s
- `go test -count=1 ./internal/store/sqlite/` ok 4.3s
- `go test -count=1 ./internal/httpserver/` ok 17.2s
- `go test -count=1 ./internal/remotenode/` ok 3.4s
- `go test -count=1 ./internal/monitor/` ok 4.8s
- `go test -count=1 ./web/` (no test files)
- `gofmt -l` on changed files: only `internal/httpserver/remote_node_api_handlers_test.go`, which is also unformatted at base `7d63213` (verified on the base copy). Other unformatted files in the repo (`internal/config/config.go`, ...) were not touched.
- No processes started, no browser session opened.
