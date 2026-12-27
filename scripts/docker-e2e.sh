#!/usr/bin/env bash
# End-to-end test of the documented Docker Compose installation, backup,
# restore and upgrade, using the repository's own docker-compose.yml.
#
#   scripts/docker-e2e.sh                        build the image and test it
#   GOUP_IMAGE=ghcr.io/xeonixo/goup:v1.0.0 scripts/docker-e2e.sh   test that image
#   NO_DOCKER=1 scripts/docker-e2e.sh            only the HTTP, backup and restore
#                                                steps, with locally built binaries
#
# OLD_IMAGE  version to upgrade from, up to 0.8.x (default v0.8.0);
#            with NO_DOCKER=1 its tag is taken from the git repository
# E2E_PORT   host port (default: a free one)
# TMPDIR     must be shared with the Docker VM; Colima only shares $HOME
#
# Needs bash 3.2+, curl, jq, openssl and Docker with Buildx and Compose 2.24.4+
# (for "ports: !override"). On Linux it uses sudo where the documentation does.
# The Compose file has a fixed subnet (172.19.27.0/24), so this cannot run next
# to another GoUp installation that uses the same file.
# shellcheck disable=SC2015
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
NO_DOCKER=${NO_DOCKER:-}
OLD_IMAGE=${OLD_IMAGE:-ghcr.io/xeonixo/goup:v0.8.0}
RUN_ID=goup-e2e-$$-$RANDOM
TENANTS="alpha beta"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/goup-e2e.XXXXXX")
WORK=$(cd "$WORK" && pwd -P)
CURRENT="preparation"
BUILT_IMAGE='' SITE='' SERVER_PID='' AGENT_PID=''
unset COMPOSE_FILE COMPOSE_PROFILES
: >"$WORK/secrets"
: >"$WORK/cmd.log"

# --- output -----------------------------------------------------------------

step() { CURRENT=$1; printf '==> %s\n' "$1"; }
secret() { printf '%s\n' "$1" >>"$WORK/secrets"; }

redact() {
  sed -e '/^$/d' -e 's/[][\.*^$/]/\\&/g' -e 's/.*/s\/&\/***\/g/' "$WORK/secrets" >"$WORK/redact.sed"
  # These two can appear before the script has read them; 0.8 has the key in a URL.
  sed -E -e 's/(setup_token=|BOOTSTRAP_KEY(=|%3D))[A-Za-z0-9_-]*/\1***/g' -f "$WORK/redact.sed"
}

fail() { printf 'ERROR: %s\n' "$*" | redact >&2; exit 1; }

# Runs a command whose output only matters when something goes wrong.
quiet() { "$@" >>"$WORK/cmd.log" 2>&1; }

diagnostics() {
  printf '\nFAILED in step: %s\n' "$CURRENT"
  printf '\n--- command output ---\n'; tail -n 60 "$WORK/cmd.log"
  if [ -n "$SITE" ]; then
    printf '\n--- server state and log ---\n'; srv_state; srv_logs | tail -n 200
  fi
  if [ -d "$WORK/agent" ]; then
    printf '\n--- remote node state and log ---\n'; agent_state; agent_logs | tail -n 60
  fi
}

cleanup() {
  local status=$?
  trap - EXIT
  trap '' INT TERM
  set +e
  [ "$status" -eq 0 ] || diagnostics 2>&1 | redact >&2
  quiet agent_down
  quiet srv_down
  [ -z "$BUILT_IMAGE" ] || quiet docker image rm "$BUILT_IMAGE"
  cd /
  as_root rm -rf "${WORK:?}"
  exit "$status"
}

# --- server and remote node: Docker Compose, or plain processes ---------------

# The documentation uses sudo on Linux because the data belongs to 100:101.
as_root() {
  if [ -n "$NO_DOCKER" ] || [ "$(uname -s)" = Darwin ] || [ "$(id -u)" = 0 ]; then "$@"; else sudo "$@"; fi
}

if [ -z "$NO_DOCKER" ]; then
  INNER_PORT=8080 # as seen by the server itself
  AGENT_SERVER=goup:8080
  REMOTE_TARGET=172.19.27.2:8080 # the server's fixed address in the Compose file

  # Only the image, the host port and (by project name) the container name differ
  # from the supplied file. Its IPv6 network and fixed addresses stay as they are.
  srv_image() {
    cat >"$SITE/docker-compose.override.yml" <<YAML
services:
  goup:
    image: $1
    ports: !override
      - "127.0.0.1:$PORT:8080"
YAML
  }
  srv_up() { quiet docker compose up -d; wait_healthy; }
  srv_stop() { quiet docker compose stop goup; }
  srv_down() { [ -z "$SITE" ] || (cd "$SITE" && docker compose down --volumes --timeout 20); SITE=''; }
  # -T and /dev/null: there is no terminal in CI.
  srv_exec() { docker compose exec -T goup "$@" </dev/null; }
  srv_logs() { (cd "$SITE" && docker compose logs --no-color goup); }
  srv_inspect() { docker inspect -f "$1" "$(docker compose ps -aq goup)"; }
  srv_state() { (cd "$SITE" && docker compose ps -a && srv_inspect '{{json .State}}'); }

  wait_healthy() {
    local i state=''
    for ((i = 0; i < 180; i++)); do
      state=$(srv_inspect '{{.State.Status}} {{.State.Health.Status}} restarts={{.RestartCount}}')
      case $state in
        'running healthy restarts=0') return ;;
        'running starting restarts=0' | created*) sleep 1 ;;
        *) fail "container state: $state" ;;
      esac
    done
    fail "container is not healthy after 180 s: $state"
  }

  agent_compose() { (cd "$WORK/agent" && docker compose -p "$RUN_ID-agent" "$@"); }
  # The supplied example with the values a user fills in. Plain HTTP inside the
  # test network needs GOUP_REMOTE_NODE_ALLOW_INSECURE.
  agent_up() {
    mkdir -p "$WORK/agent"
    cp "$REPO/remote-node/docker-compose.remote-node.example.yml" "$WORK/agent/docker-compose.yml"
    cat >"$WORK/agent/docker-compose.override.yml" <<YAML
services:
  goup-remote-node:
    image: $1
    container_name: $RUN_ID-agent
    environment:
      REMOTE_NODE_CONTROL_PLANE_URL: http://$AGENT_SERVER
      GOUP_REMOTE_NODE_ALLOW_INSECURE: "true"
      REMOTE_NODE_ID: "$NODE_ID"
      REMOTE_NODE_BOOTSTRAP_KEY: "$NODE_KEY"
    networks: [server]
networks:
  server:
    external: true
    name: ${COMPOSE_PROJECT_NAME}_goup-network
YAML
    quiet agent_compose up -d
  }
  agent_down() {
    [ -d "$WORK/agent" ] || return 0
    agent_compose down --volumes --timeout 20
    rm -rf "${WORK:?}/agent"
  }
  agent_logs() { agent_compose logs --no-color; }
  agent_state() { agent_compose ps -a; }
else
  # Images are directories with the two binaries here.
  srv_image() { BIN=$1; }
  # Replaces the current (sub)shell: call it only in the background or in ( ).
  srv_env() {
    cd "$SITE"
    set -a
    # shellcheck disable=SC1091
    . ./.env
    GOUP_DATA_DIR=$DATA GOUP_ADDR=127.0.0.1:$PORT PATH=$BIN:$PATH
    exec "$@"
  }
  srv_up() {
    srv_env goup >>"$SITE/server.log" 2>&1 &
    SERVER_PID=$!
    wait_healthy
  }
  srv_stop() {
    [ -z "$SERVER_PID" ] || { kill "$SERVER_PID" && wait "$SERVER_PID"; } || true
    SERVER_PID=''
  }
  srv_down() { srv_stop; SITE=''; }
  srv_exec() { (srv_env "$@"); }
  srv_logs() { cat "$SITE/server.log"; }
  srv_state() { echo "process $SERVER_PID"; }
  wait_healthy() {
    local i
    for ((i = 0; i < 60; i++)); do
      kill -0 "$SERVER_PID" 2>/dev/null || fail "server process has exited"
      ! curl -fsS -o /dev/null "$BASE/healthz" 2>/dev/null || return 0
      sleep 1
    done
    fail "server does not answer"
  }
  agent_up() {
    mkdir -p "$WORK/agent"
    REMOTE_NODE_CONTROL_PLANE_URL=http://$AGENT_SERVER REMOTE_NODE_ID=$NODE_ID \
      REMOTE_NODE_BOOTSTRAP_KEY=$NODE_KEY "$1/remote-node" >>"$WORK/agent/log" 2>&1 &
    AGENT_PID=$!
  }
  agent_down() {
    [ -z "$AGENT_PID" ] || { kill "$AGENT_PID" && wait "$AGENT_PID"; } || true
    AGENT_PID=''
    rm -rf "${WORK:?}/agent"
  }
  agent_logs() { cat "$WORK/agent/log"; }
  agent_state() { echo "process $AGENT_PID"; }
fi

# --- HTTP -------------------------------------------------------------------

# http JAR PATH [curl arguments]: sets CODE and LOCATION, body in $WORK/body.
http() {
  local jar=$WORK/$1.jar path=$2 out
  shift 2
  touch "$jar"
  out=$(curl -sS --max-time 60 -o "$WORK/body" -w '%{http_code} %{redirect_url}' \
    -b "$jar" -c "$jar" -H "Origin: $BASE" "$@" "$BASE$path")
  CODE=${out%% *}
  LOCATION=${out#* }
}

# page JAR PATH: must be shown, not redirected to a login.
page() {
  http "$1" "$2"
  [ "$CODE" = 200 ] || fail "GET $2: HTTP $CODE $LOCATION"
}

# form JAR PATH REDIRECT_PATTERN [name=value ...]: submits a form that redirects.
form() {
  local jar=$1 path=$2 want=$3 field args
  shift 3
  args=(-X POST)
  for field in "$@"; do args+=(--data-urlencode "$field"); done
  http "$jar" "$path" "${args[@]}"
  case $LOCATION in *error=*) fail "POST $path: $LOCATION" ;; esac
  # shellcheck disable=SC2254
  case "$CODE $LOCATION" in "303 $BASE"$want) ;; *) fail "POST $path: HTTP $CODE $LOCATION" ;; esac
}

# api TENANT METHOD PATH [json]: answer in $WORK/body.
api() {
  local args
  args=(-X "$2" -H "Authorization: Bearer $(cat "$WORK/$1.token")")
  [ $# -lt 4 ] || args+=(-H 'Content-Type: application/json' --data "$4")
  http api "/$1/api/v1$3" "${args[@]}"
  case $CODE in 2??) ;; *) fail "$2 /$1/api/v1$3: HTTP $CODE $(head -c 300 "$WORK/body")" ;; esac
}

# The code of an authenticator app (RFC 6238) for a base32 secret.
totp() {
  local letters=ABCDEFGHIJKLMNOPQRSTUVWXYZ234567 key='' buf=0 bits=0 i before time counter='' mac offset
  for ((i = 0; i < ${#1}; i++)); do
    before=${letters%%"${1:i:1}"*}
    buf=$(((buf << 5 | ${#before}) & 0xfff)) bits=$((bits + 5))
    if ((bits >= 8)); then
      bits=$((bits - 8))
      key+=$(printf '%02x' $((buf >> bits & 0xff)))
    fi
  done
  time=$(printf '%016x' $(($(date +%s) / 30)))
  for ((i = 0; i < 16; i += 2)); do counter+="\\x${time:i:2}"; done
  mac=$(printf '%b' "$counter" | openssl dgst -sha1 -mac HMAC -macopt "hexkey:$key")
  mac=${mac##* }
  offset=$((16#${mac:39:1}))
  printf '%06d\n' $(((16#${mac:offset * 2:8} & 0x7fffffff) % 1000000))
}

wait_ready() {
  local i
  for ((i = 0; i < 90; i++)); do
    http none /readyz
    [ "$CODE" != 200 ] || break
    sleep 1
  done
  [ "$(cat "$WORK/body")" = '{"status":"ok"}' ] || fail "/readyz: HTTP $CODE $(cat "$WORK/body")"
}

last_result() { api "$1" GET "/monitors/$2/results?limit=1"; RESULT=$(jq -r '.results[0].id // 0' "$WORK/body"); }

# wait_result TENANT MONITOR AFTER: waits for a good result newer than AFTER.
wait_result() {
  local i
  for ((i = 0; i < 180; i++)); do
    api "$1" GET "/monitors/$2/results?limit=20"
    RESULT=$(jq -r --argjson after "$3" '[.results[] | select(.id > $after and .status == "up") | .id][0] // 0' "$WORK/body")
    [ "$RESULT" = 0 ] || return 0
    sleep 1
  done
  fail "no good result for monitor $2 of $1 after 180 s, last: $(jq -c '.results[0]' "$WORK/body")"
}

# create_monitor TENANT NAME KIND TARGET [node]: sets MONITOR.
create_monitor() {
  api "$1" POST /monitors "$(jq -n --arg name "$2" --arg kind "$3" --arg target "$4" --arg node "${5:-}" '
    {name: $name, group: "E2E", kind: $kind, target: $target, tls_mode: "none",
     interval_seconds: 15, timeout_seconds: 5, enabled: true, notify_on_recovery: true}
    + if $node == "" then {} else {executor_kind: "remote", executor_ref: $node} end')"
  MONITOR=$(jq -r .id "$WORK/body")
}

# --- steps shared by the fresh installation and the upgrade -------------------

# README, Quick start 1 to 3.
install_goup() {
  local session sso admin
  SITE=$WORK/$1
  mkdir "$SITE"
  cd "$SITE"
  export COMPOSE_PROJECT_NAME=$RUN_ID-$1
  if [ -n "$NO_DOCKER" ]; then DATA=$SITE/data; else DATA=/data; fi
  cp "$REPO/docker-compose.yml" .
  session=$(openssl rand -hex 32)
  sso=$(openssl rand -hex 32)
  admin=$(openssl rand -hex 32)
  secret "$session"; secret "$sso"; secret "$admin"
  sed -e "s|^GOUP_BASE_URL=.*|GOUP_BASE_URL=$BASE|" \
    -e "s|^GOUP_SESSION_KEY=.*|GOUP_SESSION_KEY=$session|" \
    -e "s|^GOUP_SSO_SECRET_KEY=.*|GOUP_SSO_SECRET_KEY=$sso|" \
    -e "s|^GOUP_CONTROL_PLANE_ADMIN_KEY=.*|GOUP_CONTROL_PLANE_ADMIN_KEY=$admin|" \
    "$REPO/.env.example" >.env
  mkdir -p data
  [ -n "$NO_DOCKER" ] || [ "$(uname -s)" = Darwin ] || as_root chown -R 100:101 data
  srv_image "$2"
  srv_up
}

# README, Quick start 3 and 4.
onboard() {
  local token t
  wait_ready # /healthz is already ok while GoUp still shows its startup page
  token=$(srv_logs | grep "SETUP PENDING" | sed -n 's/.*setup_token=\([0-9a-f]*\).*/\1/p' | tail -n 1)
  [ -n "$token" ] || fail "no setup token in the log"
  secret "$token"
  page setup /admin/setup
  TOTP_SECRET=$(sed -n 's/.*name="totp_secret"[^>]*value="\([A-Z2-7]*\)".*/\1/p' "$WORK/body")
  [ -n "$TOTP_SECRET" ] || fail "no TOTP secret on the setup page"
  PASSWORD=$(openssl rand -hex 16)
  secret "$TOTP_SECRET"; secret "$PASSWORD"
  form setup /admin/setup '/admin/access[?]notice=*' "setup_token=$token" username=admin "password=$PASSWORD" \
    "password_confirm=$PASSWORD" "totp_secret=$TOTP_SECRET" "totp_code=$(totp "$TOTP_SECRET")"
  admin_login

  for t in $TENANTS; do
    form admin /admin/tenants/save '/admin/tenants/*/edit[?]notice=*' "slug=$t" "name=Tenant $t" active=1
    TENANT_ID=${LOCATION#*/tenants/} TENANT_ID=${TENANT_ID%%/*}
    form admin "/admin/tenants/$TENANT_ID/local-users/save" '/admin/tenants/*/local-users[?]notice=*' \
      "login_name=$t-admin" "password=$PASSWORD" "email=$t@example.com" "display_name=$t admin" role=admin
    login "$t"
    http "$t" "/$t/settings/status-page/tokens/create" --data-urlencode name=e2e --data-urlencode scope=monitors:write
    sed -n 's/.*id="status-new-token".*value="\([^"]*\)".*/\1/p' "$WORK/body" >"$WORK/$t.token"
    [ -s "$WORK/$t.token" ] || fail "no API token for $t: HTTP $CODE $LOCATION"
    cat "$WORK/$t.token" >>"$WORK/secrets"
    create_monitor "$t" "$t ping" icmp 127.0.0.1
    PING=$MONITOR
    create_monitor "$t" "$t web" https "http://127.0.0.1:$INNER_PORT/healthz"
    printf '%s\n' "$MONITOR" >"$WORK/$t.monitor"
  done
}

# Logins always start without cookies.
admin_login() {
  : >"$WORK/admin.jar"
  form admin /admin/access '/admin/access[?]totp=1' username=admin "password=$PASSWORD"
  form admin /admin/access /admin/ "otp=$(totp "$TOTP_SECRET")"
  page admin /admin/tenants
}

login() {
  : >"$WORK/$1.jar"
  form "$1" "/$1/auth/local" "/$1/" "username=$1-admin" "password=$PASSWORD"
  page "$1" "/$1/"
}

# monitors TENANT: the monitors in a form that can be compared.
monitors() {
  api "$1" GET /monitors
  jq -S '[.monitors[] | {id, name, group, kind, target, interval_seconds, enabled, executor_kind, executor_ref}] | sort_by(.id)' "$WORK/body"
}

# Records monitors and one result of every tenant, and checks them later.
remember() {
  local t
  for t in $TENANTS; do
    wait_result "$t" "$(cat "$WORK/$t.monitor")" 0
    jq -c '[.results[] | {id, checked_at, status}] | last' "$WORK/body" >"$WORK/$t.result"
    monitors "$t" >"$WORK/$t.before"
  done
}

verify_remembered() {
  local t
  for t in $TENANTS; do
    monitors "$t" >"$WORK/$t.after"
    diff -u "$WORK/$t.before" "$WORK/$t.after" >&2 || fail "monitors of $t differ"
    api "$t" GET "/monitors/$(cat "$WORK/$t.monitor")/results?limit=500"
    jq -e --slurpfile old "$WORK/$t.result" '[.results[] | {id, checked_at, status}] | index($old) != null' "$WORK/body" >/dev/null ||
      fail "history of $t is lost"
    login "$t"
    grep -q "$t web" "$WORK/body" || fail "dashboard of $t does not show its monitor"
  done
  admin_login
  grep -q 'Tenant beta' "$WORK/body" || fail "admin area does not list tenant beta"
}

# docs/operations.md, Backup: sets BACKUP to the name of the new folder.
backup() {
  BACKUP=$(srv_exec goup backup 2>>"$WORK/cmd.log")
  BACKUP=${BACKUP##*/}
  [[ $BACKUP =~ ^[0-9]{8}-[0-9]{6}$ ]] || fail "unexpected output of goup backup: $BACKUP"
}

# doc_block FILE START: the first bash block that starts with START, so that the
# restore below runs what the documentation says and fails when that changes.
doc_block() {
  awk -v start="$2" '
    /^```bash$/ { inside = 1; block = ""; next }
    /^```$/ { if (inside && index(block, start) == 1) { printf "%s", block; found = 1; exit } inside = 0; next }
    inside { block = block $0 "\n" }
    END { exit !found }' "$REPO/$1" || fail "$1 has no bash block starting with: $2"
}

# --- preparation --------------------------------------------------------------

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
for tool in curl jq openssl; do command -v "$tool" >/dev/null || fail "$tool is missing"; done

PORT=${E2E_PORT:-}
while [ -z "$PORT" ]; do
  PORT=$((20000 + RANDOM % 12000))
  if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then PORT=''; fi
done
BASE=http://localhost:$PORT

if [ -n "$NO_DOCKER" ]; then
  INNER_PORT=$PORT AGENT_SERVER=127.0.0.1:$PORT REMOTE_TARGET=127.0.0.1:$PORT
  OLD_TAG=${OLD_IMAGE##*:}
  step "Build the working tree and $OLD_TAG"
  mkdir "$WORK/new" "$WORK/old" "$WORK/src"
  (cd "$REPO" && quiet go build -o "$WORK/new/" ./cmd/goup ./cmd/remote-node)
  git -C "$REPO" archive "$OLD_TAG" | tar -x -C "$WORK/src"
  (cd "$WORK/src" && quiet go build -o "$WORK/old/" ./cmd/goup ./cmd/remote-node)
  NEW_IMAGE=$WORK/new OLD_IMAGE=$WORK/old
elif [ -n "${GOUP_IMAGE:-}" ]; then
  NEW_IMAGE=$GOUP_IMAGE
else
  step "Build the image"
  NEW_IMAGE=$RUN_ID:test
  quiet docker buildx build --load -t "$NEW_IMAGE" "$REPO"
  BUILT_IMAGE=$NEW_IMAGE
fi

# --- 1. installation ------------------------------------------------------------

step "Install: start GoUp and wait until it is healthy"
install_goup install "$NEW_IMAGE"

step "Install: create the admin, two tenants with users, API tokens and monitors"
onboard

step "Install: both tenants run their checks and /readyz is ok"
remember
wait_ready

# --- 2. container ---------------------------------------------------------------

if [ -z "$NO_DOCKER" ]; then
  step "Container: user, capabilities, read-only root and network as in the Compose file"
  process=$(srv_exec grep -E '^(Uid|CapEff|CapBnd):' /proc/1/status | tr -s '\t\n' ' ')
  [ "$process" = 'Uid: 100 100 100 100 CapEff: 0000000000002000 CapBnd: 0000000000002000 ' ] ||
    fail "GoUp does not run as user 100 with NET_RAW only: $process"
  if docker compose exec -T -u 0 goup touch /probe >"$WORK/probe" 2>&1 </dev/null; then
    fail "the root filesystem is writable"
  fi
  grep -qi 'read-only' "$WORK/probe" || fail "unexpected: $(cat "$WORK/probe")"
  addresses=$(srv_inspect '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{.GlobalIPv6Address}}{{end}}')
  [ "$addresses" = '172.19.27.2 fdaa:19:27::2' ] || fail "unexpected addresses: $addresses"

  step "Container: ICMP monitor to 127.0.0.1 works through NET_RAW"
  api beta POST "/monitors/$PING/check-now"
  [ "$(jq -r .status "$WORK/body")" = up ] || fail "ICMP check: $(cat "$WORK/body")"
fi

step "Data: databases are only accessible to their owner"
[ -n "$(srv_exec find "$DATA" -name '*.db')" ] || fail "no databases in $DATA"
loose=$(srv_exec find "$DATA" \( -name '*.db*' ! -perm 600 \) -o \( -path "$DATA" ! -perm 700 \))
[ -z "$loose" ] || fail "wrong mode: $loose"

# --- 3. backup and restore --------------------------------------------------------

step "Backup: goup backup, packed together with the icons"
backup
as_root tar -C data -czf goup-backup.tar.gz "backups/$BACKUP" icons
packed=$(as_root tar -tzf goup-backup.tar.gz)
for name in controlplane alpha beta; do
  grep -qx "backups/$BACKUP/$name.db" <<<"$packed" || fail "$name.db is not in the backup"
done

step "Restore: first change alpha, delete beta and create another tenant"
api alpha GET "/monitors/$(cat "$WORK/alpha.monitor")"
api alpha PUT "/monitors/$(cat "$WORK/alpha.monitor")" "$(jq -c '.name = "changed"' "$WORK/body")"
api alpha DELETE "/monitors/$(jq '.[0].id' "$WORK/alpha.before")"
create_monitor alpha "after the backup" tcp "127.0.0.1:$INNER_PORT"
form admin "/admin/tenants/$TENANT_ID/purge" '/admin/tenants[?]notice=*'
form admin /admin/tenants/save '/admin/tenants/*/edit[?]notice=*' slug=gamma "name=Tenant gamma" active=1
page admin /admin/tenants
! grep -q 'Tenant beta' "$WORK/body" || fail "tenant beta still exists"
monitors alpha >"$WORK/alpha.after"
! cmp -s "$WORK/alpha.before" "$WORK/alpha.after" || fail "alpha was not changed"

step "Restore: stop, run the documented commands, start"
srv_stop
commands=$(doc_block docs/operations.md 'cd data' | sed "s|^backup=.*|backup=backups/$BACKUP|")
grep -qx "backup=backups/$BACKUP" <<<"$commands" || fail "the documented restore no longer sets backup="
if command -v sqlite3 >/dev/null; then
  # Step 3: all databases are directly in data/, so listing the paths is enough.
  commands+=$'\n'"$(doc_block docs/operations.md 'sqlite3 -readonly controlplane.db') >../paths"
fi
# Step 4, not needed on macOS.
[ -n "$NO_DOCKER" ] || [ "$(uname -s)" = Darwin ] ||
  commands+=$'\n'$(doc_block docs/operations.md 'chown -R 100:101 .')
as_root sh -ec "$commands"
[ ! -e paths ] || [ "$(grep -c "|$DATA/[a-z]*\.db\$" paths)" = 2 ] || fail "unexpected database paths: $(cat paths)"
srv_up

step "Restore: secrets are readable, /readyz is ok, old data and logins are back"
secrets=$(srv_exec goup rekey-secrets --dry-run 2>>"$WORK/cmd.log")
[[ $secrets =~ ^decryptable\ secrets:\ [1-9] ]] || fail "goup rekey-secrets --dry-run: $secrets"
wait_ready
verify_remembered
! grep -q 'Tenant gamma' "$WORK/body" || fail "tenant gamma was created after the backup but still exists"
quiet srv_down

# --- 4. upgrade and 5. remote node ------------------------------------------------

step "Upgrade: install the old version and create data"
install_goup upgrade "$OLD_IMAGE"
onboard

step "Remote node: the old agent reports to the old server"
form alpha /alpha/settings/remote-nodes/create '/alpha/settings/remote-nodes[?]*' name=e2e-node
page alpha "${LOCATION#"$BASE"}"
NODE_ID=$(sed -nE 's/.*REMOTE_NODE_ID=("|&#34;)?([A-Za-z0-9_-]+).*/\2/p' "$WORK/body" | head -n 1)
NODE_KEY=$(sed -nE 's/.*REMOTE_NODE_BOOTSTRAP_KEY=("|&#34;)?([A-Za-z0-9_-]+).*/\2/p' "$WORK/body" | head -n 1)
[ -n "$NODE_ID" ] && [ -n "$NODE_KEY" ] || fail "no remote node credentials on the page"
secret "$NODE_KEY"
create_monitor alpha "alpha remote" tcp "$REMOTE_TARGET" "$NODE_ID"
REMOTE=$MONITOR
agent_up "$OLD_IMAGE"
wait_result alpha "$REMOTE" 0

step "Upgrade: back up, switch to the new image and wait until healthy"
remember
wait_ready
backup
srv_image "$NEW_IMAGE"
# "docker compose pull" only makes sense for an image from a registry.
[ -n "$NO_DOCKER" ] || [ -n "$BUILT_IMAGE" ] || docker image inspect "$NEW_IMAGE" >/dev/null 2>&1 ||
  quiet docker compose pull
[ -z "$NO_DOCKER" ] || srv_stop
srv_up
wait_ready

step "Upgrade: monitors, history, logins and API tokens have survived"
verify_remembered

step "Upgrade: every database was copied before it was changed"
for name in controlplane alpha beta; do
  # shellcheck disable=SC2016
  srv_exec sh -c 'test -s "$(ls "$1"/backups/"$2".db.pre-upgrade-v*-*.db)"' sh "$DATA" "$name" ||
    fail "no pre-upgrade copy of $name.db"
done

step "Remote node: the old agent keeps reporting to the new server"
last_result alpha "$REMOTE"
wait_result alpha "$REMOTE" "$RESULT"

step "Remote node: the new agent reports with the same credentials"
quiet agent_down
last_result alpha "$REMOTE"
agent_up "$NEW_IMAGE"
wait_result alpha "$REMOTE" "$RESULT"

if [ -z "$NO_DOCKER" ]; then
  step "Upgrade: the container was never unhealthy and never restarted"
  # Docker keeps the last five probes, one every 30 s: enough for this container's life.
  probes=$(srv_inspect '{{.State.Health.Status}} restarts={{.RestartCount}}{{range .State.Health.Log}} {{.ExitCode}}{{end}}')
  [[ $probes =~ ^healthy\ restarts=0(\ 0)+$ ]] || fail "health history: $probes"
fi

CURRENT="clean up"
printf 'All steps passed.\n'
