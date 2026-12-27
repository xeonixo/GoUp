#!/usr/bin/env bash
# Runs the same checks as .github/workflows/test.yml.
#
#   scripts/test.sh            everything this machine can run
#   scripts/test.sh go         vet, race tests and govulncheck
#   scripts/test.sh browser    browser smoke test (needs Chrome)
#   scripts/test.sh docker     Docker Compose install, restore, upgrade (needs Docker)
set -euo pipefail
cd "$(dirname "$0")/.."

run_go() {
  go vet ./...
  go test -race ./...
  go run golang.org/x/vuln/cmd/govulncheck@latest ./...
}
run_browser() { (cd e2e && go vet ./... && go test -count=1 ./...); }
run_docker() { scripts/docker-e2e.sh; }

case "${1:-all}" in
  go | browser | docker) "run_$1" ;;
  all)
    run_go
    run_browser
    if docker info >/dev/null 2>&1; then
      run_docker
    else
      echo "SKIPPED: docker (Docker is not running here; GitHub Actions runs it)"
    fi
    ;;
  *)
    sed -n '2,8s/^# \{0,1\}//p' "$0"
    exit 2
    ;;
esac
