#!/usr/bin/env bash
# Run the bundled RITA 4.8.2 binary against the optional MongoDB container.
# The binary and config live under the project root, so this does not depend on
# the old Ubuntu project or on a host-side RITA install.
set -euo pipefail

R="${NETSENTRY_ROOT:-/mnt/d/DockerData/NetSentry}"
NET=netsentry-rita
BIN="$R/data/rita/bin/rita"
CONFIG="$R/data/rita/rita-container-config.yaml"
RITA_IMAGE=ubuntu:24.04

usage() {
  cat <<'EOF'
Usage: bash ops/rita.sh <command> [args...]

Container lifecycle:
  up                 Start MongoDB 4.4 (named volume netsentry-rita-mongo-data)
  down               Stop MongoDB (volume is retained)
  status             Show MongoDB status and document counts

RITA commands (run as a one-shot container on the RITA network):
  list               List databases
  test-config        Validate the mounted RITA config
  <anything else>    Passed to the RITA binary verbatim

Examples:
  bash ops/rita.sh up
  bash ops/rita.sh list
  bash ops/rita.sh test-config
  bash ops/rita.sh down
EOF
}

case "${1:-}" in
  ""|-h|--help|help)
    usage
    exit 0
    ;;
  up)
    docker compose -f "$R/compose.rita.yaml" up -d
    exit 0
    ;;
  down)
    docker compose -f "$R/compose.rita.yaml" down
    exit 0
    ;;
  status)
    docker compose -f "$R/compose.rita.yaml" ps
    docker exec netsentry-mongo mongo rita_netsupport --quiet --eval \
      'print("host="+db.host.countDocuments({})+" uconn="+db.uconn.countDocuments({})+" useragent="+db.useragent.countDocuments({}))'
    exit 0
    ;;
esac

if [ ! -x "$BIN" ]; then
  echo "RITA binary not found or not executable: $BIN" >&2
  exit 1
fi
if ! docker network inspect "$NET" >/dev/null 2>&1; then
  echo "RITA network $NET is not running. Run: bash ops/rita.sh up" >&2
  exit 1
fi

docker run --rm \
  --network "$NET" \
  --user 10001:10001 \
  --read-only \
  --tmpfs /tmp:rw,nosuid,size=32m \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  -e HOME=/tmp \
  -e TMPDIR=/tmp \
  -v "$BIN":/usr/local/bin/rita:ro \
  -v "$CONFIG":/etc/rita/config.yaml:ro \
  "$RITA_IMAGE" /usr/local/bin/rita "$@"
