#!/usr/bin/env bash
# Verify a backup, restore it to a separate directory, and smoke-test it.
#
# Safety:
# - The live deployment is not modified. The restored stack uses alternate
#   ports (18000/18080), separate container names, and its own networks.
# - docker load would re-point the local image tags at the backup images. This
#   script tags the loaded images as <name>:restore-test first, then puts every
#   pre-existing tag back exactly as it was. Running containers are unaffected
#   either way because they reference image IDs.
# - The restored API runs as UID 10001. When this script runs as root it gives
#   the restored analysis store to that UID; otherwise it prints the command to
#   do so (needed on a Linux filesystem, unnecessary on DrvFs).
# - $DEST must not already exist. Existing paths are refused, never deleted:
#   a directory name alone is not treated as a safety guarantee.
#
# Smoke mode (NETSENTRY_RESTORE_SMOKE):
#   auto  (default) run the live-stack checks only if the restored archive has
#         the runtime data they need
#   full  require those inputs and fail when they are missing
#   skip  verify checksums and file hashes only
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
R="${NETSENTRY_ROOT:-/mnt/d/DockerData/NetSentry}"
DEST="${NETSENTRY_RESTORE_DIR:-/mnt/d/DockerData/NetSentry-restore-test}"
SMOKE="${NETSENTRY_RESTORE_SMOKE:-auto}"

# Tags that docker load can re-point. Keep this in sync with ops/backup.sh.
BACKUP_IMAGE_TAGS=(
  netsentry-api:latest
  netsentry-pipeline:latest
  netsentry-kali-static:latest
  nginx:alpine
  mongo:4.4
  ubuntu:24.04
)

image_id() {
  docker image inspect -f '{{.Id}}' "$1" 2>/dev/null
}

# Saved by load_backup_images and used by the EXIT trap, so a failed or
# interrupted load cannot leave a pre-existing tag on a backup image.
declare -A ORIGINAL_IMAGE_IDS=()

restore_original_tags() {
  local tag failed=0
  for tag in "${BACKUP_IMAGE_TAGS[@]}"; do
    [ -n "${ORIGINAL_IMAGE_IDS[$tag]:-}" ] || continue
    if ! docker tag "${ORIGINAL_IMAGE_IDS[$tag]}" "$tag" >/dev/null 2>&1; then
      echo "WARNING: could not restore image tag $tag" >&2
      failed=1
    fi
  done
  return "$failed"
}

load_backup_images() {
  local archive="$1" tag restore id
  ORIGINAL_IMAGE_IDS=()

  for tag in "${BACKUP_IMAGE_TAGS[@]}"; do
    id="$(image_id "$tag" || true)"
    if [ -n "$id" ]; then
      ORIGINAL_IMAGE_IDS["$tag"]="$id"
    fi
  done

  # docker load tags images as it goes, so a partial load followed by an error
  # would otherwise leave existing tags re-pointed. The trap covers every exit.
  trap restore_original_tags EXIT

  docker load -i "$archive" | tail -8

  # Keep the loaded images reachable under dedicated tags first...
  for tag in "${BACKUP_IMAGE_TAGS[@]}"; do
    restore="${tag%%:*}:restore-test"
    id="$(image_id "$tag" || true)"
    if [ -n "$id" ]; then
      docker tag "$id" "$restore"
    fi
  done
  # ...then put every pre-existing tag back exactly as it was.
  restore_original_tags
  trap - EXIT
}

prepare_restored_data() {
  local dest="$1"
  if [ ! -d "$dest/data/demo" ]; then
    echo "note: $dest/data/demo is absent; nothing to prepare"
    return 0
  fi
  if [ "$(id -u)" -eq 0 ]; then
    if chown -R 10001:10001 "$dest/data/demo"; then
      echo "prepared: $dest/data/demo owned by 10001:10001 (API UID)"
    else
      echo "warning: could not change ownership of $dest/data/demo to 10001:10001" >&2
      echo "         The restored API may be unable to write; on DrvFs this is usually harmless." >&2
    fi
  else
    echo "note: not running as root; $dest/data/demo keeps its current ownership"
    echo "      On DrvFs this is fine. On a Linux filesystem the restored API"
    echo "      (UID 10001) needs write access, so run as root or:"
    echo "      sudo chown -R 10001:10001 $dest/data/demo"
  fi
}

check_hash() {
  local f="$1" a b
  # Optional items exist only in some layouts (for example data/ in a source
  # checkout); compare them when the source has them.
  [ -f "$R/$f" ] || return 0
  if [ ! -f "$DEST/$f" ]; then
    echo "MISSING $f" >&2
    exit 1
  fi
  a=$(sha256sum "$R/$f" | awk '{print $1}')
  b=$(sha256sum "$DEST/$f" | awk '{print $1}')
  if [ "$a" = "$b" ]; then
    echo "OK   $f"
  else
    echo "FAIL $f" >&2
    exit 1
  fi
}

main() {
  case "$SMOKE" in
    auto|full|skip) ;;
    *) echo "NETSENTRY_RESTORE_SMOKE must be auto, full, or skip" >&2; exit 2 ;;
  esac
  local backup="${1:?usage: bash ops/restore-test.sh <backup-dir>}"
  if [[ "$backup" != /* ]]; then
    backup="$R/$backup"
  fi
  if [ ! -f "$backup/SHA256SUMS" ]; then
    echo "not a backup directory: $backup" >&2
    exit 1
  fi

  echo "===== VERIFY BACKUP CHECKSUMS ====="
  ( cd "$backup" && sha256sum -c SHA256SUMS )

  echo
  echo "===== EXTRACT TO $DEST ====="
  # Never delete or reuse an existing path. The directory name alone is not a
  # safety guarantee: any path could end in NetSentry-restore-test.
  if [ -e "$DEST" ] || [ -L "$DEST" ]; then
    echo "refusing to use an existing path: $DEST" >&2
    echo "remove or rename it yourself, or set NETSENTRY_RESTORE_DIR to a new directory." >&2
    exit 1
  fi
  mkdir -p "$DEST"
  tar -xzf "$backup/project.tar.gz" -C "$DEST"
  prepare_restored_data "$DEST"

  echo
  echo "===== COMPARE KEY HASHES ====="
  local f
  for f in compose.yaml compose.rita.yaml RUNBOOK.md FINAL_MIGRATION_REPORT.md \
           app/api/main.py api/main.py \
           pipeline/scripts/run_offline_unified_pipeline.py \
           scripts/run_offline_unified_pipeline.py \
           rules/suricata.rules \
           kali-static/Dockerfile \
           kali-static/server.py \
           data/runtime/alerts.json \
           data/pcaps/netmetria-focused-scenario.pcap \
           data/rita/bin/rita \
           dashboard-web/index.html; do
    check_hash "$f"
  done

  local -a smoke_inputs=(
    config/api.env
    data/runtime/alerts.json
    data/pcaps/netmetria-focused-scenario.pcap
    data/demo/analyses.json
    data/demo/samples/netsentry_benign_fixture.elf
    dashboard-web/index.html
  )
  local -a missing=()
  for f in "${smoke_inputs[@]}"; do
    [ -e "$DEST/$f" ] || missing+=("$f")
  done
  [ -f "$backup/images.tar" ] || missing+=(images.tar)
  if [ -e "$DEST/data/demo/analyses.json" ] \
     && ! grep -q "demo-benign-elf-20261203" "$DEST/data/demo/analyses.json"; then
    missing+=("demo analysis record demo-benign-elf-20261203")
  fi

  if [ "$SMOKE" = "skip" ]; then
    echo
    echo "RESTORE VERIFICATION COMPLETE (checksums and file hashes); smoke tests skipped by NETSENTRY_RESTORE_SMOKE=skip"
    exit 0
  fi
  if [ "${#missing[@]}" -gt 0 ]; then
    if [ "$SMOKE" = "full" ]; then
      echo "Smoke tests requested with NETSENTRY_RESTORE_SMOKE=full, but required inputs are missing:" >&2
      printf '  %s\n' "${missing[@]}" >&2
      exit 1
    fi
    echo
    echo "RESTORE VERIFICATION COMPLETE (checksums and file hashes)."
    echo "Runtime smoke tests skipped because these inputs are missing:"
    printf '  %s\n' "${missing[@]}"
    echo "Use NETSENTRY_RESTORE_SMOKE=full to require them."
    exit 0
  fi

  echo
  echo "===== LOAD IMAGES (pre-existing tags are preserved) ====="
  load_backup_images "$backup/images.tar"

  echo
  echo "===== RESTORED COMPOSE CONFIG ====="
  ( cd "$DEST" && docker compose config --quiet && echo CONFIG_OK )

  echo
  echo "===== RESTORED PIPELINE RUN ====="
  ( cd "$DEST" && docker compose --profile tools \
      -f compose.yaml -f "$SCRIPT_DIR/restore.pipeline.yaml" run --rm --no-deps \
      pipeline analyze netmetria-focused-scenario.pcap ) | tail -8

  echo
  echo "===== START RESTORED API + DASHBOARD + KALI (18000/18080) ====="
  ( cd "$DEST" && docker compose -p netsentry-restore --project-directory "$DEST" \
      -f ops/restore.compose.yaml up -d ) 2>&1 | tail -10

  local i
  for i in $(seq 1 40); do
    if curl -fsS http://127.0.0.1:18000/health >/dev/null 2>&1; then break; fi
    sleep 2
  done

  echo
  echo "===== RESTORED SMOKE TESTS ====="
  curl -s -o /dev/null -w 'health=%{http_code}\n' http://127.0.0.1:18000/health
  curl -s http://127.0.0.1:18000/api/stats | python3 -c \
    'import json,sys; d=json.load(sys.stdin).get("stats",{}); print("stats total:",d.get("total_alerts"),"sources:",d.get("source_counts"))'
  curl -s -o /dev/null -w 'dashboard=%{http_code}\n' http://127.0.0.1:18080/

  echo
  echo "===== RESTORED KALI ENDPOINT ====="
  docker inspect -f 'kali_health={{.State.Health.Status}}' netsentry-kali-static-restore
  curl -s -X POST \
    http://127.0.0.1:18000/api/malware/analyses/demo-benign-elf-20261203/kali-static \
    -H 'Content-Type: application/json' \
    -d '{"relative_path":"netsentry_benign_fixture.elf"}' \
    | python3 -c '
import json,sys
r=json.load(sys.stdin)["static_analysis"]["results"]["kali_wsl"]
print("kali_status=",r["status"])
print("kali_backend=",r["execution_policy"]["execution_backend"])
'

  echo
  echo "===== STOP RESTORED STACK ====="
  ( cd "$DEST" && docker compose -p netsentry-restore --project-directory "$DEST" \
      -f ops/restore.compose.yaml down ) 2>&1 | tail -8

  echo
  echo "RESTORE TEST COMPLETE: $DEST"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
