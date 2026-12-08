#!/usr/bin/env bash
set -euo pipefail

ROOT=/app
ANALYSIS="${ANALYSIS_DIR:-/analysis}"
RUNTIME="${RUNTIME_DIR:-/runtime}"
PCAPS="${PCAPS_DIR:-/pcaps}"
SURICATA_CONFIG="${SURICATA_CONFIG:-/etc/suricata/suricata.yaml}"
SURICATA_RULES="${SURICATA_RULES:-/var/lib/suricata/rules/suricata.rules}"

utc() { date -u +%Y%m%dT%H%M%SZ; }

usage() {
  cat <<'EOF'
NetSentry offline pipeline

  analyze <pcap> [name] [--publish]
      Run Zeek + Suricata + project detectors on one PCAP.
      Output goes to /analysis/runs/<timestamp>-<name>.
      Relative PCAP names are resolved under /pcaps.

  publish <run-dir|alerts.json>
      Validate and atomically publish unified alerts to /runtime/alerts.json.
      The previous file is backed up under /runtime/backups/.

  combine [--all] [--publish] <run-dir>...
      Combine one or more run outputs into a multi-capture bundle.
      --all combines every completed run under /analysis/runs.

  list
      List runs, statuses, and alert counts.

  check
      Show Zeek/Suricata/Python versions and verify mounted config/rules.

  help
EOF
}

validate_alerts() {
  local src="$1"
  python3 - "$src" <<'PY'
import json, sys
path = sys.argv[1]
with open(path, encoding="utf-8") as handle:
    payload = json.load(handle)
if not isinstance(payload, dict) or not isinstance(payload.get("alerts"), list):
    raise SystemExit("invalid alerts payload: expected an object with an alerts list")
if payload.get("alert_count") != len(payload["alerts"]):
    raise SystemExit("invalid alerts payload: alert_count does not match alerts")
print(f"validated alerts: {len(payload['alerts'])}")
PY
}

publish_run() {
  local src="${1:?usage: publish <run-dir|alerts.json>}"
  if [ -d "$src" ]; then
    src="$src/unified/alerts.json"
  fi
  if [ ! -f "$src" ]; then
    echo "alerts payload not found: $src" >&2
    exit 1
  fi
  validate_alerts "$src"
  mkdir -p "$RUNTIME/backups"
  if [ -f "$RUNTIME/alerts.json" ]; then
    cp -p "$RUNTIME/alerts.json" "$RUNTIME/backups/alerts-$(utc).json"
  fi
  cp "$src" "$RUNTIME/.alerts.json.tmp"
  mv "$RUNTIME/.alerts.json.tmp" "$RUNTIME/alerts.json"
  echo "published: $src -> $RUNTIME/alerts.json"
}

run_count() {
  python3 - "$1" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as handle:
    payload = json.load(handle)
print(payload["alert_count"])
PY
}

analyze() {
  local pcap="" name="" publish=0
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --publish) publish=1 ;;
      --name) shift; name="${1:?--name requires a value}" ;;
      -h|--help) usage; return 0 ;;
      *)
        if [ -z "$pcap" ]; then pcap="$1"; else name="$1"; fi
        ;;
    esac
    shift
  done
  if [ -z "$pcap" ]; then
    echo "usage: analyze <pcap> [name] [--publish]" >&2
    exit 1
  fi
  if [[ "$pcap" != /* ]]; then
    pcap="$PCAPS/$pcap"
  fi
  if [ ! -f "$pcap" ]; then
    echo "PCAP not found: $pcap" >&2
    exit 1
  fi
  if [ -z "$name" ]; then
    name="$(basename "$pcap")"
    name="${name%.*}"
  fi
  local safe
  safe="$(printf '%s' "$name" | tr -c 'A-Za-z0-9._-' '-')"
  local run="$ANALYSIS/runs/$(utc)-${safe}"
  mkdir -p "$run"

  python3 "$ROOT/scripts/run_offline_unified_pipeline.py" \
    --pcap "$pcap" \
    --out "$run" \
    --zeek-bin zeek \
    --suricata-bin suricata \
    --suricata-config "$SURICATA_CONFIG" \
    --suricata-rules "$SURICATA_RULES" \
    --capture-name "$name" \
    --capture-source-kind "offline_pcap" \
    --capture-license-status "internal_lab"

  echo "alerts: $(run_count "$run/unified/alerts.json")"
  echo "RUN_DIR=$run"
  if [ "$publish" -eq 1 ]; then
    publish_run "$run"
  fi
}

combine() {
  local publish=0 all=0
  local inputs=()
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --publish) publish=1 ;;
      --all) all=1 ;;
      -h|--help) usage; return 0 ;;
      *) inputs+=("$1") ;;
    esac
    shift
  done
  if [ "$all" -eq 1 ]; then
    while IFS= read -r f; do
      inputs+=("$f")
    done < <(find "$ANALYSIS/runs" -mindepth 3 -maxdepth 3 -path '*/unified/alerts.json' 2>/dev/null | sort)
  fi
  if [ "${#inputs[@]}" -eq 0 ]; then
    echo "usage: combine [--all] [--publish] <run-dir>..." >&2
    exit 1
  fi
  local out="$ANALYSIS/combined/$(utc)"
  mkdir -p "$out"
  local args=()
  local item
  for item in "${inputs[@]}"; do
    if [ -d "$item" ]; then
      item="$item/unified/alerts.json"
    fi
    if [ ! -f "$item" ]; then
      echo "alerts payload not found: $item" >&2
      exit 1
    fi
    args+=(--input "$item")
  done
  python3 "$ROOT/scripts/combine_capture_alerts.py" "${args[@]}" --out "$out"
  echo "alerts: $(run_count "$out/alerts.json")"
  echo "COMBINED_DIR=$out"
  if [ "$publish" -eq 1 ]; then
    publish_run "$out"
  fi
}

list_runs() {
  python3 - "$ANALYSIS" <<'PY'
import json, os, sys
base = sys.argv[1]
print("RUNS")
runs = os.path.join(base, "runs")
for name in sorted(os.listdir(runs)) if os.path.isdir(runs) else []:
    run = os.path.join(runs, name)
    manifest = os.path.join(run, "run_manifest.json")
    unified = os.path.join(run, "unified", "alerts.json")
    status = "unknown"
    count = "-"
    capture = "-"
    if os.path.isfile(manifest):
        with open(manifest, encoding="utf-8") as handle:
            data = json.load(handle)
        status = data.get("status", status)
        capture = (data.get("capture") or {}).get("capture_name") or "-"
    if os.path.isfile(unified):
        with open(unified, encoding="utf-8") as handle:
            count = str(json.load(handle).get("alert_count", "-"))
    print(f"  {name}  status={status} alerts={count} capture={capture}")
print("COMBINED")
combined = os.path.join(base, "combined")
for name in sorted(os.listdir(combined)) if os.path.isdir(combined) else []:
    path = os.path.join(combined, name, "alerts.json")
    count = "-"
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as handle:
            count = str(json.load(handle).get("alert_count", "-"))
    print(f"  {name}  alerts={count}")
PY
}

check() {
  command -v zeek >/dev/null || { echo "zeek not found" >&2; exit 1; }
  command -v suricata >/dev/null || { echo "suricata not found" >&2; exit 1; }
  test -r "$SURICATA_CONFIG" || { echo "config not readable: $SURICATA_CONFIG" >&2; exit 1; }
  test -r "$SURICATA_RULES" || { echo "rules not readable: $SURICATA_RULES" >&2; exit 1; }
  zeek --version | head -1
  suricata -V 2>&1 | head -1
  python3 --version
  echo "config: $SURICATA_CONFIG"
  echo "rules:  $SURICATA_RULES ($(stat -c %s "$SURICATA_RULES") bytes)"
}

cmd="${1:-help}"
shift || true
case "$cmd" in
  analyze) analyze "$@" ;;
  publish) publish_run "$@" ;;
  combine) combine "$@" ;;
  list) list_runs ;;
  check) check ;;
  help|-h|--help) usage ;;
  *) echo "unknown command: $cmd" >&2; usage; exit 2 ;;
esac
