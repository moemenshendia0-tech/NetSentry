#!/usr/bin/env python3
"""Combine existing capture alert bundles into one provenance-preserving dataset."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SAFE_CAPTURE_FIELDS = (
    "capture_id",
    "capture_name",
    "capture_sha256",
    "analysis_run_id",
    "source_kind",
    "source_reference",
    "license_status",
    "generated_at_utc",
    "tool_versions",
)

CSV_COLUMNS = (
    "timestamp_utc",
    "source_tool",
    "rule_id",
    "severity",
    "confidence",
    "title",
    "src_ip",
    "dst_ip",
    "dst_port",
    "uid",
    "evidence",
    "capture_id",
    "capture_sha256",
    "analysis_run_id",
    "evidence_refs",
)


class CombineError(Exception):
    pass


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_json_object(path: Path) -> dict[str, Any]:
    try:
        with path.open(encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise CombineError(f"Cannot read JSON input: {path.name}") from exc
    if not isinstance(payload, dict):
        raise CombineError(f"Input must be a JSON object: {path.name}")
    return payload


def read_json(path: Path) -> dict[str, Any]:
    payload = load_json_object(path)
    if not isinstance(payload.get("alerts"), list):
        raise CombineError(f"Input must be an object with an alerts list: {path.name}")
    return payload


def safe_capture(raw: dict[str, Any], input_path: Path) -> dict[str, Any]:
    result = {key: raw[key] for key in SAFE_CAPTURE_FIELDS if raw.get(key) is not None}
    capture_id = result.get("capture_id")
    if not isinstance(capture_id, str) or not capture_id:
        raise CombineError(f"Input has no usable capture_id: {input_path.name}")
    result["capture_id"] = capture_id
    result.setdefault("capture_name", input_path.stem)
    result.setdefault("capture_sha256", None)
    result.setdefault("analysis_run_id", None)
    result.setdefault("source_kind", "historical_analysis")
    result.setdefault("source_reference", None)
    result.setdefault("license_status", "unknown")
    result.setdefault("generated_at_utc", None)
    result.setdefault("tool_versions", None)
    result["synthetic"] = False
    return result


def load_specs(manifest: Path | None, inputs: list[Path]) -> list[dict[str, Any]]:
    if manifest is not None:
        payload = load_json_object(manifest)
        raw_specs = payload.get("captures")
        if not isinstance(raw_specs, list) or not raw_specs:
            raise CombineError("Manifest must contain a non-empty captures list")
        specs: list[dict[str, Any]] = []
        for index, spec in enumerate(raw_specs, start=1):
            if not isinstance(spec, dict) or not isinstance(spec.get("input"), str):
                raise CombineError(f"Manifest capture {index} must have an input path")
            input_path = Path(spec["input"]).expanduser().resolve()
            metadata = {key: value for key, value in spec.items() if key != "input"}
            specs.append({"path": input_path, "metadata": metadata})
        return specs
    if not inputs:
        raise CombineError("Provide --input at least once or use --manifest")
    specs = []
    for input_path in inputs:
        resolved = input_path.expanduser().resolve()
        payload = read_json(resolved)
        root_captures = payload.get("captures")
        if not isinstance(root_captures, list) or not root_captures or not isinstance(root_captures[0], dict):
            raise CombineError(f"Input lacks captures metadata: {resolved.name}")
        # Every alert of an input is stamped with one capture, so a multi-capture
        # input would silently reassign its rows to the first capture.
        if len(root_captures) > 1:
            raise CombineError(
                f"Input has {len(root_captures)} captures; pass one capture per input so "
                f"alert provenance is not reassigned: {resolved.name}"
            )
        specs.append({"path": resolved, "metadata": dict(root_captures[0])})
    return specs


def combine(specs: list[dict[str, Any]], out_dir: Path) -> Path:
    out_dir = out_dir.expanduser().resolve()
    if out_dir.exists() and (not out_dir.is_dir() or any(out_dir.iterdir())):
        raise CombineError(f"Refusing to use non-empty output path: {out_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)

    captures: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    input_hashes: dict[str, str] = {}

    for spec in specs:
        input_path: Path = spec["path"]
        payload = read_json(input_path)
        # Also guards --manifest mode, where specs come from the manifest.
        root_captures = payload.get("captures")
        if isinstance(root_captures, list) and len(root_captures) > 1:
            raise CombineError(
                f"Input has {len(root_captures)} captures; pass one capture per input: {input_path.name}"
            )
        capture = safe_capture(spec["metadata"], input_path)
        if capture["capture_id"] in seen_ids:
            raise CombineError(f"Duplicate capture_id: {capture['capture_id']}")
        seen_ids.add(capture["capture_id"])
        input_hashes[capture["capture_id"]] = sha256_file(input_path)
        captures.append(capture)
        for alert in payload["alerts"]:
            if not isinstance(alert, dict):
                raise CombineError(f"Malformed alert in {input_path.name}")
            own_capture = alert.get("capture_id")
            if own_capture and str(own_capture) != capture["capture_id"]:
                raise CombineError(
                    f"Alert capture_id {own_capture!r} does not match input capture "
                    f"{capture['capture_id']!r}: {input_path.name}"
                )
            stamped = dict(alert)
            stamped["capture_id"] = capture["capture_id"]
            if capture.get("capture_sha256"):
                stamped["capture_sha256"] = capture["capture_sha256"]
            if capture.get("analysis_run_id"):
                stamped["analysis_run_id"] = capture["analysis_run_id"]
            alerts.append(stamped)

    alerts.sort(
        key=lambda item: (
            str(item.get("timestamp_utc") or ""),
            str(item.get("capture_id") or ""),
            str(item.get("source_tool") or ""),
            str(item.get("rule_id") or ""),
        )
    )

    source_counts: dict[str, int] = {}
    for alert in alerts:
        tool = str(alert.get("source_tool") or "unknown")
        source_counts[tool] = source_counts.get(tool, 0) + 1

    dataset = {
        "tool": "multi-capture-unified-detection",
        "generated_at_utc": utc_now(),
        "captures": captures,
        "source_alert_counts": dict(sorted(source_counts.items())),
        "alert_count": len(alerts),
        "alerts": alerts,
        "deduplication": "Not performed; captures are concatenated with provenance, not correlated.",
        "disclaimer": (
            "Alerts and findings are investigation leads, not proof of compromise, "
            "C2, execution, or exfiltration."
        ),
    }

    json_path = out_dir / "alerts.json"
    with json_path.open("w", encoding="utf-8") as handle:
        json.dump(dataset, handle, indent=2, ensure_ascii=False)

    csv_path = out_dir / "alerts.csv"
    with csv_path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        for alert in alerts:
            row = dict(alert)
            refs = row.get("evidence_refs")
            if isinstance(refs, (list, dict)):
                row["evidence_refs"] = json.dumps(refs, ensure_ascii=False, sort_keys=True)
            writer.writerow(row)

    manifest = {
        "tool": "combine-capture-alerts",
        "status": "complete",
        "finished_at_utc": utc_now(),
        "inputs": input_hashes,
        "captures": [
            {"capture_id": item["capture_id"], "capture_sha256": item.get("capture_sha256")}
            for item in captures
        ],
        "alert_count": len(alerts),
        "source_alert_counts": dataset["source_alert_counts"],
        "output_sha256": sha256_file(json_path),
    }
    (out_dir / "combine_manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return json_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, action="append", default=[],
                        help="Capture alerts.json with root captures metadata; repeatable")
    parser.add_argument("--manifest", type=Path,
                        help="JSON manifest with a captures list of input paths and metadata")
    parser.add_argument("--out", type=Path, required=True, help="New or empty output directory")
    args = parser.parse_args()
    try:
        specs = load_specs(args.manifest, args.input)
        result = combine(specs, args.out)
    except CombineError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(f"Combined dataset: {result}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
