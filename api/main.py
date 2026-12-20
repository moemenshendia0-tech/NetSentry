"""Read-only FastAPI service for unified detection alert output."""

import json
import os
import re
from collections import Counter
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from api.malwarebazaar import MalwareIntelEnvelope, MalwareIntelError, lookup_hash
from api.kali_static import KaliStaticError, inspect_sample
from api.ai_explainer import AIExplanationError, explain_alert
from api.network_analysis import build_network_analysis
from api.malware_analysis import (
    AnalysisCase,
    AnalysisListResponse,
    AnalysisStore,
    CorrelationResponse,
    MalwareStoreError,
    TelemetryEventInput,
    TelemetryListResponse,
    SampleLookupResponse,
    correlate_telemetry,
    match_static_indicators_to_telemetry,
    relate_telemetry_events,
    stable_event_id,
)

DEFAULT_ALERTS_PATH = Path("unified/alerts.json")
ALERT_ID_PATTERN = re.compile(r"^alert-(\d{6,})$")
MAX_TELEMETRY_BATCH_BYTES = 1024 * 1024


class AlertsDataError(Exception):
    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        super().__init__(message)


class KaliStaticRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    relative_path: str = Field(min_length=1, max_length=512)


def alerts_path() -> Path:
    return Path(os.environ.get("UNIFIED_ALERTS_PATH", str(DEFAULT_ALERTS_PATH))).expanduser()


def load_dataset() -> dict[str, Any]:
    """Load and validate the configured unified dataset without mutating it."""
    path = alerts_path()
    try:
        with path.open(encoding="utf-8") as source:
            payload = json.load(source)
    except FileNotFoundError as exc:
        raise AlertsDataError("alerts_file_unavailable", "Alerts file is unavailable") from exc
    except (OSError, UnicodeError) as exc:
        raise AlertsDataError("alerts_file_unavailable", "Alerts file cannot be read") from exc
    except json.JSONDecodeError as exc:
        raise AlertsDataError("alerts_file_invalid", "Alerts file is not valid JSON") from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("alerts"), list):
        raise AlertsDataError("alerts_file_invalid", "Expected a JSON object with an alerts list")

    for position, alert in enumerate(payload["alerts"], start=1):
        if not isinstance(alert, dict):
            raise AlertsDataError("alerts_file_invalid", f"Alert at position {position} must be an object")
        for field in ("source_tool", "rule_id"):
            if not isinstance(alert.get(field), str) or not alert[field]:
                raise AlertsDataError(
                    "alerts_file_invalid",
                    f"Alert at position {position} must have a non-empty string {field}",
                )
    return payload


def load_alerts() -> list[dict[str, Any]]:
    # Kept as the single alert accessor used by existing callers and tests.
    return load_dataset()["alerts"]


CAPTURE_FIELDS = (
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


class CaptureNotFoundError(Exception):
    pass


def normalize_captures(payload: dict[str, Any], alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return only safe capture metadata; never expose source paths."""
    raw = payload.get("captures")
    if raw is None:
        observed = sorted({str(item["capture_id"]) for item in alerts if item.get("capture_id")})
        if not observed:
            return [{
                "capture_id": "default",
                "capture_name": None,
                "capture_sha256": None,
                "analysis_run_id": None,
                "source_kind": "legacy_dataset",
                "source_reference": None,
                "license_status": "unknown",
                "generated_at_utc": payload.get("generated_at_utc"),
                "tool_versions": None,
                "synthetic": True,
            }]
        raw = [{"capture_id": capture_id} for capture_id in observed]
    if not isinstance(raw, list):
        raise AlertsDataError("alerts_file_invalid", "Captures metadata must be a list")

    captures: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(raw, start=1):
        if not isinstance(item, dict):
            raise AlertsDataError("alerts_file_invalid", f"Capture at position {index} must be an object")
        capture_id = item.get("capture_id")
        if not isinstance(capture_id, str) or not capture_id:
            raise AlertsDataError("alerts_file_invalid", f"Capture at position {index} must have a capture_id")
        if capture_id in seen:
            raise AlertsDataError("alerts_file_invalid", "Duplicate capture_id in captures metadata")
        seen.add(capture_id)
        capture = {field: item[field] for field in CAPTURE_FIELDS if field in item}
        capture["capture_id"] = capture_id
        capture.setdefault("capture_name", None)
        capture.setdefault("capture_sha256", None)
        capture.setdefault("analysis_run_id", None)
        capture.setdefault("source_kind", None)
        capture.setdefault("source_reference", None)
        capture.setdefault("license_status", "unknown")
        capture.setdefault("generated_at_utc", payload.get("generated_at_utc"))
        capture.setdefault("tool_versions", None)
        capture["synthetic"] = bool(item.get("synthetic", False))
        captures.append(capture)
    return captures


def filter_by_capture(
    alerts: list[dict[str, Any]],
    captures: list[dict[str, Any]],
    capture_id: str | None,
) -> list[dict[str, Any]]:
    if capture_id is None:
        return alerts
    known = {item["capture_id"] for item in captures}
    if capture_id not in known:
        raise CaptureNotFoundError()
    if capture_id == "default":
        return [alert for alert in alerts if not alert.get("capture_id")]
    return [alert for alert in alerts if str(alert.get("capture_id") or "") == capture_id]


def require_capture(captures: list[dict[str, Any]], capture_id: str) -> dict[str, Any]:
    capture = next((item for item in captures if item["capture_id"] == capture_id), None)
    if capture is None:
        raise CaptureNotFoundError()
    return capture


def compute_stats(alerts: list[dict[str, Any]]) -> dict[str, Any]:
    severity_counts = Counter(normalized(alert.get("severity")) or "unknown" for alert in alerts)
    source_counts = Counter(alert["source_tool"] for alert in alerts)
    rule_counts = Counter(alert["rule_id"] for alert in alerts)
    return {
        "total_alerts": len(alerts),
        "severity_counts": dict(sorted(severity_counts.items())),
        "source_counts": dict(sorted(source_counts.items())),
        "rule_counts": dict(sorted(rule_counts.items())),
    }


def capture_summary(capture: dict[str, Any], alerts: list[dict[str, Any]]) -> dict[str, Any]:
    result = dict(capture)
    result["stats"] = compute_stats(alerts)
    timestamps = sorted(str(alert["timestamp_utc"]) for alert in alerts if alert.get("timestamp_utc"))
    result["timestamp_first"] = timestamps[0] if timestamps else None
    result["timestamp_last"] = timestamps[-1] if timestamps else None
    return result


def response_alert(alert: dict[str, Any], position: int) -> dict[str, Any]:
    # Add an ID to a copy only; the source JSON remains unchanged.
    return {**alert, "alert_id": f"alert-{position + 1:06d}"}


def normalized(value: Any) -> str:
    return "" if value is None else str(value).casefold()


def build_alert_triage(alert: dict[str, Any], position: int) -> dict[str, Any]:
    """Build a deterministic, evidence-linked triage note without asserting compromise."""
    severity = normalized(alert.get("severity")) or "unknown"
    severity_guidance = {
        "critical": "Prioritize immediate analyst review.",
        "high": "Prioritize investigation and correlate with surrounding activity.",
        "medium": "Review in context and correlate with related events.",
        "low": "Record and review if supported by other indicators.",
    }
    facts: list[dict[str, str]] = []
    fields = (
        ("source_tool", "Detection source"),
        ("rule_id", "Rule identifier"),
        ("rule_name", "Rule name"),
        ("title", "Alert title"),
        ("timestamp_utc", "Event timestamp (UTC)"),
        ("src_ip", "Source IP"),
        ("src_port", "Source port"),
        ("dst_ip", "Destination IP"),
        ("dst_port", "Destination port"),
        ("protocol", "Protocol"),
        ("hostname", "Hostname"),
        ("url", "URL"),
        ("uid", "Zeek connection UID / source UID"),
        ("flow_id", "Suricata flow ID"),
        ("signature_id", "Signature ID"),
        ("capture_id", "Capture ID"),
        ("capture_sha256", "Capture SHA-256"),
        ("analysis_run_id", "Analysis run ID"),
    )
    for key, label in fields:
        value = alert.get(key)
        if value is not None and str(value).strip():
            facts.append({"field": key, "label": label, "value": str(value)})

    evidence_refs = alert.get("evidence_refs")
    if isinstance(evidence_refs, list):
        for ref in evidence_refs:
            if isinstance(ref, str) and ref.strip():
                facts.append({"field": "evidence_refs", "label": "Evidence reference", "value": ref})

    missing = []
    if not alert.get("timestamp_utc"):
        missing.append("Event timestamp is not present in this alert.")
    if not alert.get("src_ip") or not alert.get("dst_ip"):
        missing.append("One or both network endpoints are not present.")
    if not alert.get("capture_sha256"):
        missing.append("Capture SHA-256 is not attached to this alert response.")
    if not alert.get("evidence") and not evidence_refs:
        missing.append("No raw evidence text or evidence references are attached.")
    if not alert.get("uid") and not alert.get("flow_id"):
        missing.append("No source-native connection or flow identifier is available.")

    steps = [
        "Open the referenced PCAP and validate the triggering packets or events.",
        "Review activity immediately before and after the alert timestamp.",
        "Correlate source and destination endpoints with other alerts from the same capture.",
        "Verify the rule meaning, threshold, and detection context before escalating.",
    ]
    if alert.get("uid"):
        steps.insert(1, "Use the source UID to pivot into the matching Zeek connection and related logs.")
    elif alert.get("flow_id"):
        steps.insert(1, "Use the Suricata flow ID to inspect the matching flow and packet context.")

    return {
        "alert_id": f"alert-{position + 1:06d}",
        "assessment_type": "deterministic_evidence_triage",
        "risk_priority": severity if severity in severity_guidance else "unknown",
        "priority_guidance": severity_guidance.get(
            severity, "Severity is missing or unrecognized; determine priority from source evidence."
        ),
        "assessment": (
            "This note organizes fields already present in the alert. "
            "It does not establish maliciousness, successful exploitation, C2, exfiltration, or compromise."
        ),
        "observed_facts": facts,
        "missing_context": missing,
        "recommended_steps": steps,
        "limitations": [
            "No external AI service is called and no alert data leaves the local API.",
            "No packet payload is independently re-analysed by this endpoint.",
            "Severity is copied from the detection output and is not an independent confidence score.",
            "Analyst validation is required before incident classification.",
        ],
    }


def unavailable_response(exc: AlertsDataError) -> JSONResponse:
    return JSONResponse(
        status_code=503,
        content={"error": {"code": exc.code, "message": exc.message}},
    )


app = FastAPI(title="Unified Detection API", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[],
    allow_origin_regex=r"^http://(localhost|127\.0\.0\.1)(:\d+)?$",
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


@app.exception_handler(MalwareStoreError)
async def malware_store_error_handler(request: Request, exc: MalwareStoreError):
    return JSONResponse(status_code=503, content={"error": {"code": "malware_store_unavailable", "message": str(exc)}})


@app.exception_handler(AlertsDataError)
async def alerts_data_error_handler(request: Request, exc: AlertsDataError):
    return unavailable_response(exc)


@app.exception_handler(CaptureNotFoundError)
async def capture_not_found_handler(request: Request, exc: CaptureNotFoundError):
    return JSONResponse(
        status_code=404,
        content={"error": {"code": "capture_not_found", "message": "Capture not found"}},
    )


@app.exception_handler(MalwareIntelError)
async def malware_intel_error_handler(request: Request, exc: MalwareIntelError):
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": {"code": exc.code, "message": exc.message}},
    )


@app.exception_handler(KaliStaticError)
async def kali_static_error_handler(request: Request, exc: KaliStaticError):
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": {"code": exc.code, "message": exc.message}},
    )

@app.exception_handler(AIExplanationError)
async def ai_explanation_error_handler(request: Request, exc: AIExplanationError):
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": {"code": exc.code, "message": exc.message}},
    )


@app.get("/health")
def health():
    try:
        load_alerts()
    except AlertsDataError as exc:
        return {
            "status": "degraded",
            "alerts_file_available": False,
            "error": {"code": exc.code, "message": exc.message},
        }
    return {"status": "ok", "alerts_file_available": True}


@app.get("/api/alerts")
def list_alerts(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    severity: str | None = None,
    source_tool: str | None = None,
    rule_id: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    q: str | None = None,
    capture_id: str | None = None,
):
    payload = load_dataset()
    all_alerts = payload["alerts"]
    captures = normalize_captures(payload, all_alerts)
    selected_ids = {id(alert) for alert in filter_by_capture(all_alerts, captures, capture_id)}
    filters = {
        "severity": severity,
        "source_tool": source_tool,
        "rule_id": rule_id,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
    }
    filtered = []
    for position, alert in enumerate(all_alerts):
        if id(alert) not in selected_ids:
            continue
        if any(value is not None and normalized(alert.get(field)) != normalized(value)
               for field, value in filters.items()):
            continue
        if q and q.casefold() not in json.dumps(alert, ensure_ascii=False, sort_keys=True).casefold():
            continue
        filtered.append((position, alert))

    total = len(filtered)
    start = (page - 1) * page_size
    page_alerts = [response_alert(alert, position) for position, alert in filtered[start:start + page_size]]
    return {
        "alerts": page_alerts,
        "pagination": {
            "page": page,
            "page_size": page_size,
            "total": total,
            "total_pages": (total + page_size - 1) // page_size,
        },
    }


@app.get("/api/alerts/{alert_id}")
def get_alert(alert_id: str, capture_id: str | None = None):
    match = ALERT_ID_PATTERN.fullmatch(alert_id)
    if not match:
        return JSONResponse(status_code=404, content={"error": {"code": "alert_not_found", "message": "Alert not found"}})
    position = int(match.group(1)) - 1
    payload = load_dataset()
    alerts = payload["alerts"]
    if position < 0 or position >= len(alerts):
        return JSONResponse(status_code=404, content={"error": {"code": "alert_not_found", "message": "Alert not found"}})
    if capture_id is not None:
        captures = normalize_captures(payload, alerts)
        selected_ids = {id(alert) for alert in filter_by_capture(alerts, captures, capture_id)}
        if id(alerts[position]) not in selected_ids:
            return JSONResponse(status_code=404, content={"error": {"code": "alert_not_found", "message": "Alert not found"}})
    return {"alert": response_alert(alerts[position], position)}


@app.get("/api/alerts/{alert_id}/triage")
def get_alert_triage(alert_id: str, capture_id: str | None = None):
    match = ALERT_ID_PATTERN.fullmatch(alert_id)
    if not match:
        return JSONResponse(status_code=404, content={"error": {"code": "alert_not_found", "message": "Alert not found"}})
    position = int(match.group(1)) - 1
    payload = load_dataset()
    alerts = payload["alerts"]
    if position < 0 or position >= len(alerts):
        return JSONResponse(status_code=404, content={"error": {"code": "alert_not_found", "message": "Alert not found"}})
    if capture_id is not None:
        captures = normalize_captures(payload, alerts)
        selected_ids = {id(alert) for alert in filter_by_capture(alerts, captures, capture_id)}
        if id(alerts[position]) not in selected_ids:
            return JSONResponse(status_code=404, content={"error": {"code": "alert_not_found", "message": "Alert not found"}})
    return {"triage": build_alert_triage(alerts[position], position)}


@app.post("/api/alerts/{alert_id}/explain")
def explain_alert_route(alert_id: str, capture_id: str | None = None):
    match = ALERT_ID_PATTERN.fullmatch(alert_id)
    if not match:
        return JSONResponse(status_code=404, content={"error": {"code": "alert_not_found", "message": "Alert not found"}})
    position = int(match.group(1)) - 1
    payload = load_dataset()
    alerts = payload["alerts"]
    if position < 0 or position >= len(alerts):
        return JSONResponse(status_code=404, content={"error": {"code": "alert_not_found", "message": "Alert not found"}})
    if capture_id is not None:
        captures = normalize_captures(payload, alerts)
        selected_ids = {id(alert) for alert in filter_by_capture(alerts, captures, capture_id)}
        if id(alerts[position]) not in selected_ids:
            return JSONResponse(status_code=404, content={"error": {"code": "alert_not_found", "message": "Alert not found"}})
    return {"explanation": explain_alert(alert_id, alerts[position])}

@app.get("/api/captures")
def list_captures():
    payload = load_dataset()
    captures = normalize_captures(payload, payload["alerts"])
    known = {item["capture_id"] for item in captures}
    unassigned = sum(
        1 for alert in payload["alerts"]
        if not alert.get("capture_id") or str(alert["capture_id"]) not in known
    )
    summaries = [
        capture_summary(item, filter_by_capture(payload["alerts"], captures, item["capture_id"]))
        for item in captures
    ]
    return {"captures": summaries, "total": len(summaries), "unassigned_alert_count": unassigned}


@app.get("/api/captures/{capture_id}")
def get_capture(capture_id: str):
    payload = load_dataset()
    captures = normalize_captures(payload, payload["alerts"])
    capture = require_capture(captures, capture_id)
    return {"capture": capture_summary(capture, filter_by_capture(payload["alerts"], captures, capture_id))}


@app.get("/api/captures/{capture_id}/stats")
def capture_stats(capture_id: str):
    payload = load_dataset()
    captures = normalize_captures(payload, payload["alerts"])
    require_capture(captures, capture_id)
    alerts = filter_by_capture(payload["alerts"], captures, capture_id)
    return {"capture_id": capture_id, "stats": compute_stats(alerts)}


@app.get("/api/stats")
def stats(capture_id: str | None = None):
    payload = load_dataset()
    captures = normalize_captures(payload, payload["alerts"])
    alerts = filter_by_capture(payload["alerts"], captures, capture_id)
    return {"stats": compute_stats(alerts)}


@app.get("/api/network-analysis")
def network_analysis(capture_id: str | None = None):
    payload = load_dataset()
    captures = normalize_captures(payload, payload["alerts"])
    alerts = filter_by_capture(payload["alerts"], captures, capture_id)
    return {"network_analysis": build_network_analysis(alerts)}


@app.get(
    "/api/malware/intel/{file_hash}",
    response_model=MalwareIntelEnvelope,
    response_model_exclude_unset=True,
)
def malware_intelligence(file_hash: str):
    try:
        return {"intelligence": lookup_hash(file_hash)}
    except ValueError as exc:
        return JSONResponse(
            status_code=422,
            content={"error": {"code": "invalid_hash", "message": str(exc)}},
        )


@app.get("/api/malware/analyses", response_model=AnalysisListResponse)
def list_malware_analyses(page: int = Query(default=1, ge=1), page_size: int = Query(default=20, ge=1, le=100)):
    records = AnalysisStore().list()
    start = (page - 1) * page_size
    selected = records[start:start + page_size]
    return {"analyses": selected, "pagination": {"page": page, "page_size": page_size,
            "total": len(records), "total_pages": (len(records) + page_size - 1) // page_size}}


def _find_analysis(analysis_id: str, records: list[dict[str, Any]]) -> dict[str, Any] | None:
    return next((record for record in records if record["analysis_id"] == analysis_id), None)


@app.get("/api/malware/analyses/{analysis_id}", response_model=AnalysisCase)
def get_malware_analysis(analysis_id: str):
    record = _find_analysis(analysis_id, AnalysisStore().list())
    if record is None:
        return JSONResponse(status_code=404, content={"error": {"code": "analysis_not_found", "message": "Analysis not found"}})
    return record


@app.post("/api/malware/analyses/{analysis_id}/kali-static", response_model=AnalysisCase)
def run_kali_static_analysis(analysis_id: str, payload: KaliStaticRequest):
    """Run fixed, read-only Kali tools against a file under the configured root."""
    store = AnalysisStore()
    records = store.list()
    record = _find_analysis(analysis_id, records)
    if record is None:
        return JSONResponse(status_code=404, content={"error": {"code": "analysis_not_found", "message": "Analysis not found"}})

    sample_hash = record["sample"]["sha256"]
    result = inspect_sample(payload.relative_path, sample_hash)
    static_analysis = record.get("static_analysis") or {
        "tool": "project-static-file-inspector",
        "tool_version": "1.0.0",
        "status": "partial",
        "results": {},
        "limitations": [],
    }
    static_analysis["results"]["kali_wsl"] = result
    static_analysis["status"] = "complete" if result["status"] == "complete" else "partial"
    # Replace limitations from any previous backend run instead of accumulating
    # them, so a stale host-WSL limitation cannot survive a container re-run.
    retained_limitations = [
        limitation
        for limitation in static_analysis.get("limitations", [])
        if not limitation.startswith("Kali WSL")
    ]
    static_analysis["limitations"] = list(dict.fromkeys(
        [*retained_limitations, *result["limitations"]]
    ))
    record["static_analysis"] = static_analysis
    store.save(records)
    return record


@app.get("/api/malware/samples/{sha256}", response_model=SampleLookupResponse)
def get_malware_sample(sha256: str):
    if not re.fullmatch(r"[a-fA-F0-9]{64}", sha256):
        return JSONResponse(status_code=422, content={"error": {"code": "invalid_hash", "message": "SHA-256 must contain 64 hexadecimal characters"}})
    normalized_hash = sha256.lower()
    matches = [record for record in AnalysisStore().list() if record["sample"]["sha256"] == normalized_hash]
    return {"sha256": normalized_hash, "analyses": [{"analysis_id": record["analysis_id"],
            "hash_status": record["sample"]["hash_status"], "sample": record["sample"]} for record in matches]}


@app.get("/api/malware/analyses/{analysis_id}/events", response_model=TelemetryListResponse)
def list_malware_events(analysis_id: str):
    record = _find_analysis(analysis_id, AnalysisStore().list())
    if record is None:
        return JSONResponse(status_code=404, content={"error": {"code": "analysis_not_found", "message": "Analysis not found"}})
    events = record["observations"].get("telemetry_events", [])
    return {"analysis_id": analysis_id, "events": events, "total": len(events)}


@app.get("/api/malware/analyses/{analysis_id}/findings", response_model=CorrelationResponse)
def get_malware_correlations(analysis_id: str):
    record = _find_analysis(analysis_id, AnalysisStore().list())
    if record is None:
        return JSONResponse(status_code=404, content={"error": {"code": "analysis_not_found", "message": "Analysis not found"}})
    # Findings are returned to the UI with the same stable-per-response alert IDs as
    # /api/alerts. The source rows are never modified.
    alerts = [response_alert(alert, position) for position, alert in enumerate(load_alerts())]
    return {"analysis_id": analysis_id, "findings": correlate_telemetry(record, alerts),
            "event_relationships": relate_telemetry_events(record),
            "indicator_matches": match_static_indicators_to_telemetry(record)}


@app.post("/api/malware/analyses/{analysis_id}/events")
def ingest_malware_events(analysis_id: str, payload: list[TelemetryEventInput] = Body(max_length=1000)):
    store = AnalysisStore()
    records = store.list()
    case = _find_analysis(analysis_id, records)
    if case is None:
        return JSONResponse(status_code=404, content={"error": {"code": "analysis_not_found", "message": "Analysis not found"}})
    serialized = json.dumps(
        [event.model_dump(mode="json") for event in payload],
        ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    if len(serialized.encode("utf-8")) > MAX_TELEMETRY_BATCH_BYTES:
        return JSONResponse(
            status_code=413,
            content={"error": {"code": "telemetry_payload_too_large",
                               "message": "Telemetry batch exceeds the local size limit"}},
        )
    observations = case["observations"]
    existing = observations.setdefault("telemetry_events", [])
    known_ids = {event["event_id"] for event in existing}
    expected_ids = [stable_event_id(analysis_id, event_input) for event_input in payload]
    if any(event_input.event_id is not None and event_input.event_id != expected
           for event_input, expected in zip(payload, expected_ids)):
        return JSONResponse(status_code=422, content={"error": {"code": "event_id_mismatch",
                                "message": "Telemetry event identifier does not match its content"}})
    accepted = 0
    duplicates = 0
    for event_input, event_id in zip(payload, expected_ids):
        if event_id in known_ids:
            duplicates += 1
            continue
        event = event_input.model_dump(mode="json")
        event["event_id"] = event_id
        existing.append(event)
        known_ids.add(event_id)
        accepted += 1
    if accepted:
        store.save(records)
    return {"analysis_id": analysis_id, "accepted": accepted, "duplicates": duplicates,
            "total_events": len(existing), "sample_hash_association":
            "verified" if case["sample"]["hash_status"] == "verified" else "not_verified"}
