"""Evidence-grounded AI explanation for one alert using a LOCAL Ollama model."""

from __future__ import annotations

import json
import os
import re
import threading
import urllib.error
import urllib.request
from typing import Any, Protocol

DEFAULT_BASE_URL = os.environ.get("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
DEFAULT_MODEL = "qwen2.5:1.5b-instruct"
DEFAULT_TIMEOUT_SECONDS = 120.0
MAX_FIELD_CHARS = 300

INDICATOR_PATTERNS = {
    "ip": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "hash": re.compile(r"\b[a-fA-F0-9]{32,64}\b"),
    "timestamp": re.compile(r"\b\d{4}-\d{2}-\d{2}T[\d:.+\-Z]+\b"),
    "domain": re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b"),
}
REQUIRED_KEYS = ("summary", "observed_facts", "possible_interpretation",
                 "recommended_investigation_steps", "mitre_attack", "confidence", "limitations")
_INFERENCE_LOCK = threading.BoundedSemaphore(1)
PROMPT_FIELDS = ("source_tool", "rule_id", "severity", "timestamp_utc", "src_ip", "src_port",
                 "dst_ip", "dst_port", "protocol", "title", "hostname", "url", "uid",
                 "flow_id", "signature_id", "capture_id", "capture_sha256", "analysis_run_id")


class AIExplanationError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 503) -> None:
        self.code = code
        self.message = message
        self.status_code = status_code
        super().__init__(message)


class ExplanationProvider(Protocol):
    name: str

    def explain(self, prompt: str, *, timeout: float) -> str: ...


class OllamaProvider:
    name = "ollama-local"

    def __init__(self, base_url: str = DEFAULT_BASE_URL, model: str = DEFAULT_MODEL) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model

    def explain(self, prompt: str, *, timeout: float) -> str:
        payload = {"model": self.model, "prompt": prompt, "stream": False, "format": "json",
                   "options": {"temperature": 0.2, "num_predict": 420}}
        request = urllib.request.Request(
            self.base_url + "/api/generate",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                body = json.load(response)
        except urllib.error.HTTPError as exc:
            raise AIExplanationError("ai_provider_error", "The local AI model returned an error", 502) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise AIExplanationError("ai_provider_unavailable", "The local AI model is unavailable", 503) from exc
        text = body.get("response") if isinstance(body, dict) else None
        if not isinstance(text, str) or not text.strip():
            raise AIExplanationError("ai_provider_invalid_response", "The local AI model returned an empty response", 502)
        return text


def _flatten(value: Any) -> list[str]:
    if isinstance(value, dict):
        out: list[str] = []
        for item in value.values():
            out.extend(_flatten(item))
        return out
    if isinstance(value, list):
        out: list[str] = []
        for item in value:
            out.extend(_flatten(item))
        return out
    if value is None:
        return []
    return [str(value)]


def _known_tokens(alert: dict[str, Any]) -> set[str]:
    tokens: set[str] = set()
    for text in _flatten(alert):
        for token in re.split(r"[\s,;\"'\[\]{}()<>]+", text):
            token = token.strip().rstrip(".").casefold()
            if token:
                tokens.add(token)
    return tokens


def unverified_indicators(text: str, alert: dict[str, Any]) -> list[str]:
    known = _known_tokens(alert)
    missing: list[str] = []
    for kind, pattern in INDICATOR_PATTERNS.items():
        for value in pattern.findall(text):
            if value.casefold() not in known:
                missing.append(f"{kind}:{value}")
    return sorted(set(missing))


def build_prompt(alert: dict[str, Any], alert_id: str) -> str:
    fields = {key: (str(alert[key])[:MAX_FIELD_CHARS] if alert.get(key) is not None else None)
              for key in PROMPT_FIELDS if key in alert}
    return (
        "You are a SOC analyst assistant. Use ONLY the alert fields below. "
        "Do not invent IP addresses, hashes, timestamps, domains, ports or events. "
        "Copy src_ip strictly as the Source and dst_ip strictly as the Destination, exactly as given; never swap them. "
        "Never describe an address as internal or external: that is not in the alert data. "
        "Some alerts describe the response direction; report the fields as given and do not reinterpret them. "
        "Do not state that a compromise, C2 or exfiltration occurred. "
        "Return ONLY a JSON object with exactly these keys: summary (string), "
        "observed_facts (array of strings), possible_interpretation (string), "
        "recommended_investigation_steps (array of strings), mitre_attack (array; empty unless the "
        "evidence names a technique), confidence (string), limitations (array of strings).\n"
        f"ALERT {alert_id}: {json.dumps(fields, ensure_ascii=False)}")



IP = r"(\d{1,3}(?:\.\d{1,3}){3})"


def _texts(value: Any) -> list[str]:
    if isinstance(value, dict):
        out: list[str] = []
        for item in value.values():
            out.extend(_texts(item))
        return out
    if isinstance(value, list):
        out: list[str] = []
        for item in value:
            out.extend(_texts(item))
        return out
    if isinstance(value, (str, int, float)):
        return [str(value)]
    return []


def _role_ips(text: str, role: str) -> list[str]:
    patterns = (
        role + r"[^.;\n]{0,40}?" + IP,
        IP + r"[^.;\n]{0,25}?(?:is|was)\s+the\s+" + role,
    )
    found: list[str] = []
    for pattern in patterns:
        found.extend(m.group(1) for m in re.finditer(pattern, text, re.IGNORECASE))
    return found


def _direction_conflicts(payload: dict[str, Any], alert: dict[str, Any]) -> list[str]:
    src = str(alert.get("src_ip") or "")
    dst = str(alert.get("dst_ip") or "")
    conflicts: list[str] = []
    for field, value in payload.items():
        for text in _texts(value):
            for role, expected in (("source", src), ("destination", dst)):
                if not expected:
                    continue
                if any(ip != expected for ip in _role_ips(text, role)):
                    conflicts.append(f"{field}:{role}")
    return sorted(set(conflicts))


def parse_explanation(raw: str, alert: dict[str, Any]) -> dict[str, Any]:
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AIExplanationError("ai_response_invalid", "The local AI model returned invalid JSON", 502) from exc
    if not isinstance(payload, dict):
        raise AIExplanationError("ai_response_invalid", "The local AI model returned a non-object response", 502)
    missing = [key for key in REQUIRED_KEYS if key not in payload]
    if missing:
        raise AIExplanationError("ai_response_incomplete", "The local AI model omitted required fields", 502)
    if not isinstance(payload["summary"], str) or not isinstance(payload["possible_interpretation"], str):
        raise AIExplanationError("ai_response_invalid", "The local AI model returned invalid field types", 502)
    for key in ("observed_facts", "recommended_investigation_steps", "mitre_attack", "limitations"):
        if not isinstance(payload[key], list):
            raise AIExplanationError("ai_response_invalid", "The local AI model returned invalid field types", 502)
    conflicts = _direction_conflicts(payload, alert)
    if conflicts:
        raise AIExplanationError(
            "ai_direction_conflict",
            "The AI response assigned an address to the wrong role (" + ", ".join(conflicts) + "); retry.",
            502)

    verified, unverified = [], []
    for fact in payload["observed_facts"]:
        claim = str(fact)
        bad = unverified_indicators(claim, alert)
        if bad:
            unverified.append({"claim": claim, "unverified_indicators": bad})
        else:
            verified.append(claim)

    mitre = [{"mapping": str(item), "supported": False,
              "reason": "No ATT&CK technique ID appears in the alert fields; mapping is unverified."}
             for item in payload["mitre_attack"]]

    return {
        "ai_generated": True,
        "summary": payload["summary"],
        "observed_facts_verified": verified,
        "observed_facts_unverified": unverified,
        "possible_interpretation": payload["possible_interpretation"],
        "recommended_investigation_steps": [str(item) for item in payload["recommended_investigation_steps"]],
        "mitre_attack": mitre,
        "mitre_attack_supported": False,
        "confidence": payload["confidence"],
        "limitations": [str(item) for item in payload["limitations"]],
    }


def explain_alert(alert_id: str, alert: dict[str, Any], provider: ExplanationProvider | None = None,
                  timeout: float | None = None) -> dict[str, Any]:
    if not isinstance(alert, dict) or not alert:
        raise AIExplanationError("alert_invalid", "Alert data is invalid", 422)
    provider = provider or OllamaProvider()
    if not _INFERENCE_LOCK.acquire(blocking=False):
        raise AIExplanationError("ai_busy", "Another AI explanation is already running", 429)
    try:
        raw = provider.explain(build_prompt(alert, alert_id), timeout=DEFAULT_TIMEOUT_SECONDS if timeout is None else timeout)
    finally:
        _INFERENCE_LOCK.release()
    result = parse_explanation(raw, alert)
    result.update({"alert_id": alert_id, "provider": provider.name, "model": getattr(provider, "model", None)})
    return result
