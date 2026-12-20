import copy
import json

import pytest

import api.ai_explainer as ai

ALERT = {"alert_id": "alert-000001", "source_tool": "Zeek", "rule_id": "NET-003", "severity": "medium",
         "timestamp_utc": "2024-03-15T11:39:57.590382+00:00", "src_ip": "170.40.150.126",
         "dst_ip": "73.124.22.98", "title": "Candidate periodic connection", "protocol": None}
VALID = {"summary": "Periodic connection between 170.40.150.126 and 73.124.22.98.",
         "observed_facts": ["src 170.40.150.126", "at 2024-03-15T11:39:57.590382+00:00"],
         "possible_interpretation": "Could be a benign keepalive; not confirmed.",
         "recommended_investigation_steps": ["Check destination reputation"],
         "mitre_attack": ["T1071"], "confidence": "low", "limitations": ["No payload data"]}


class MockProvider:
    name = "mock-local"

    def __init__(self, response=None, error=None):
        self.response, self.error, self.calls = response, error, 0

    def explain(self, prompt, *, timeout):
        self.calls += 1
        if self.error:
            raise self.error
        return self.response


def test_successful_structured_response():
    result = ai.explain_alert("alert-000001", ALERT, provider=MockProvider(json.dumps(VALID)))
    assert result["ai_generated"] is True
    assert result["alert_id"] == "alert-000001"
    assert result["observed_facts_verified"]
    assert result["mitre_attack_supported"] is False


def test_malformed_model_response():
    with pytest.raises(ai.AIExplanationError) as caught:
        ai.explain_alert("alert-000001", ALERT, provider=MockProvider("not json"))
    assert caught.value.code == "ai_response_invalid"


def test_missing_required_fields():
    with pytest.raises(ai.AIExplanationError) as caught:
        ai.explain_alert("alert-000001", ALERT, provider=MockProvider(json.dumps({"summary": "x"})))
    assert caught.value.code == "ai_response_incomplete"


def test_empty_model_response():
    with pytest.raises(ai.AIExplanationError):
        ai.explain_alert("alert-000001", ALERT, provider=MockProvider(""))


def test_unverified_ip_is_not_a_verified_fact():
    payload = dict(VALID, observed_facts=["connected to 8.8.8.8"])
    result = ai.explain_alert("alert-000001", ALERT, provider=MockProvider(json.dumps(payload)))
    assert result["observed_facts_verified"] == []
    assert result["observed_facts_unverified"][0]["unverified_indicators"] == ["ip:8.8.8.8"]


def test_unsupported_mitre_mapping_is_marked():
    result = ai.explain_alert("alert-000001", ALERT, provider=MockProvider(json.dumps(VALID)))
    assert result["mitre_attack"][0]["supported"] is False
    assert "unverified" in result["mitre_attack"][0]["reason"]


def test_provider_unavailable():
    provider = MockProvider(error=ai.AIExplanationError("ai_provider_unavailable", "The local AI model is unavailable", 503))
    with pytest.raises(ai.AIExplanationError) as caught:
        ai.explain_alert("alert-000001", ALERT, provider=provider)
    assert caught.value.status_code == 503


def test_provider_timeout():
    provider = MockProvider(error=ai.AIExplanationError("ai_provider_unavailable", "The local AI model is unavailable", 503))
    with pytest.raises(ai.AIExplanationError):
        ai.explain_alert("alert-000001", ALERT, provider=provider, timeout=0.1)


def test_alert_data_is_not_modified():
    before = copy.deepcopy(ALERT)
    ai.explain_alert("alert-000001", ALERT, provider=MockProvider(json.dumps(VALID)))
    assert ALERT == before


def test_invalid_alert_data():
    with pytest.raises(ai.AIExplanationError) as caught:
        ai.explain_alert("alert-000001", {})
    assert caught.value.status_code == 422


def test_concurrent_request_is_rejected():
    ai._INFERENCE_LOCK.acquire()
    try:
        with pytest.raises(ai.AIExplanationError) as caught:
            ai.explain_alert("alert-000001", ALERT, provider=MockProvider(json.dumps(VALID)))
    finally:
        ai._INFERENCE_LOCK.release()
    assert caught.value.status_code == 429


def test_explain_route_404_and_success(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    import api.main as main

    store = tmp_path / "alerts.json"
    store.write_text(json.dumps({"alerts": [ALERT], "captures": [{"capture_id": "cap-a"}]}), encoding="utf-8")
    monkeypatch.setenv("UNIFIED_ALERTS_PATH", str(store))
    client = TestClient(main.app)

    missing = client.post("/api/alerts/alert-000999/explain")
    assert missing.status_code == 404

    monkeypatch.setattr(main, "explain_alert", lambda alert_id, alert: {"ai_generated": True, "alert_id": alert_id})
    ok = client.post("/api/alerts/alert-000001/explain")
    assert ok.status_code == 200
    assert ok.json()["explanation"]["alert_id"] == "alert-000001"

    def unavailable(alert_id, alert):
        raise ai.AIExplanationError("ai_provider_unavailable", "The local AI model is unavailable", 503)

    monkeypatch.setattr(main, "explain_alert", unavailable)
    failed = client.post("/api/alerts/alert-000001/explain")
    assert failed.status_code == 503
    assert failed.json()["error"]["code"] == "ai_provider_unavailable"


import os

_DATA = "/mnt/d/DockerData/NetSentry-preservation/final-candidate-20261217/runtime/alerts.json"


def _real_row(rule, src=None, dst=None):
    if not os.path.exists(_DATA):
        pytest.skip(f"real dataset not found at {_DATA}")
    matches = []
    for row in json.load(open(_DATA, encoding="utf-8"))["alerts"]:
        if row.get("rule_id") != rule:
            continue
        if src is not None and row.get("src_ip") != src:
            continue
        if dst is not None and row.get("dst_ip") != dst:
            continue
        matches.append(row)
    if not matches:
        pytest.skip(f"row {rule} {src}->{dst} not found in the real dataset")
    if len({row.get("capture_id") for row in matches}) > 1:
        pytest.skip(f"ambiguous {rule} {src}->{dst} across captures")
    return matches[0]


def test_prompt_states_the_direction_rule():
    row = _real_row("SURICATA-2016141", "10.10.1.128", "107.175.82.242")
    prompt = ai.build_prompt(row, "alert-000001")
    assert "never swap" in prompt
    assert "internal or external" in prompt


@pytest.mark.parametrize("summary", [
    "The source is 107.175.82.242.",
    "Source IP: 107.175.82.242.",
    "107.175.82.242 was the source.",
    "10.10.1.128 is the destination.",
])
def test_swap_phrasings_are_blocked_on_the_request_row(summary):
    row = _real_row("SURICATA-2016141", "10.10.1.128", "107.175.82.242")
    payload = dict(VALID, summary=summary)
    with pytest.raises(ai.AIExplanationError) as caught:
        ai.explain_alert("alert-000001", row, provider=MockProvider(json.dumps(payload)))
    assert caught.value.code == "ai_direction_conflict"
    assert caught.value.status_code == 502


def test_plain_ip_mention_is_not_a_conflict():
    row = _real_row("SURICATA-2016141", "10.10.1.128", "107.175.82.242")
    payload = dict(VALID, summary="Traffic involved 8.8.8.8 among other addresses.")
    result = ai.explain_alert("alert-000001", row, provider=MockProvider(json.dumps(payload)))
    assert result["summary"]


def test_response_row_accepts_the_same_roles():
    row = _real_row("SURICATA-2014819", "107.175.82.242", "10.10.1.128")
    payload = dict(VALID, summary="The source is 107.175.82.242 and the destination is 10.10.1.128.")
    result = ai.explain_alert("alert-000002", row, provider=MockProvider(json.dumps(payload)))
    assert result["summary"]


def test_conflict_in_a_secondary_displayed_field_blocks_result():
    row = _real_row("SURICATA-2016141", "10.10.1.128", "107.175.82.242")
    payload = dict(VALID, limitations=["Maybe the source 8.8.8.8 is wrong"])
    with pytest.raises(ai.AIExplanationError) as caught:
        ai.explain_alert("alert-000001", row, provider=MockProvider(json.dumps(payload)))
    assert "limitations:source" in caught.value.message
