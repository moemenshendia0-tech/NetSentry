"""Regression tests for capture provenance in combine_capture_alerts."""

import json

import pytest

from scripts import combine_capture_alerts


def _capture(capture_id, name=None, sha="0" * 64):
    return {
        "capture_id": capture_id,
        "capture_name": name or capture_id,
        "capture_sha256": sha,
    }


def _alert(capture_id, n, source="Suricata", rule=None):
    return {
        "capture_id": capture_id,
        "source_tool": source,
        "rule_id": rule or f"R-{n}",
        "src_ip": f"10.0.0.{n}",
        "dst_ip": "10.0.1.1",
        "timestamp_utc": f"2026-12-08T00:00:{n:02d}+00:00",
    }


def _bundle(tmp_path, name, captures, alerts):
    path = tmp_path / name
    path.write_text(
        json.dumps({"captures": captures, "alerts": alerts}), encoding="utf-8"
    )
    return path


def _combine(tmp_path, inputs):
    specs = combine_capture_alerts.load_specs(None, inputs)
    out = tmp_path / "out"
    result = combine_capture_alerts.combine(specs, out)
    return json.loads(result.read_text(encoding="utf-8"))


def test_single_capture_is_preserved(tmp_path):
    source = _bundle(
        tmp_path, "one.json", [_capture("cap-a")], [_alert("cap-a", 1), _alert("cap-a", 2)]
    )
    payload = _combine(tmp_path, [source])
    assert payload["alert_count"] == 2
    assert [c["capture_id"] for c in payload["captures"]] == ["cap-a"]
    assert {a["capture_id"] for a in payload["alerts"]} == {"cap-a"}


def test_multiple_single_capture_inputs_keep_their_identity(tmp_path):
    a = _bundle(tmp_path, "a.json", [_capture("cap-a")], [_alert("cap-a", 1), _alert("cap-a", 2)])
    b = _bundle(tmp_path, "b.json", [_capture("cap-b")], [_alert("cap-b", 3)])
    payload = _combine(tmp_path, [a, b])
    assert payload["alert_count"] == 3
    assert {c["capture_id"] for c in payload["captures"]} == {"cap-a", "cap-b"}
    per_capture = {}
    for alert in payload["alerts"]:
        per_capture[alert["capture_id"]] = per_capture.get(alert["capture_id"], 0) + 1
    assert per_capture == {"cap-a": 2, "cap-b": 1}


def test_multi_capture_input_is_rejected_without_reassigning(tmp_path):
    source = _bundle(
        tmp_path,
        "multi.json",
        [_capture("cap-a"), _capture("cap-b")],
        [_alert("cap-a", 1), _alert("cap-b", 2)],
    )
    with pytest.raises(combine_capture_alerts.CombineError, match="one capture per input"):
        combine_capture_alerts.load_specs(None, [source])
    assert not (tmp_path / "out").exists()


def test_missing_or_empty_capture_id_is_rejected(tmp_path):
    cases = (
        ("missing.json", [{"capture_name": "x"}]),
        ("empty.json", [{"capture_id": ""}]),
    )
    for name, captures in cases:
        source = _bundle(tmp_path, name, captures, [])
        specs = combine_capture_alerts.load_specs(None, [source])
        with pytest.raises(combine_capture_alerts.CombineError, match="capture_id"):
            combine_capture_alerts.combine(specs, tmp_path / f"out-{name}")


def test_alert_capture_mismatch_is_rejected(tmp_path):
    source = _bundle(tmp_path, "mismatch.json", [_capture("cap-a")], [_alert("cap-b", 1)])
    specs = combine_capture_alerts.load_specs(None, [source])
    with pytest.raises(combine_capture_alerts.CombineError, match="does not match"):
        combine_capture_alerts.combine(specs, tmp_path / "out")


def test_recombine_is_deterministic_and_does_not_duplicate(tmp_path):
    a = _bundle(tmp_path, "a.json", [_capture("cap-a")], [_alert("cap-a", 1)])
    b = _bundle(tmp_path, "b.json", [_capture("cap-b")], [_alert("cap-b", 2)])
    first = _combine(tmp_path, [a, b])
    specs = combine_capture_alerts.load_specs(None, [a, b])
    second = json.loads(
        combine_capture_alerts.combine(specs, tmp_path / "out2").read_text(encoding="utf-8")
    )
    assert first["alert_count"] == second["alert_count"] == 2
    assert sorted(a["capture_id"] for a in first["alerts"]) == sorted(
        a["capture_id"] for a in second["alerts"]
    )


def test_similar_alerts_are_not_deduplicated(tmp_path):
    # Same rule, endpoints, and timestamp; flow_id differs. Both must be kept.
    one = _alert("cap-a", 1, rule="SAME")
    one["flow_id"] = "1"
    two = dict(one, flow_id="2")
    source = _bundle(tmp_path, "similar.json", [_capture("cap-a")], [one, two])
    payload = _combine(tmp_path, [source])
    assert payload["alert_count"] == 2
