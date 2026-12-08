import hashlib
import io
import json
import urllib.error

import pytest
from fastapi.testclient import TestClient

import api.kali_static as kali_static
import api.main as api_main
from api.malware_analysis import AnalysisStore
from api.malware_static import analyze_local_file


def _case_for(sample, store_path):
    case = analyze_local_file(sample, analysis_id="synthetic-kali-fixture", evidence_classification="synthetic_fixture")
    AnalysisStore(store_path).save([case])
    return case


def test_static_invocation_is_fixed_allowlist_bounded_and_preserves_hash(tmp_path, monkeypatch):
    root = tmp_path / "samples"
    root.mkdir()
    sample = root / "fixture.bin"
    sample.write_bytes(b"HARMLESS SYNTHETIC STATIC FIXTURE\x00https://example.test/\n")
    digest = hashlib.sha256(sample.read_bytes()).hexdigest()
    calls = []

    monkeypatch.setenv("KALI_STATIC_ANALYSIS_ROOT", str(root))
    monkeypatch.setenv("MALWAREBAZAAR_AUTH_KEY", "must-not-reach-kali")
    monkeypatch.setattr(kali_static.shutil, "which", lambda _: "/usr/bin/wsl.exe")

    def fake_run(executable, args, sample_path=None):
        calls.append((executable, args, sample_path))
        return {"status": "complete", "exit_code": 0, "output": "synthetic tool output", "output_truncated": False}

    monkeypatch.setattr(kali_static, "_run", fake_run)
    result = kali_static.inspect_sample("fixture.bin", digest)

    assert result["sample_sha256_before"] == digest
    assert result["sample_sha256_after"] == digest
    assert result["status"] == "complete"
    assert set(result["tools"]) == set(kali_static.TOOLS)
    assert all(call[0] in {item[0] for item in kali_static.TOOLS.values()} for call in calls)
    assert all(call[2] is None or call[2] == str(sample) for call in calls)
    assert "must-not-reach-kali" not in str(kali_static._safe_child_environment())
    assert result["execution_policy"]["sample_execution"] == "prohibited and not performed"


@pytest.mark.parametrize("relative_path", ["../outside.bin", "/etc/passwd", "sub/../../outside", "\\etc\\passwd"])
def test_static_inspection_rejects_paths_outside_configured_root(tmp_path, monkeypatch, relative_path):
    root = tmp_path / "samples"
    root.mkdir()
    monkeypatch.setenv("KALI_STATIC_ANALYSIS_ROOT", str(root))
    with pytest.raises(kali_static.KaliStaticError) as caught:
        kali_static._resolve_sample(relative_path)
    assert caught.value.code == "sample_path_invalid"


def test_static_inspection_rejects_symlinks_and_oversized_files(tmp_path, monkeypatch):
    root = tmp_path / "samples"
    root.mkdir()
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"safe")
    (root / "linked.bin").symlink_to(outside)
    monkeypatch.setenv("KALI_STATIC_ANALYSIS_ROOT", str(root))
    with pytest.raises(kali_static.KaliStaticError, match="Symbolic-link"):
        kali_static._resolve_sample("linked.bin")

    oversized = root / "oversized.bin"
    with oversized.open("wb") as output:
        output.truncate(kali_static.MAX_SAMPLE_BYTES + 1)
    with pytest.raises(kali_static.KaliStaticError) as caught:
        kali_static._resolve_sample("oversized.bin")
    assert caught.value.code == "sample_size_invalid"


def test_static_inspection_rejects_hash_mismatch_before_tools_run(tmp_path, monkeypatch):
    root = tmp_path / "samples"
    root.mkdir()
    sample = root / "fixture.bin"
    sample.write_bytes(b"SAFE FIXTURE")
    monkeypatch.setenv("KALI_STATIC_ANALYSIS_ROOT", str(root))
    monkeypatch.setattr(kali_static.shutil, "which", lambda _: "/usr/bin/wsl.exe")
    monkeypatch.setattr(kali_static, "_run", lambda *args: pytest.fail("tool invocation must not occur"))

    with pytest.raises(kali_static.KaliStaticError) as caught:
        kali_static.inspect_sample("fixture.bin", "0" * 64)
    assert caught.value.code == "sample_hash_mismatch"


def test_missing_clamav_signatures_are_reported_as_unavailable(tmp_path, monkeypatch):
    root = tmp_path / "samples"
    root.mkdir()
    sample = root / "fixture.bin"
    sample.write_bytes(b"SAFE FIXTURE")
    digest = hashlib.sha256(sample.read_bytes()).hexdigest()
    monkeypatch.setenv("KALI_STATIC_ANALYSIS_ROOT", str(root))
    monkeypatch.setattr(kali_static.shutil, "which", lambda _: "/usr/bin/wsl.exe")

    def fake_run(executable, args, sample_path=None):
        if executable == kali_static.TOOLS["clamscan"][0] and sample_path is not None:
            return {"status": "tool_error", "output": "No supported database files found"}
        return {"status": "complete", "exit_code": 0, "output": "tool version", "output_truncated": False}

    monkeypatch.setattr(kali_static, "_run", fake_run)
    result = kali_static.inspect_sample("fixture.bin", digest)
    assert result["tools"]["clamscan"]["status"] == "unavailable"
    assert "no scan result" in result["tools"]["clamscan"]["output"]


def test_tool_output_limit_terminates_process_and_caps_saved_output(tmp_path, monkeypatch):
    fake_wsl = tmp_path / "fake-wsl"
    fake_wsl.write_text("#!/usr/bin/python3\nprint('x' * 40000)\n", encoding="utf-8")
    fake_wsl.chmod(0o700)
    monkeypatch.setattr(kali_static.shutil, "which", lambda _: str(fake_wsl))

    result = kali_static._run("/usr/bin/file", ("--version",))

    assert result["status"] == "output_limit"
    assert result["output_truncated"] is True
    assert len(result["output"].encode()) == kali_static.MAX_TOOL_OUTPUT_BYTES


def test_tool_timeout_is_enforced(tmp_path, monkeypatch):
    fake_wsl = tmp_path / "fake-wsl"
    fake_wsl.write_text("#!/usr/bin/python3\nimport time\ntime.sleep(2)\n", encoding="utf-8")
    fake_wsl.chmod(0o700)
    monkeypatch.setattr(kali_static.shutil, "which", lambda _: str(fake_wsl))
    monkeypatch.setattr(kali_static, "HOST_TIMEOUT_SECONDS", 0.1)

    result = kali_static._run("/usr/bin/file", ("--version",))

    assert result["status"] == "timeout"


def test_yara_uses_configured_reviewed_rule_directory(tmp_path, monkeypatch):
    root = tmp_path / "samples"
    root.mkdir()
    sample = root / "fixture.bin"
    sample.write_bytes(b"NetSentry benign ELF fixture")
    digest = hashlib.sha256(sample.read_bytes()).hexdigest()
    rules = tmp_path / "test-only-rules"
    rules.mkdir()
    (rules / "integration-test.yar").write_text(
        'rule Test_Only { strings: $a = "NetSentry benign ELF fixture" condition: $a }\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("KALI_STATIC_ANALYSIS_ROOT", str(root))
    monkeypatch.setenv("KALI_YARA_RULES_DIR", str(rules))
    monkeypatch.setattr(kali_static.shutil, "which", lambda _: "/usr/bin/wsl.exe")
    calls = []

    def fake_run(executable, args, sample_path=None):
        calls.append((executable, args, sample_path))
        if executable == "/usr/bin/yara" and sample_path is not None:
            return {"status": "complete", "exit_code": 0, "output": "Test_Only <selected-sample>", "output_truncated": False}
        return {"status": "complete", "exit_code": 0, "output": "tool version", "output_truncated": False}

    monkeypatch.setattr(kali_static, "_run", fake_run)
    result = kali_static.inspect_sample("fixture.bin", digest)

    assert result["tools"]["yara"]["status"] == "complete"
    yara_scans = [call for call in calls if call[0] == "/usr/bin/yara" and call[2] is not None]
    assert len(yara_scans) == 1
    assert str(rules / "integration-test.yar") in yara_scans[0][1]
    assert yara_scans[0][2] == str(sample)


def test_yara_reports_not_run_without_rules_and_survives_invalid_config(tmp_path, monkeypatch):
    root = tmp_path / "samples"
    root.mkdir()
    sample = root / "fixture.bin"
    sample.write_bytes(b"HARMLESS SYNTHETIC TEST DATA")
    digest = hashlib.sha256(sample.read_bytes()).hexdigest()
    monkeypatch.setenv("KALI_STATIC_ANALYSIS_ROOT", str(root))
    monkeypatch.delenv("KALI_YARA_RULES_DIR", raising=False)
    monkeypatch.setattr(kali_static.shutil, "which", lambda _: "/usr/bin/wsl.exe")
    monkeypatch.setattr(
        kali_static,
        "_run",
        lambda *args, **kwargs: {"status": "complete", "exit_code": 0, "output": "tool version", "output_truncated": False},
    )

    result = kali_static.inspect_sample("fixture.bin", digest)
    assert result["tools"]["yara"]["status"] == "not_run"

    monkeypatch.setenv("KALI_YARA_RULES_DIR", str(tmp_path / "missing-rules"))
    result = kali_static.inspect_sample("fixture.bin", digest)
    assert result["tools"]["yara"]["status"] == "unavailable"
    assert "unavailable or invalid" in result["tools"]["yara"]["output"]
    assert result["status"] == "partial"


class _StubServiceResponse:
    def __init__(self, payload: bytes):
        self._payload = payload

    def read(self, _limit):
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


def _stub_service_payload(digest):
    return {
        "status": "partial",
        "sample_sha256_before": digest,
        "sample_sha256_after": digest,
        "tools": {"file": {"status": "complete", "output": "synthetic tool output"}},
        "tool_versions": {"file": {"status": "available", "output": "file 5.0"}},
        "limitations": ["Synthetic test only; no verdict."],
        "execution_policy": {"sample_execution": "prohibited and not performed"},
    }


def _service_fixture(tmp_path, monkeypatch):
    root = tmp_path / "samples"
    root.mkdir()
    sample = root / "fixture.bin"
    sample.write_bytes(b"HARMLESS SYNTHETIC STATIC FIXTURE")
    digest = hashlib.sha256(sample.read_bytes()).hexdigest()
    monkeypatch.setenv("KALI_STATIC_ANALYSIS_ROOT", str(root))
    monkeypatch.setenv("KALI_STATIC_SERVICE_URL", "http://kali-static:9000/")
    return digest


def test_service_backend_is_used_when_configured(tmp_path, monkeypatch):
    digest = _service_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(kali_static.shutil, "which", lambda _: pytest.fail("WSL must not be used when the service is configured"))
    requests = []

    def fake_urlopen(request, timeout):
        requests.append((request.full_url, timeout, request.data))
        return _StubServiceResponse(json.dumps(_stub_service_payload(digest)).encode())

    monkeypatch.setattr(kali_static.urllib.request, "urlopen", fake_urlopen)
    result = kali_static.inspect_sample("fixture.bin", digest)

    assert result == _stub_service_payload(digest)
    assert requests[0][0] == "http://kali-static:9000/inspect"
    assert requests[0][1] == kali_static.SERVICE_TIMEOUT_SECONDS
    assert json.loads(requests[0][2]) == {"relative_path": "fixture.bin", "expected_sha256": digest}


@pytest.mark.parametrize(
    "payload",
    [
        {"status": "complete"},
        {
            "status": "complete",
            "sample_sha256_before": "f" * 64,
            "sample_sha256_after": "f" * 64,
            "tools": {},
            "tool_versions": {},
            "limitations": [],
        },
    ],
)
def test_service_backend_rejects_invalid_response(tmp_path, monkeypatch, payload):
    digest = _service_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(
        kali_static.urllib.request,
        "urlopen",
        lambda request, timeout: _StubServiceResponse(json.dumps(payload).encode()),
    )

    with pytest.raises(kali_static.KaliStaticError) as caught:
        kali_static.inspect_sample("fixture.bin", digest)
    assert caught.value.code == "kali_service_invalid_response"
    assert caught.value.status_code == 502


def test_service_backend_maps_service_errors(tmp_path, monkeypatch):
    digest = _service_fixture(tmp_path, monkeypatch)
    body = json.dumps({"error": {"code": "sample_hash_mismatch", "message": "The selected file does not match the analysis record"}}).encode()

    def fake_urlopen(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 409, "Conflict", {}, io.BytesIO(body))

    monkeypatch.setattr(kali_static.urllib.request, "urlopen", fake_urlopen)
    with pytest.raises(kali_static.KaliStaticError) as caught:
        kali_static.inspect_sample("fixture.bin", digest)
    assert caught.value.code == "sample_hash_mismatch"
    assert caught.value.status_code == 409


def test_analysis_endpoint_persists_kali_results_without_path_or_verdict(tmp_path, monkeypatch):
    root = tmp_path / "samples"
    root.mkdir()
    sample = root / "fixture.bin"
    sample.write_bytes(b"HARMLESS SYNTHETIC TEST DATA")
    store_path = tmp_path / "analysis-store.json"
    case = _case_for(sample, store_path)
    monkeypatch.setenv("MALWARE_ANALYSIS_STORE_PATH", str(store_path))
    monkeypatch.setenv("KALI_STATIC_ANALYSIS_ROOT", str(root))
    monkeypatch.setattr(api_main, "inspect_sample", lambda path, digest: {
        "status": "complete", "sample_sha256_before": digest, "sample_sha256_after": digest,
        "tools": {"file": {"status": "complete", "output": "synthetic data"}},
        "tool_versions": {}, "limitations": ["Synthetic test only; no verdict."],
        "execution_policy": {"sample_execution": "prohibited and not performed"},
    })

    response = TestClient(api_main.app).post(
        f"/api/malware/analyses/{case['analysis_id']}/kali-static",
        json={"relative_path": "fixture.bin"},
    )

    assert response.status_code == 200
    persisted = AnalysisStore(store_path).list()[0]
    results = persisted["static_analysis"]["results"]["kali_wsl"]
    assert results["sample_sha256_before"] == case["sample"]["sha256"]
    assert "path" not in str(persisted).lower()
    assert "verdict" not in results
    assert response.json()["static_analysis"]["results"]["kali_wsl"] == results


def test_analysis_endpoint_rejects_extra_path_fields_and_unknown_analysis(tmp_path, monkeypatch):
    store_path = tmp_path / "empty-store.json"
    AnalysisStore(store_path).save([])
    monkeypatch.setenv("MALWARE_ANALYSIS_STORE_PATH", str(store_path))
    client = TestClient(api_main.app)

    missing = client.post("/api/malware/analyses/missing/kali-static", json={"relative_path": "x", "absolute_path": "/etc/passwd"})
    assert missing.status_code == 422
    unknown = client.post("/api/malware/analyses/missing/kali-static", json={"relative_path": "x"})
    assert unknown.status_code == 404
