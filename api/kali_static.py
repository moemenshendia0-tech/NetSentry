"""Bounded read-only static inspection through a dedicated Kali container.

The preferred backend is the internal ``kali-static`` Docker service
(``KALI_STATIC_SERVICE_URL``). The legacy ``wsl.exe -d kali-linux`` path is
retained as a host-side fallback when the service URL is not configured.
Either way, this module accepts only a path relative to an operator-configured
root and invokes a fixed allowlist without a shell. No tool extracts or
executes samples.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import selectors
import shutil
import stat
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path, PurePosixPath
from typing import Any

MAX_SAMPLE_BYTES = 64 * 1024 * 1024
MAX_TOOL_OUTPUT_BYTES = 24 * 1024
MAX_SERVICE_RESPONSE_BYTES = 4 * 1024 * 1024
# The service runs at most 10 tools twice (version + inspection), each bounded
# by a 15 s host deadline, so 300 s covers its worst case. A typical inspection
# of the demo fixture completes in about 20 s.
SERVICE_TIMEOUT_SECONDS = 300
TOOL_TIMEOUT_SECONDS = 12
HOST_TIMEOUT_SECONDS = TOOL_TIMEOUT_SECONDS + 3
SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
YARA_RULE_SUFFIXES = frozenset({".yar", ".yara"})
MAX_YARA_RULES_BYTES = 1024 * 1024


class KaliStaticError(ValueError):
    def __init__(self, code: str, message: str, status_code: int = 422):
        self.code = code
        self.message = message
        self.status_code = status_code
        super().__init__(message)


# Tool name -> fixed executable, version arguments, and inspection arguments.
# Archive scanning is explicitly disabled; no extraction or rule download occurs.
TOOLS: dict[str, tuple[str, tuple[str, ...], tuple[str, ...]]] = {
    "file": ("/usr/bin/file", ("--version",), ("--brief", "--")),
    "strings": ("/usr/bin/strings", ("--version",), ("--bytes=5", "--")),
    "readelf": ("/usr/bin/readelf", ("--version",), ("-h", "-S", "-d", "--")),
    "objdump": ("/usr/bin/objdump", ("--version",), ("-f", "-p", "--")),
    "exiftool": ("/usr/bin/exiftool", ("-ver",), ("-json", "-FileName", "-FileSize", "-FileType", "-MIMEType", "-SHA256", "--")),
    "yara": ("/usr/bin/yara", ("--version",), ()),
    "ssdeep": ("/usr/bin/ssdeep", ("-V",), ()),
    "clamscan": ("/usr/bin/clamscan", ("--version",), ("--no-summary", "--scan-archive=no", "--max-filesize=64M", "--max-scansize=64M", "--stdout")),
    "capa": ("/usr/bin/capa", ("--version",), ()),
    "binwalk": ("/usr/bin/binwalk", ("--help",), ("--quiet",)),
}


def _analysis_root() -> Path:
    raw = os.environ.get("KALI_STATIC_ANALYSIS_ROOT", "").strip()
    if not raw:
        raise KaliStaticError("static_root_unconfigured", "Kali static-analysis root is not configured", 503)
    root = Path(raw).expanduser()
    if not root.is_absolute() or root.is_symlink() or not root.is_dir():
        raise KaliStaticError("static_root_invalid", "Kali static-analysis root is unavailable or invalid", 503)
    return root.resolve(strict=True)


def _resolve_sample(relative_path: str) -> Path:
    if not isinstance(relative_path, str) or not relative_path or len(relative_path) > 512:
        raise KaliStaticError("sample_path_invalid", "A relative sample path is required")
    if "\\" in relative_path or "\x00" in relative_path:
        raise KaliStaticError("sample_path_invalid", "The sample path must be a safe relative path")
    rel = PurePosixPath(relative_path)
    if rel.is_absolute() or any(part in {"", ".", ".."} for part in rel.parts):
        raise KaliStaticError("sample_path_invalid", "The sample path must stay within the configured analysis root")

    root = _analysis_root()
    candidate = root.joinpath(*rel.parts)
    cursor = root
    for part in rel.parts:
        cursor = cursor / part
        try:
            if stat.S_ISLNK(cursor.lstat().st_mode):
                raise KaliStaticError("sample_path_invalid", "Symbolic-link sample paths are not allowed")
        except FileNotFoundError as exc:
            raise KaliStaticError("sample_not_found", "The selected sample is unavailable") from exc
    try:
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root)
        info = resolved.stat()
    except (OSError, ValueError) as exc:
        raise KaliStaticError("sample_path_invalid", "The selected sample is unavailable or outside the configured root") from exc
    if not stat.S_ISREG(info.st_mode):
        raise KaliStaticError("sample_path_invalid", "The selected sample must be a regular file")
    if info.st_size <= 0 or info.st_size > MAX_SAMPLE_BYTES:
        raise KaliStaticError("sample_size_invalid", "The selected sample must be between 1 byte and 64 MiB")
    return resolved


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _yara_rule_files() -> list[Path] | None:
    """Return operator-supplied reviewed rule files, if configured.

    No rules are bundled with the project. The directory must be an absolute,
    non-symlinked directory containing only regular ``.yar``/``.yara`` files.
    A configured but invalid directory is surfaced as an error rather than
    silently disabling the scan.
    """
    raw = os.environ.get("KALI_YARA_RULES_DIR", "").strip()
    if not raw:
        return None
    root = Path(raw).expanduser()
    if not root.is_absolute() or root.is_symlink() or not root.is_dir():
        raise KaliStaticError(
            "yara_rules_invalid",
            "The configured YARA rules directory is unavailable or invalid",
            503,
        )
    total = 0
    rule_files: list[Path] = []
    for entry in sorted(root.iterdir()):
        if entry.suffix.casefold() not in YARA_RULE_SUFFIXES:
            continue
        if entry.is_symlink() or not entry.is_file():
            raise KaliStaticError(
                "yara_rules_invalid",
                "The configured YARA rules directory contains an unsupported entry",
                503,
            )
        size = entry.stat().st_size
        if size <= 0:
            raise KaliStaticError(
                "yara_rules_invalid",
                "The configured YARA rules directory contains an empty rule file",
                503,
            )
        total += size
        if total > MAX_YARA_RULES_BYTES:
            raise KaliStaticError(
                "yara_rules_invalid",
                "The configured YARA rules exceed the 1 MiB limit",
                503,
            )
        rule_files.append(entry)
    return rule_files or None


def _yara_scan_result(rules: list[Path] | None, error: str | None, sample_path: str) -> dict[str, Any]:
    if error is not None:
        return {"status": "unavailable", "output": error}
    if not rules:
        return {
            "status": "not_run",
            "output": "No reviewed local YARA rule set is configured",
        }
    return _run("/usr/bin/yara", ("--no-warnings", *[str(rule) for rule in rules]), sample_path)



def _safe_child_environment() -> dict[str, str]:
    # Do not pass API credentials or WSLENV propagation into the guest process.
    return {
        key: value
        for key, value in os.environ.items()
        if key.casefold() != "wslenv"
        and not any(marker in key.casefold() for marker in ("key", "token", "secret", "password", "credential"))
    }


def _run(executable: str, args: tuple[str, ...], sample_path: str | None = None) -> dict[str, Any]:
    wsl = shutil.which("wsl.exe")
    if not wsl:
        return {"status": "unavailable", "output": "wsl.exe is unavailable in the backend environment"}
    command = [
        wsl, "-d", "kali-linux", "--", "/usr/bin/timeout", "--signal=TERM",
        "--kill-after=1", f"{TOOL_TIMEOUT_SECONDS}s", executable, *args,
    ]
    if sample_path is not None:
        command.append(sample_path)
    try:
        process = subprocess.Popen(
            command,
            cwd=os.environ.get("KALI_STATIC_WORKDIR") or None,
            env=_safe_child_environment(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
            start_new_session=True,
            shell=False,
        )
    except OSError:
        return {"status": "unavailable", "output": "The configured Kali WSL invocation is unavailable"}

    assert process.stdout is not None
    output = bytearray()
    output_limited = False
    deadline = time.monotonic() + HOST_TIMEOUT_SECONDS
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ)
    try:
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                process.kill()
                process.wait()
                return {"status": "timeout", "output": f"Tool exceeded {TOOL_TIMEOUT_SECONDS}s timeout"}
            for key, _ in selector.select(min(remaining, 0.25)):
                chunk = os.read(key.fd, 4096)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                room = MAX_TOOL_OUTPUT_BYTES - len(output)
                output.extend(chunk[:max(0, room)])
                if len(chunk) > room:
                    output_limited = True
                    process.kill()
                    break
            if output_limited:
                break
        return_code = process.wait(timeout=max(0.1, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        return {"status": "timeout", "output": f"Tool exceeded {TOOL_TIMEOUT_SECONDS}s timeout"}
    finally:
        selector.close()
        process.stdout.close()

    if return_code in {124, 137}:
        return {"status": "timeout", "output": f"Tool exceeded {TOOL_TIMEOUT_SECONDS}s timeout"}
    text = bytes(output).decode("utf-8", errors="replace")
    if sample_path:
        text = text.replace(sample_path, "<selected-sample>")
    text = text.replace("\r\n", "\n")
    return {
        "status": "output_limit" if output_limited else "complete" if return_code == 0 else "tool_error",
        "exit_code": return_code,
        "output": text,
        "output_truncated": output_limited,
    }


def _service_url() -> str | None:
    raw = os.environ.get("KALI_STATIC_SERVICE_URL", "").strip()
    if not raw:
        return None
    if not raw.startswith(("http://", "https://")):
        raise KaliStaticError(
            "kali_service_invalid",
            "Kali static-analysis service URL is invalid",
            503,
        )
    return raw.rstrip("/")


def _service_error(raw: bytes) -> tuple[str, str]:
    try:
        payload = json.loads(raw)
        error = payload.get("error") if isinstance(payload, dict) else None
        code = str(error.get("code")) if isinstance(error, dict) else ""
        message = str(error.get("message")) if isinstance(error, dict) else ""
    except (json.JSONDecodeError, UnicodeDecodeError, AttributeError):
        code, message = "", ""
    if not re.fullmatch(r"[a-z0-9_]{1,64}", code):
        code = "kali_service_error"
    return code, (message or "Kali static-analysis service request failed")[:300]


def _inspect_via_service(base_url: str, relative_path: str, expected_sha256: str) -> dict[str, Any]:
    body = json.dumps(
        {"relative_path": relative_path, "expected_sha256": expected_sha256},
        separators=(",", ":"),
    ).encode("utf-8")
    request = urllib.request.Request(
        f"{base_url}/inspect",
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=SERVICE_TIMEOUT_SECONDS) as response:
            raw = response.read(MAX_SERVICE_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raw = exc.read(MAX_SERVICE_RESPONSE_BYTES + 1)
        code, message = _service_error(raw)
        status = exc.code if 400 <= exc.code <= 599 else 502
        raise KaliStaticError(code, message, status) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise KaliStaticError(
            "kali_service_unavailable",
            "Kali static-analysis service is unavailable",
            503,
        ) from exc
    if len(raw) > MAX_SERVICE_RESPONSE_BYTES:
        raise KaliStaticError(
            "kali_service_invalid_response",
            "Kali static-analysis service response is too large",
            502,
        )
    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise KaliStaticError(
            "kali_service_invalid_response",
            "Kali static-analysis service returned an invalid response",
            502,
        ) from exc
    if (
        not isinstance(payload, dict)
        or payload.get("status") not in {"complete", "partial"}
        or not isinstance(payload.get("tools"), dict)
        or not isinstance(payload.get("tool_versions"), dict)
        or not isinstance(payload.get("limitations"), list)
        # The service must report the same sample hash it inspected, so a
        # mismatched or replayed response cannot be presented as this sample.
        or payload.get("sample_sha256_before") != expected_sha256
        or payload.get("sample_sha256_after") != expected_sha256
    ):
        raise KaliStaticError(
            "kali_service_invalid_response",
            "Kali static-analysis service returned an invalid response",
            502,
        )
    return payload


def inspect_sample(relative_path: str, expected_sha256: str) -> dict[str, Any]:
    """Run allowlisted metadata tools and verify the input remains unchanged."""
    if not SHA256_RE.fullmatch(expected_sha256):
        raise KaliStaticError("sample_hash_invalid", "The analysis record does not contain a valid SHA-256")
    path = _resolve_sample(relative_path)
    before = _hash_file(path)
    if before != expected_sha256:
        raise KaliStaticError("sample_hash_mismatch", "The selected file does not match the analysis record", 409)

    service = _service_url()
    if service is not None:
        return _inspect_via_service(service, relative_path, before)

    wsl = shutil.which("wsl.exe")
    if not wsl:
        raise KaliStaticError("kali_wsl_unavailable", "Kali WSL invocation is unavailable", 503)

    results: dict[str, Any] = {}
    versions: dict[str, Any] = {}
    yara_rules: list[Path] | None = None
    yara_rules_error: str | None = None
    try:
        yara_rules = _yara_rule_files()
    except KaliStaticError as exc:
        yara_rules_error = exc.message
    limitations = [
        "Kali WSL has network connectivity and is not an isolated malware sandbox.",
        "Static tool output is descriptive evidence only; it is not a malware verdict.",
        "No sample was executed, extracted, uploaded, or sent to a provider.",
        "YARA rules are operator-supplied and are not bundled with this project; a match is rule-specific evidence, not a malware verdict.",
        "capa is unavailable unless a reviewed, locally supplied installation is present.",
        "ClamAV signature availability is not changed or refreshed by this workflow.",
    ]
    for name, (executable, version_args, inspection_args) in TOOLS.items():
        version = _run(executable, version_args)
        if version.get("status") == "complete":
            version_line = next((line.strip() for line in version.get("output", "").splitlines() if line.strip()), "Version unavailable")
            version = {"status": "available", "output": version_line[:200]}
        else:
            version = {"status": "unavailable", "output": "Tool is not installed or could not be queried"}
        versions[name] = version
        if name == "yara":
            if version["status"] == "available":
                results[name] = _yara_scan_result(yara_rules, yara_rules_error, str(path))
            else:
                results[name] = {
                    "status": "unavailable",
                    "output": "YARA is not installed in Kali WSL",
                }
        elif version["status"] != "available":
            results[name] = version
        else:
            inspection = _run(executable, inspection_args, str(path))
            if name == "clamscan" and "no supported database files" in inspection.get("output", "").casefold():
                results[name] = {
                    "status": "unavailable",
                    "output": "No local ClamAV signature database is available; no scan result can be provided.",
                }
            else:
                results[name] = inspection

    after = _hash_file(path)
    if after != before:
        raise KaliStaticError("sample_changed_during_analysis", "The selected file changed during analysis", 409)
    statuses = {result.get("status") for result in results.values()}
    return {
        "status": "complete" if statuses <= {"complete", "not_run"} else "partial",
        "sample_sha256_before": before,
        "sample_sha256_after": after,
        "tools": results,
        "tool_versions": versions,
        "limitations": limitations,
        "execution_policy": {
            "network_access_from_guest": "available; not isolated",
            "sample_execution": "prohibited and not performed",
            "payload_extraction": "disabled",
            "archive_scanning": "disabled",
            "timeout_seconds_per_tool": TOOL_TIMEOUT_SECONDS,
            "max_output_bytes_per_tool": MAX_TOOL_OUTPUT_BYTES,
        },
    }
