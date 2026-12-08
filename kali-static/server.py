#!/usr/bin/env python3
"""Bounded, read-only static-inspection service for the NetSentry Kali container.

The service accepts a path relative to KALI_STATIC_ANALYSIS_ROOT and a SHA-256
that must match the file before and after inspection. It runs a fixed allowlist
of non-executing tools under a per-tool timeout and output cap. It never
executes, extracts, uploads, or downloads the sample.

This is the container replacement for the legacy ``wsl.exe -d kali-linux``
invocation. It is intentionally stdlib-only and listens only on the internal
Docker network.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import selectors
import stat
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from typing import Any

MAX_SAMPLE_BYTES = 64 * 1024 * 1024
MAX_TOOL_OUTPUT_BYTES = 24 * 1024
TOOL_TIMEOUT_SECONDS = 12
HOST_TIMEOUT_SECONDS = TOOL_TIMEOUT_SECONDS + 3
SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
YARA_RULE_SUFFIXES = frozenset({".yar", ".yara"})
MAX_YARA_RULES_BYTES = 1024 * 1024
MAX_BODY_BYTES = 8 * 1024
EXECUTION_BACKEND = "docker-kali-static"

# Tool name -> fixed executable, version arguments, and inspection arguments.
TOOLS: dict[str, tuple[str, tuple[str, ...], tuple[str, ...]]] = {
    "file": ("/usr/bin/file", ("--version",), ("--brief", "--")),
    "strings": ("/usr/bin/strings", ("--version",), ("--bytes=5", "--")),
    "readelf": ("/usr/bin/readelf", ("--version",), ("-h", "-S", "-d", "--")),
    "objdump": ("/usr/bin/objdump", ("--version",), ("-f", "-p", "--")),
    "exiftool": (
        "/usr/bin/exiftool",
        ("-ver",),
        ("-json", "-FileName", "-FileSize", "-FileType", "-MIMEType", "-SHA256", "--"),
    ),
    "yara": ("/usr/bin/yara", ("--version",), ()),
    "ssdeep": ("/usr/bin/ssdeep", ("-V",), ()),
    "clamscan": (
        "/usr/bin/clamscan",
        ("--version",),
        (
            "--no-summary",
            "--scan-archive=no",
            "--max-filesize=64M",
            "--max-scansize=64M",
            "--stdout",
        ),
    ),
    "capa": ("/usr/bin/capa", ("--version",), ()),
    "binwalk": ("/usr/bin/binwalk", ("--help",), ("--quiet",)),
}


class StaticError(ValueError):
    def __init__(self, code: str, message: str, status_code: int = 422):
        self.code = code
        self.message = message
        self.status_code = status_code
        super().__init__(message)


def _analysis_root() -> Path:
    raw = os.environ.get("KALI_STATIC_ANALYSIS_ROOT", "/samples").strip()
    root = Path(raw).expanduser()
    if not root.is_absolute() or root.is_symlink() or not root.is_dir():
        raise StaticError("static_root_invalid", "Static-analysis root is unavailable or invalid", 503)
    return root.resolve(strict=True)


def _resolve_sample(relative_path: str) -> Path:
    if not isinstance(relative_path, str) or not relative_path or len(relative_path) > 512:
        raise StaticError("sample_path_invalid", "A relative sample path is required")
    if "\\" in relative_path or "\x00" in relative_path:
        raise StaticError("sample_path_invalid", "The sample path must be a safe relative path")
    rel = PurePosixPath(relative_path)
    if rel.is_absolute() or any(part in {"", ".", ".."} for part in rel.parts):
        raise StaticError("sample_path_invalid", "The sample path must stay within the configured analysis root")

    root = _analysis_root()
    candidate = root.joinpath(*rel.parts)
    cursor = root
    for part in rel.parts:
        cursor = cursor / part
        try:
            if stat.S_ISLNK(cursor.lstat().st_mode):
                raise StaticError("sample_path_invalid", "Symbolic-link sample paths are not allowed")
        except FileNotFoundError as exc:
            raise StaticError("sample_not_found", "The selected sample is unavailable") from exc
    try:
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root)
        info = resolved.stat()
    except (OSError, ValueError) as exc:
        raise StaticError(
            "sample_path_invalid",
            "The selected sample is unavailable or outside the configured root",
        ) from exc
    if not stat.S_ISREG(info.st_mode):
        raise StaticError("sample_path_invalid", "The selected sample must be a regular file")
    if info.st_size <= 0 or info.st_size > MAX_SAMPLE_BYTES:
        raise StaticError("sample_size_invalid", "The selected sample must be between 1 byte and 64 MiB")
    return resolved


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _yara_rule_files() -> list[Path] | None:
    raw = os.environ.get("KALI_YARA_RULES_DIR", "").strip()
    if not raw:
        return None
    root = Path(raw).expanduser()
    if not root.is_absolute() or root.is_symlink() or not root.is_dir():
        raise StaticError(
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
            raise StaticError(
                "yara_rules_invalid",
                "The configured YARA rules directory contains an unsupported entry",
                503,
            )
        size = entry.stat().st_size
        if size <= 0:
            raise StaticError(
                "yara_rules_invalid",
                "The configured YARA rules directory contains an empty rule file",
                503,
            )
        total += size
        if total > MAX_YARA_RULES_BYTES:
            raise StaticError(
                "yara_rules_invalid",
                "The configured YARA rules exceed the 1 MiB limit",
                503,
            )
        rule_files.append(entry)
    return rule_files or None


def _safe_child_environment() -> dict[str, str]:
    keep = {
        "PATH",
        "HOME",
        "LANG",
        "LC_ALL",
        "TZ",
        "TMPDIR",
    }
    return {key: value for key, value in os.environ.items() if key in keep}


def _run(executable: str, args: tuple[str, ...], sample_path: str | None = None) -> dict[str, Any]:
    timeout_bin = "/usr/bin/timeout"
    command = [
        timeout_bin,
        "--signal=TERM",
        "--kill-after=1",
        f"{TOOL_TIMEOUT_SECONDS}s",
        executable,
        *args,
    ]
    if sample_path is not None:
        command.append(sample_path)
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=_safe_child_environment(),
            cwd=None,
            shell=False,
        )
    except OSError:
        return {"status": "unavailable", "output": "The tool invocation is unavailable"}

    # Read incrementally so a chatty tool cannot buffer more than the output cap
    # in memory. The deadline also bounds a tool that ignores the timeout binary.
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
        try:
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


def _yara_scan_result(rules: list[Path] | None, error: str | None, sample_path: str) -> dict[str, Any]:
    if error is not None:
        return {"status": "unavailable", "output": error}
    if not rules:
        return {"status": "not_run", "output": "No reviewed local YARA rule set is configured"}
    return _run("/usr/bin/yara", ("--no-warnings", *[str(rule) for rule in rules]), sample_path)


def inspect(relative_path: str, expected_sha256: str) -> dict[str, Any]:
    if not isinstance(expected_sha256, str) or not SHA256_RE.fullmatch(expected_sha256):
        raise StaticError("sample_hash_invalid", "The analysis record does not contain a valid SHA-256")
    path = _resolve_sample(relative_path)
    before = _hash_file(path)
    if before != expected_sha256:
        raise StaticError("sample_hash_mismatch", "The selected file does not match the analysis record", 409)

    results: dict[str, Any] = {}
    versions: dict[str, Any] = {}
    yara_rules: list[Path] | None = None
    yara_rules_error: str | None = None
    try:
        yara_rules = _yara_rule_files()
    except StaticError as exc:
        yara_rules_error = exc.message
    limitations = [
        "Kali static tools run in a dedicated container attached only to an internal Docker network with no external egress.",
        "Static tool output is descriptive evidence only; it is not a malware verdict.",
        "No sample was executed, extracted, uploaded, or sent to a provider.",
        "YARA rules are operator-supplied and are not bundled with this project; a match is rule-specific evidence, not a malware verdict.",
        "capa is unavailable unless a reviewed, locally supplied installation is present.",
        "ClamAV signature availability is not changed or refreshed by this workflow.",
    ]
    for name, (executable, version_args, inspection_args) in TOOLS.items():
        version = _run(executable, version_args)
        if version.get("status") == "complete":
            version_line = next(
                (line.strip() for line in version.get("output", "").splitlines() if line.strip()),
                "Version unavailable",
            )
            version = {"status": "available", "output": version_line[:200]}
        else:
            version = {"status": "unavailable", "output": "Tool is not installed or could not be queried"}
        versions[name] = version
        if name == "yara":
            if version["status"] == "available":
                results[name] = _yara_scan_result(yara_rules, yara_rules_error, str(path))
            else:
                results[name] = {"status": "unavailable", "output": "YARA is not installed"}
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
        raise StaticError("sample_changed_during_analysis", "The selected file changed during analysis", 409)
    statuses = {result.get("status") for result in results.values()}
    return {
        "status": "complete" if statuses <= {"complete", "not_run"} else "partial",
        "sample_sha256_before": before,
        "sample_sha256_after": after,
        "tools": results,
        "tool_versions": versions,
        "limitations": limitations,
        "execution_policy": {
            "execution_backend": EXECUTION_BACKEND,
            "network_access_from_guest": "disabled; internal Docker network only",
            "sample_execution": "prohibited and not performed",
            "payload_extraction": "disabled",
            "archive_scanning": "disabled",
            "timeout_seconds_per_tool": TOOL_TIMEOUT_SECONDS,
            "max_output_bytes_per_tool": MAX_TOOL_OUTPUT_BYTES,
        },
    }


_INSPECT_LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    server_version = "NetSentryKaliStatic/1.0"
    sys_version = ""
    # Bound slow or stalled clients; inspection work itself has its own deadline.
    timeout = 30

    def log_message(self, fmt: str, *args: Any) -> None:
        print(json.dumps({"msg": fmt % args}), flush=True)

    def _send(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _error(self, status: int, code: str, message: str) -> None:
        self._send(status, {"error": {"code": code, "message": message}})

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._send(200, {"status": "ok", "backend": EXECUTION_BACKEND})
            return
        self._error(404, "not_found", "Not found")

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/inspect":
            self._error(404, "not_found", "Not found")
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._error(400, "bad_request", "Invalid Content-Length")
            return
        if length <= 0 or length > MAX_BODY_BYTES:
            self._error(413 if length > MAX_BODY_BYTES else 400, "bad_request", "Invalid request size")
            return
        try:
            payload = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._error(400, "bad_request", "Invalid JSON body")
            return
        if not isinstance(payload, dict):
            self._error(400, "bad_request", "Invalid JSON body")
            return
        extra = set(payload) - {"relative_path", "expected_sha256"}
        if extra:
            self._error(422, "bad_request", "Unsupported request fields")
            return
        relative_path = payload.get("relative_path")
        expected_sha256 = payload.get("expected_sha256")
        if not isinstance(relative_path, str) or not isinstance(expected_sha256, str):
            self._error(422, "bad_request", "relative_path and expected_sha256 are required")
            return
        try:
            with _INSPECT_LOCK:
                result = inspect(relative_path, expected_sha256)
        except StaticError as exc:
            self._error(exc.status_code, exc.code, exc.message)
            return
        except Exception:  # noqa: BLE001 - never leak a traceback to the caller
            self._error(500, "inspection_failed", "Static inspection failed")
            return
        self._send(200, result)


def main() -> None:
    host = os.environ.get("KALI_SERVICE_HOST", "0.0.0.0")
    port = int(os.environ.get("KALI_SERVICE_PORT", "9000"))
    server = ThreadingHTTPServer((host, port), Handler)
    print(json.dumps({"msg": "kali-static service listening", "host": host, "port": port}), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
