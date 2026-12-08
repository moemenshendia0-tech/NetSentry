"""Tests for the operational restore script without touching Docker or live data."""

import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RESTORE = ROOT / "ops" / "restore-test.sh"

# A stand-in for the docker CLI. It keeps tags in a JSON file and records calls
# so the tests can assert on tag preservation without a Docker daemon.
FAKE_DOCKER = """#!/usr/bin/env python3
import json
import os
import sys

args = sys.argv[1:]
with open(os.environ["FAKE_DOCKER_LOG"], "a", encoding="utf-8") as log:
    log.write(" ".join(args) + "\\n")
state = json.load(open(os.environ["FAKE_DOCKER_STATE"], encoding="utf-8"))

def save():
    json.dump(state, open(os.environ["FAKE_DOCKER_STATE"], "w", encoding="utf-8"))

if args[:2] == ["image", "inspect"]:
    tag = args[-1]
    if tag in state:
        print(state[tag])
        sys.exit(0)
    sys.exit(1)
if args and args[0] == "load":
    state.update(json.load(open(os.environ["FAKE_DOCKER_LOAD"], encoding="utf-8")))
    save()
    print("Loaded image: synthetic")
    # Simulate a partial load that tagged images and then failed.
    sys.exit(1 if os.environ.get("FAKE_DOCKER_FAIL_LOAD") == "1" else 0)
if args and args[0] == "tag":
    source, target = args[1], args[2]
    if target == os.environ.get("FAKE_DOCKER_FAIL_TAG"):
        sys.exit(1)
    # A tag resolves to its image; anything else is treated as an image ID that
    # still exists in the daemon even when no tag points at it.
    image = state.get(source, source)
    state[target] = image
    save()
    sys.exit(0)
sys.exit(0)
"""


def _fake_docker(tmp_path, original, loaded):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    docker = bin_dir / "docker"
    docker.write_text(FAKE_DOCKER, encoding="utf-8")
    docker.chmod(0o755)
    state = tmp_path / "state.json"
    state.write_text(json.dumps(original), encoding="utf-8")
    load = tmp_path / "load.json"
    load.write_text(json.dumps(loaded), encoding="utf-8")
    log = tmp_path / "docker.log"
    env = {
        **os.environ,
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "FAKE_DOCKER_STATE": str(state),
        "FAKE_DOCKER_LOAD": str(load),
        "FAKE_DOCKER_LOG": str(log),
    }
    return state, log, env


def test_load_backup_images_preserves_existing_tags(tmp_path):
    state, log, env = _fake_docker(
        tmp_path,
        {"netsentry-api:latest": "original-api", "nginx:alpine": "original-nginx"},
        {"netsentry-api:latest": "backup-api", "nginx:alpine": "backup-nginx"},
    )
    archive = tmp_path / "images.tar"
    archive.write_bytes(b"synthetic")
    script = f'set -euo pipefail\nsource "{RESTORE}"\nload_backup_images "{archive}"'

    result = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)

    assert result.returncode == 0, result.stderr
    final = json.loads(state.read_text(encoding="utf-8"))
    assert final["netsentry-api:latest"] == "original-api"
    assert final["nginx:alpine"] == "original-nginx"
    assert final["netsentry-api:restore-test"] == "backup-api"
    assert final["nginx:restore-test"] == "backup-nginx"
    assert f"load -i {archive}" in log.read_text(encoding="utf-8")


def test_load_backup_images_restores_tags_when_load_fails(tmp_path):
    state, _log, env = _fake_docker(
        tmp_path,
        {"netsentry-api:latest": "original-api"},
        {"netsentry-api:latest": "backup-api"},
    )
    env["FAKE_DOCKER_FAIL_LOAD"] = "1"
    archive = tmp_path / "images.tar"
    archive.write_bytes(b"synthetic")
    script = f'source "{RESTORE}"\nload_backup_images "{archive}"'

    result = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)

    assert result.returncode != 0
    final = json.loads(state.read_text(encoding="utf-8"))
    assert final["netsentry-api:latest"] == "original-api"


def test_load_backup_images_restores_tags_when_restore_tag_fails(tmp_path):
    state, _log, env = _fake_docker(
        tmp_path,
        {"netsentry-api:latest": "original-api"},
        {"netsentry-api:latest": "backup-api"},
    )
    env["FAKE_DOCKER_FAIL_TAG"] = "netsentry-api:restore-test"
    archive = tmp_path / "images.tar"
    archive.write_bytes(b"synthetic")
    script = f'source "{RESTORE}"\nload_backup_images "{archive}"'

    result = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)

    assert result.returncode != 0
    final = json.loads(state.read_text(encoding="utf-8"))
    assert final["netsentry-api:latest"] == "original-api"


def test_load_backup_images_warns_when_original_tag_cannot_be_restored(tmp_path):
    state, _log, env = _fake_docker(
        tmp_path,
        {"netsentry-api:latest": "original-api"},
        {"netsentry-api:latest": "backup-api"},
    )
    env["FAKE_DOCKER_FAIL_TAG"] = "netsentry-api:latest"
    archive = tmp_path / "images.tar"
    archive.write_bytes(b"synthetic")
    script = f'source "{RESTORE}"\nload_backup_images "{archive}"'

    result = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)

    assert result.returncode != 0
    assert "WARNING: could not restore image tag netsentry-api:latest" in result.stderr
    final = json.loads(state.read_text(encoding="utf-8"))
    assert final["netsentry-api:latest"] == "backup-api"


@pytest.mark.skipif(os.geteuid() == 0, reason="exercises the non-root guidance path")
def test_prepare_restored_data_gives_chown_guidance_when_not_root(tmp_path):
    dest = tmp_path / "restore"
    (dest / "data" / "demo").mkdir(parents=True)
    script = f'source "{RESTORE}"\nprepare_restored_data "{dest}"'

    result = subprocess.run(["bash", "-c", script], capture_output=True, text=True)

    assert result.returncode == 0, result.stderr
    assert "sudo chown -R 10001:10001" in result.stdout
    assert "On DrvFs this is fine" in result.stdout


@pytest.mark.skipif(os.geteuid() != 0, reason="requires root to change ownership")
def test_prepare_restored_data_chowns_when_root(tmp_path):
    dest = tmp_path / "restore"
    store = dest / "data" / "demo"
    store.mkdir(parents=True)
    (store / "analyses.json").write_text("{}", encoding="utf-8")
    script = f'source "{RESTORE}"\nprepare_restored_data "{dest}"'

    result = subprocess.run(["bash", "-c", script], capture_output=True, text=True)

    assert result.returncode == 0, result.stderr
    assert (store / "analyses.json").stat().st_uid == 10001


def _fake_backup(tmp_path):
    backup = tmp_path / "backup"
    backup.mkdir()
    payload = tmp_path / "payload.txt"
    payload.write_text("synthetic archive content", encoding="utf-8")
    subprocess.run(
        ["tar", "-czf", str(backup / "project.tar.gz"), "-C", str(tmp_path), "payload.txt"],
        check=True,
    )
    checksum = subprocess.run(
        ["sha256sum", "project.tar.gz"], cwd=backup, check=True, capture_output=True, text=True
    ).stdout
    (backup / "SHA256SUMS").write_text(checksum, encoding="utf-8")
    return backup


def test_restore_test_refuses_existing_destination(tmp_path):
    # The path ends with the expected name and contains files: it must not be
    # deleted or modified just because of its name.
    backup = _fake_backup(tmp_path)
    dest = tmp_path / "NetSentry-restore-test"
    dest.mkdir()
    sentinel = dest / "keep.txt"
    sentinel.write_text("do not delete", encoding="utf-8")
    env = {**os.environ, "NETSENTRY_RESTORE_DIR": str(dest), "NETSENTRY_RESTORE_SMOKE": "skip"}

    result = subprocess.run(["bash", str(RESTORE), str(backup)], env=env, capture_output=True, text=True)

    assert result.returncode == 1
    assert "refusing to use an existing path" in result.stdout + result.stderr
    assert sentinel.read_text(encoding="utf-8") == "do not delete"
    assert not (dest / "payload.txt").exists()


def test_restore_test_smoke_skip_stops_after_verification(tmp_path):
    backup = _fake_backup(tmp_path)
    dest = tmp_path / "NetSentry-restore-test"
    env = {
        **os.environ,
        "NETSENTRY_ROOT": str(tmp_path),
        "NETSENTRY_RESTORE_DIR": str(dest),
        "NETSENTRY_RESTORE_SMOKE": "skip",
    }

    result = subprocess.run(["bash", str(RESTORE), str(backup)], env=env, capture_output=True, text=True)

    assert result.returncode == 0, result.stderr
    assert "RESTORE VERIFICATION COMPLETE" in result.stdout
    assert "smoke tests skipped" in result.stdout
    assert (dest / "payload.txt").read_text(encoding="utf-8") == "synthetic archive content"


FAKE_BACKUP_DOCKER = """#!/usr/bin/env python3
import sys

args = sys.argv[1:]
if args[:2] == ["image", "inspect"]:
    sys.exit(0)
if args and args[0] == "save":
    target = args[args.index("-o") + 1]
    with open(target, "wb") as handle:
        handle.write(b"synthetic image archive")
    sys.exit(0)
sys.exit(0)
"""


def test_backup_creates_owner_only_files(tmp_path):
    project = tmp_path / "project"
    (project / "config").mkdir(parents=True)
    # Dummy content only; this is never the real secret file.
    (project / "config" / "api.env").write_text("PLACEHOLDER=not-a-secret\n", encoding="utf-8")
    for name in ("ops", "kali-static", "pipeline"):
        (project / name).mkdir()
    for name in ("compose.yaml", "compose.rita.yaml", "RUNBOOK.md", "FINAL_MIGRATION_REPORT.md"):
        (project / name).write_text("synthetic\n", encoding="utf-8")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    docker = bin_dir / "docker"
    docker.write_text(FAKE_BACKUP_DOCKER, encoding="utf-8")
    docker.chmod(0o755)
    env = {
        **os.environ,
        "NETSENTRY_ROOT": str(project),
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
    }

    result = subprocess.run(
        ["bash", str(ROOT / "ops" / "backup.sh")],
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    backup = next((project / "backups").iterdir())
    assert backup.stat().st_mode & 0o777 == 0o700
    for name in ("README-BACKUP.txt", "project.tar.gz", "images.tar", "SHA256SUMS"):
        assert (backup / name).stat().st_mode & 0o777 == 0o600, name
    check = subprocess.run(
        ["sha256sum", "-c", "SHA256SUMS"], cwd=backup, capture_output=True, text=True
    )
    assert check.returncode == 0
