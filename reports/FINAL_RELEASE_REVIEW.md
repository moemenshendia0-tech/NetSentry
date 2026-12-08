# NetSentry Final Release Review

- **Date:** 2026-12-08
- **Workspace:** `/home/<user>/projects/netsentry-phase2`
- **Branch:** `finalization/phase2` (base `origin/main` = `bcdce88`)
- **Nature:** Independent read-only review of the release candidate. This report is the only file created.
- **Preserved:** the live deployment, the original repository, RC containers/images/networks, backups, datasets, and volumes were not modified.

## Method

I read `reports/RECOVERY_FINALIZATION_REPORT.md` in full, inspected `git status`, the complete `git diff origin/main` (1,147 lines), and the untracked-file inventory, and re-ran the checks that do not alter existing resources. I did not accept a claim because a previous report stated it: each row below was checked against code, logs, or a fresh command.

---

## 1. Executive Summary

The release candidate is internally consistent and the previous report's claims match the actual state. I found **no Critical or High findings** and **no regression** in the reviewed code. The Python lock files match the shipped image exactly, the API runs unprivileged and was verified writing and reading its store, all Python, Flutter, Compose, shell, and YAML checks pass, and the live deployment is byte-identical to its baseline.

Remaining Medium items are pre-existing environmental or optional-path risks (secret-file modes on DrvFs, MongoDB 4.4, unpinned base images, backup encryption, restore-time image re-tagging) that cannot be fixed safely in a read-only review.

**Decision: READY FOR COMMIT.**

---

## 2. Findings

### Critical

None.

### High

None.

### Medium

#### M1 — The shipped Compose stack reuses the live deployment's identities

- **Where:** `compose.yaml:6-7,19,32,37,49-50,67-68`
- **Evidence:** `image: netsentry-api:latest`, `container_name: netsentry-api`, `127.0.0.1:8000:8000`, `container_name: netsentry-dashboard`, `127.0.0.1:8080:80`, `image: netsentry-pipeline:latest`, `container_name: netsentry-kali-static`. The live deployment uses exactly these names, tags, and ports (`docker ps`).
- **Impact:** running `docker compose up -d` or `build` from the repository on this host would recreate the live containers and overwrite the live image tags. Running containers keep their image IDs until recreated, but the effect could be a full unintentional redeployment.
- **Verified, not assumed:** the identifiers were read from both the file and the live daemon.
- **Smallest fix:** add one warning sentence to README/RUNBOOK, or ship the already-used pattern of an `ops/rc-override.yaml` with `-p netsentry-rc`, `:rc` tags, and ports `18100/18081`.

#### M2 — Restore test on a native Linux filesystem vs. the non-root API

- **Where:** `ops/restore-test.sh:47` (extraction as the invoking user), `api/Dockerfile:16` (`USER 10001:10001`)
- **Evidence:** the archive is extracted with the caller's UID, then the restored API starts as UID 10001 and later writes the analysis store and sample results. On DrvFs (the current deployment) everything is permissive and this works; on ext4 the restored `data/demo` is owned by the caller and the write would fail.
- **Status:** not a regression on the current deployment layout; a portability limitation of the restore test.
- **Smallest fix:** after extraction, `chown -R 10001:10001 "$DEST/data/demo"` when running as root (no-op on DrvFs), or document that restore-test on Linux requires it.

#### M3 — `config/api.env` and `backups/` are world-accessible on DrvFs

- **Where:** `/mnt/d/DockerData/NetSentry/config/api.env`, `/mnt/d/DockerData/NetSentry/backups`; archive logic `ops/backup.sh:14,38`
- **Evidence:** `stat` (content never read) reports mode `777` for both. The backup README itself states the archive contains `config/api.env`.
- **Impact:** anyone/anything able to read the Windows drive can read the provider key. Effective protection relies on Windows ACLs.
- **Smallest fix (owner action, not in this worktree):** enable DrvFs metadata or move the env file and backups to a restricted location.

#### M4 — Optional MongoDB 4.4 is end-of-life and unauthenticated

- **Where:** `compose.rita.yaml:9,12-13,14-15`
- **Evidence:** `mongo:4.4`, `127.0.0.1:27017:27017`, no auth environment, named volume `netsentry-rita-mongo-data`.
- **Impact:** only the optional RITA path; loopback-bound; not running now.
- **Smallest fix:** remove the published port (RITA runs on the same network) or add authentication in a separately tested change.

#### M5 — Backups are unencrypted and contain the provider key

- **Where:** `ops/backup.sh:14,38`
- **Evidence:** documented in the generated `README-BACKUP.txt`; `project.tar.gz` includes `./config`.
- **Smallest fix:** encrypt archives with age/GPG or store them on an access-controlled volume.

#### M6 — Restore test re-tags local images through `docker load`

- **Where:** `ops/restore-test.sh:7,123`
- **Evidence:** header warning; RUNBOOK mitigation. Running containers are unaffected because they reference image IDs.
- **Smallest fix:** already documented; rebuild (`docker compose build`) before restarting the live stack.

#### M7 — Base images and apt packages are not pinned

- **Where:** `api/Dockerfile:1`, `pipeline/Dockerfile:1`, `kali-static/Dockerfile:1`, plus apt installs
- **Evidence:** `python:3.12-slim`, `ubuntu:24.04`, `kalilinux/kali-rolling`, `nginx:alpine`, `mongo:4.4` are floating tags.
- **Impact:** image builds are not bit-reproducible even though the Python layer now is.
- **Smallest fix:** pin base images by digest where practical; document the update procedure.

### Low

| ID | Finding | Location | Evidence |
|---|---|---|---|
| L1 | The Kali service client follows HTTP redirects (`urllib` default) | `api/kali_static.py:296` | `urlopen` without a redirect-disabling opener. Operator-controlled internal URL, so low risk. |
| L2 | The host-process setup still says to install `requirements-api.txt` rather than the fully pinned lock | `docs/backend_api.md:7,12` | Direct pins are exact, but transitives float unless the lock is used. |
| L3 | No Compose healthcheck for the API or dashboard | `compose.yaml:2-43` vs `86` (Kali only) | File read. |
| L4 | No `LICENSE` file | repository root | Directory listing. |
| L5 | RUNBOOK examples use absolute D: paths | `RUNBOOK.md` throughout | Explicitly noted as examples at the top. |
| L6 | The migration report keeps historical "old project deleted" wording | `FINAL_MIGRATION_REPORT.md:12` | Annotated as historical at lines 3-9. |
| L7 | The two review reports are untracked and would become part of the release if committed | `reports/PHASE6_FINAL_HUMAN_REVIEW.md`, `reports/RECOVERY_FINALIZATION_REPORT.md` | `git status`. Intentional deliverables. |

### Informational

- The live deployment still returns **404** for `/api/alerts/{alert_id}/triage` until its API image is rebuilt (separately approved).
- On ext4, the store written by UID 10001 is mode `600`; the host user may need privileges to read it directly.
- RC resources remain: `netsentry-api-final` (18100), `netsentry-kali-e2e`, `netsentry-dashboard-e2e` (18082); stopped `netsentry-api-e2e`, `netsentry-kali-functional`, `netsentry-dashboard-rc-verify`; RC image tags and networks.

### Verified controls (no finding)

- `kali_wsl` preserved at `api/main.py:543` and read by Flutter at `frontend/lib/screens/malware_intelligence_screen.dart:1640`.
- Service response hashes validated at `api/kali_static.py:331-332`; 300 s timeout at `:33`.
- Serialized inspections and bounded output: `kali-static/server.py:339,346` and the streaming cap.
- API runs as `uid=10001(netsentry)` (`api/Dockerfile:15-16`); `pip check` clean; `pip freeze` **exactly equals** `requirements-api.lock.txt`.
- CI: Python 3.12/3.14 matrix (`ci.yml:23-25`), dev lock (`:35,38`), `--enforce-lockfile` (`:59`), format gate (`:67`); security audit of the lock (`security.yml:54`).
- No Docker socket in the release (`grep docker.sock` → none).
- Path validation, size caps, 8 KiB service body limit, sanitized errors (reviewed in `api/kali_static.py` and `kali-static/server.py`).

---

## 3. Tests actually executed in this review

| Test | Result |
|---|---|
| `pytest -q -p no:cacheprovider` (Python 3.14.4, no cache/bytecode writes) | **217 passed**, 7 subtests, 1 upstream warning |
| `pytest tests/test_kali_static.py` | **18 passed** |
| `flutter analyze` (3.50.1) | **No issues found** |
| `dart format --output=none --set-exit-if-changed lib test` | **25 files, 0 changed** |
| `flutter test` | **64 passed** |
| `docker compose config -q` (main, RITA, restore; via a `/tmp` override) | **Exit 0** for all three |
| PyYAML parse (workflows, dependabot, compose files) | **OK** |
| `bash -n` on `ops/*.sh` and `pipeline/entrypoint.sh` | **OK** |
| `docker exec netsentry-api-final id` | `uid=10001(netsentry)` |
| `docker exec netsentry-api-final pip check` | No broken requirements |
| `docker exec netsentry-api-final pip freeze` vs lock | **EXACT_MATCH** |
| `stat` on the API-written store | `mode=600 uid=10001 gid=10001` |
| Browser tab snapshot (read-only) | Kali panel present with all 10 tool results |
| Live integrity (containers, image tags, dataset, store, sample, dashboard) | **Unchanged** |
| Original repository status | **Unchanged** (all uncommitted work preserved) |

No tracked file changed as a result of running these checks (`git status` re-verified afterwards).

## 4. Tests not executed in this review

| Test | Reason |
|---|---|
| Full Python suite on 3.12 | Was executed in the previous phase; re-running it needs an ephemeral container. The shipped 3.12 image was verified here via `pip freeze`, `pip check`, `id`, and the recorded E2E. |
| Docker image build | Would overwrite existing RC image tags, which this review must not modify. |
| Restore test / stack start | Would create containers and load images; requires approval. |
| Browser interactions / new Kali request | Would mutate the store; only a read-only snapshot was taken. |
| GitHub CI, CodeQL, pip-audit | Require GitHub-hosted runners; no push is allowed. |

## 5. Previous report vs. actual state

| Claim in `RECOVERY_FINALIZATION_REPORT.md` | Verified? | Evidence |
|---|---|---|
| 19 files modified, +572/−95 | **Yes** | `git diff --stat origin/main` |
| 217 Python tests pass | **Yes** | Fresh run: 217 passed |
| 18 Kali tests pass | **Yes** | Fresh run: 18 passed |
| Flutter analyze/format/64 tests | **Yes** | Fresh runs |
| RC image exactly matches `requirements-api.lock.txt` | **Yes** | Unnormalized diff: `EXACT_MATCH` |
| API runs as UID 10001 and can write/read the store | **Yes** | `id`, store `uid=10001`, `pip check` |
| `api.env` and backups are `777` | **Yes** | `stat` only |
| MongoDB is optional, not in the core path | **Yes** | `compose.yaml` has no Mongo; only `compose.rita.yaml` |
| Live containers, data, and original repo unchanged | **Yes** | IDs, hashes, and Git status re-checked |
| Compose/YAML/shell/doc-link checks | **Yes** | Re-run |

No unjustified difference was found between the report and reality. One nuance: the "byte-for-byte" lock claim became literally true only after the lock's name spelling was normalized (`pydantic_core`, `typing_extensions`); it is exact now.

## 6. File inventory of the release

**Modified vs `origin/main` (19):**
`.github/workflows/ci.yml`, `.github/workflows/security.yml`, `.gitignore`, `README.md`, `api/kali_static.py`, `api/main.py`, `docs/FINAL_DEMO_GUIDE.md`, `docs/architecture.md`, `docs/backend_api.md`, `docs/malware_analysis_integration.md`, `docs/project_runbook.md`, `docs/project_workflow.md`, `docs/static_analysis_runbook.md`, `frontend/lib/screens/malware_intelligence_screen.dart`, `frontend/test/malware_intelligence_screen_test.dart`, `requirements-api.txt`, `requirements-dev.lock.txt`, `requirements-dev.txt`, `tests/test_kali_static.py`.

**New (21):**
`.dockerignore`, `FINAL_MIGRATION_REPORT.md`, `RUNBOOK.md`, `api/Dockerfile`, `compose.rita.yaml`, `compose.yaml`, `config/suricata/{classification.config,reference.config,suricata.yaml}`, `kali-static/{Dockerfile,README.md,server.py}`, `ops/{backup.sh,restore-test.sh,restore.compose.yaml,rita.sh}`, `pipeline/{Dockerfile,entrypoint.sh}`, `reports/PHASE6_FINAL_HUMAN_REVIEW.md`, `reports/RECOVERY_FINALIZATION_REPORT.md`, `requirements-api.lock.txt`.

No secret, `api.env`, PCAP, dataset, backup, rule bundle, bytecode, or generated build appears in either set.

## 7. Remaining risks

1. Secret and backup file modes on DrvFs (M3).
2. Optional MongoDB 4.4 exposure and EOL (M4).
3. Non-reproducible base images/apt layers (M7).
4. Unencrypted backups (M5).
5. Restore-time image re-tagging (M6).
6. Accidental use of the repo Compose file on the live host (M1).
7. Restore-test portability on native Linux with the non-root API (M2).
8. The live deployment lacks the triage route until rebuilt.

## 8. Release decision

### READY FOR COMMIT

There are no Critical or High findings, no regressions, no secret or runtime file in the release set, and every claim in the prior report was independently reproduced. The Medium items are pre-existing environmental or optional-path risks, or operational footguns requiring an owner decision or a separately approved deployment; none blocks committing the reviewed source.

## 9. Smallest fix plan for the non-blocking follow-ups

1. **M1:** one warning sentence in `README.md`/`RUNBOOK.md` (or an `ops/rc-override.yaml` example already proven in Phases 3.5 and 5).
2. **M2:** one `chown -R 10001:10001 "$DEST/data/demo"` line in `ops/restore-test.sh` (guarded to run only when root), or a documented prerequisite.
3. **M3:** owner action outside the repo (DrvFs metadata or a restricted folder).
4. **M4/M5/M7:** separate, tested infrastructure changes; do not touch the preserved volume.

---

*Read-only review complete. No commit, push, merge, deploy, or cleanup was performed; no existing resource was modified.*
