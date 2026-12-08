# Skills Activation & First Real Audit

- **Date:** 2026-12-08
- **Workspace:** `/home/<user>/projects/netsentry-phase2`
- **Branch:** `finalization/phase2`
- **Scope:** Activate and verify the 8 project skills, then run a real codebase audit with `netsentry-codebase-audit`. No project fix was started. No live deployment, original repository, secret, backup, PCAP, dataset, or Docker resource was touched. No commit, push, deploy, or cleanup.

---

## 1. Skill discovery and activation

### 1.1 Discovery

The 8 skills were found on disk:

```
.opencode/skills/netsentry-codebase-audit/SKILL.md
.opencode/skills/netsentry-cross-platform/SKILL.md
.opencode/skills/netsentry-debugging/SKILL.md
.opencode/skills/netsentry-docker-safety/SKILL.md
.opencode/skills/netsentry-e2e-validation/SKILL.md
.opencode/skills/netsentry-flutter-quality/SKILL.md
.opencode/skills/netsentry-precommit-review/SKILL.md
.opencode/skills/netsentry-python-quality/SKILL.md
```

This matches the OpenCode V2 discovery rule for project skills: `.opencode/skills/<id>/SKILL.md`, with the directory name as the skill ID.

### 1.2 Loading through the `skill` tool

| Attempt | Result |
|---|---|
| `skill({id: "netsentry-codebase-audit"})` | **FAILED** — `Unable to load skill netsentry-codebase-audit` |

**Cause (confirmed):** this OpenCode session's skill catalog was built when the session started, before the files existed. The tool resolves IDs against that catalog. There is no skill-management or reload tool in this session (`search({query:"skill"})` returned no tools), and `/reload` is a TUI command that cannot be issued from here.

**Was it fixed inside the skills folder?** No change was needed there: frontmatter, IDs, and location already match the documented V2 format (verified in the previous phase: YAML parses, `name` + `description` present, IDs match `^[a-z0-9]+(-[a-z0-9]+)*$`). The failure is session state, not skill content, so editing the folder would not fix it. A new session or `/reload` is required.

### 1.3 Usability test of every skill (fallback mechanism)

Since the tool catalog cannot see them, each `SKILL.md` was loaded by reading it and one **verified command from its workflow** was executed to prove the skill is usable in practice:

| Skill | Command exercised | Result |
|---|---|---|
| `netsentry-codebase-audit` | `git status --short --branch`; `grep -n "@app\." api/main.py`; `grep -rn "kali_wsl" api frontend/lib` | **PASS** |
| `netsentry-debugging` | `python -m pytest -q tests/test_kali_static.py -x --tb=short` | **PASS** — 18 passed |
| `netsentry-python-quality` | `python --version`; `python -m pip check` | **PASS** — 3.14.4; no broken requirements |
| `netsentry-flutter-quality` | `flutter analyze` | **PASS** — no issues |
| `netsentry-docker-safety` | `docker ps`; `docker image inspect -f '{{.Id}}' netsentry-api:latest` | **PASS** — read-only |
| `netsentry-e2e-validation` | `curl http://127.0.0.1:18100/api/stats`; `…/triage` | **PASS** — 155 alerts; triage 200 |
| `netsentry-precommit-review` | `git diff --check`; `git status --short --branch` | **PASS** — clean |
| `netsentry-cross-platform` | `wslpath -w /mnt/d/DockerData/NetSentry`; `mount | grep drvfs`; `stat` on `api.env` | **PASS** — `D:\DockerData\NetSentry`; DrvFs 9p; mode 777 |

**Activation verdict:** format and usability **PASS**; live in-session loading **NOT AVAILABLE** until a reload/new session.

---

## 2. Codebase audit (via `netsentry-codebase-audit`)

### 2.1 Verified map

| Layer | Entry points | Notes |
|---|---|---|
| API | `api/main.py` (17 routes), `api/kali_static.py`, `api/malware_*.py`, `api/network_analysis.py` | Triage route at `api/main.py:422`; Kali result stored at `:543` |
| Flutter | `frontend/lib/services/api_client.dart` (12 API call sites), screens/widgets/models | Reads `results['kali_wsl']` at `malware_intelligence_screen.dart:1640`; no `/triage` call |
| Docker | `compose.yaml` (api, dashboard, pipeline, kali-static), `compose.rita.yaml` (mongo), `ops/restore.compose.yaml` | Ports loopback-only; `analysis` network internal |
| Pipeline | `pipeline/entrypoint.sh` → `scripts/run_offline_unified_pipeline.py` → adapters/mergers | Pipeline image has no `api/`; only an unused CLI path imports it |
| Dependencies | `requirements-api.lock.txt` (22 pins), `requirements-dev.lock.txt` (27 pins), `frontend/pubspec.lock` | Python fully pinned; base images/apt still float |

### 2.2 Contract checks

- API ↔ Flutter: the dashboard consumes `/health`, `/api/captures`, `/api/alerts`, `/api/alerts/{id}`, `/api/stats`, `/api/network-analysis`; all exist.
- `kali_wsl` is preserved on both sides (`api/main.py:543`, Flutter `:1640`); the Flutter word "triage" at `malware_intelligence_screen.dart:662` is only a label, not the endpoint.
- Live vs RC API: `/triage` returns **404** live and **200** in RC.

---

## 3. Top 5 improvements, by impact and priority

### 1. Protect the provider key and backups (security) — HIGH

- **Files:** `/mnt/d/DockerData/NetSentry/config/api.env`, `/mnt/d/DockerData/NetSentry/backups`, `ops/backup.sh:14,38`, docs `README.md:260`, `docs/backend_api.md:96`.
- **Problem:** the secret file and the backup directory report mode `777`; backups contain `config/api.env`.
- **Evidence:** `stat` (content never read): `777 1000 1000 …/config/api.env`; `backups` mode `777`; `ops/backup.sh:14` states the archive contains the sensitive file.
- **Proposed solution:** enable DrvFs metadata (or move the env file and backups to a restricted folder), verify `chmod 600` with `stat`, and encrypt backup archives.
- **Risks:** moving the file can break the API start; DrvFs may ignore `chmod`; key rotation needed if a backup leaked.
- **Required test:** on a copy only, confirm the mode; start an RC API with the copy and run a MalwareBazaar lookup without printing the key; run a restore test.

### 2. Bring the live API to source parity (triage endpoint) — HIGH

- **Files:** live `app/api/main.py` vs `api/main.py:204,422`; `app/api/kali_static.py`.
- **Problem:** the running deployment predates `bcdce88`, so the evidence-backed triage endpoint is missing.
- **Evidence:** `curl …:8000/api/alerts/alert-000001/triage` → **404**; RC `…:18100/…` → **200** (risk `medium`, 10 facts).
- **Proposed solution:** create a fresh backup, copy the reviewed `main.py` and `kali_static.py` into `app/api/`, rebuild only the API image, restart only the API container (separate approval).
- **Risks:** live restart; the newer code must be validated against the deployment's older layout.
- **Required test:** backup checksum verification; `triage` 200; `/api/stats` still 155 with the canonical hash unchanged; dashboard 200; Kali endpoint `partial`.

### 3. Harden the recovery path (restore safety) — HIGH (disaster scenario)

- **Files:** `ops/restore-test.sh:47,123`; `api/Dockerfile:16`.
- **Problem:** `docker load` re-tags the local `netsentry-*` images with the backup's older images, and on a native Linux filesystem the restored data is owned by the caller while the API runs as UID 10001, so the Kali write can fail.
- **Evidence:** script header `:7` and `:123`; extraction at `:47`; `api/Dockerfile:16` `USER 10001:10001`; the store written by the API is `uid=10001 mode=600`.
- **Proposed solution:** load the backup under `:restore-test` tags and point `ops/restore.compose.yaml` at them (or capture and restore original tags with an EXIT trap), and `chown -R 10001:10001 "$DEST/data/demo"` before starting the restored stack.
- **Risks:** a recovery script is hard to test; an untested tag dance could break restore.
- **Required test:** full restore test in an isolated directory with `NETSENTRY_RESTORE_SMOKE=full`; verify original tags afterwards with `docker image inspect`.

### 4. Finish supply-chain reproducibility (Docker base images and apt) — MEDIUM

- **Files:** `api/Dockerfile:1` (`python:3.12-slim`), `pipeline/Dockerfile:1` (`ubuntu:24.04`), `kali-static/Dockerfile:1` (`kalilinux/kali-rolling`), `compose.yaml` (`nginx:alpine`), `compose.rita.yaml` (`mongo:4.4`), apt install layers.
- **Problem:** the Python packages are now fully locked, but the base images and apt packages still float, so two builds of the same commit can differ.
- **Evidence:** the tags above are unpinned; `requirements-api.lock.txt` is exact (`pip freeze` matches byte-for-byte).
- **Proposed solution:** pin base images by digest, document a scheduled update procedure, and optionally use a dated apt snapshot.
- **Risks:** a stale or unavailable digest breaks builds; regular review overhead.
- **Required test:** rebuild all three RC images and run the smoke/E2E checks.

### 5. Add healthchecks for the API and dashboard (reliability) — MEDIUM

- **Files:** `compose.yaml:2-43` (no healthcheck) vs `compose.yaml:86` (Kali only).
- **Problem:** `docker compose ps` cannot report API/dashboard readiness, and the dashboard starts without waiting for the API.
- **Evidence:** only the Kali service defines `healthcheck`; `docker ps` shows no health for `netsentry-api`/`netsentry-dashboard`.
- **Proposed solution:** add an API healthcheck (`/health`) and a dashboard HTTP check, plus `depends_on: api: condition: service_healthy`.
- **Risks:** a wrong dashboard check (no curl in `nginx:alpine`) can mark it unhealthy; validate the command in the image first.
- **Required test:** `docker compose config -q`, an isolated `up`, `docker compose ps` healthy, then a dashboard HTTP 200 check.

### Secondary observations (not in the top 5)

- MongoDB 4.4 is EOL and unauthenticated on loopback (`compose.rita.yaml:9-13`); optional path only.
- The Flutter dashboard has no triage UI; the endpoint is API-only.
- No `LICENSE` file.
- `docs/backend_api.md:7,12` still installs `requirements-api.txt` instead of the fully pinned lock.

---

## 4. Evidence and constraints

- Commands and outputs above were executed in this session; no test result is claimed without a run.
- Live deployment untouched: `netsentry-api b071a185b61f`, `netsentry-dashboard b766dacfc1e4`, `netsentry-kali-static 6e8e322327f3` still running; `netsentry-api:latest` is still `sha256:0e594e99…4d658`.
- `config/api.env` was only `stat`-ed, never read.
- No project file was modified. Only this report was created.

---

*Stopped after the audit. No project fix, commit, push, merge, deploy, or cleanup was performed.*
