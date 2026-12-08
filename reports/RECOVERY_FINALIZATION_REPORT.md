# NetSentry Recovery & Finalization Report

- **Date:** 2026-12-08
- **Workspace:** `/home/<user>/projects/netsentry-phase2` (isolated worktree)
- **Branch:** `finalization/phase2`, based on `origin/main` = `bcdce88`
- **Scope:** Fix the confirmed release-candidate issues, re-test, and stop before any commit, push, merge, deploy, or cleanup.

The live deployment (`D:\DockerData\NetSentry`) and the original repository
(`/home/<user>/projects/soc-dashboard-main`) were not modified. No secret values
were read or printed.

---

## 1. Issues that existed before our changes

These come from `origin/main` or from the original deployment design. They are
recorded so they are not attributed to this work.

| # | Issue | Evidence |
|---|---|---|
| 1 | Direct Python dependencies were unpinned; CI installed `requirements-dev.txt` while a pinned `requirements-dev.lock.txt` existed but was unused. | `requirements-api.txt:1-4`, `.github/workflows/ci.yml` (old), `docs/project_runbook.md:11,26` |
| 2 | Python version claims disagreed: README 3.10+, project runbook 3.11+, CI 3.14, deployment image 3.12. | `README.md` (old), `docs/project_runbook.md:11`, `ci.yml`, `api/Dockerfile` |
| 3 | The deployed API container ran as root with a writable root filesystem. | Deployment `app/Dockerfile`; no `USER` |
| 4 | `config/api.env` and `backups/` show mode `777` on DrvFs. | `stat` (content never read) |
| 5 | Optional MongoDB 4.4 is end-of-life, unauthenticated, and published on loopback. | `compose.rita.yaml` |
| 6 | Docker base images use floating tags; apt packages are unpinned. | Dockerfiles |
| 7 | API and dashboard have no Compose healthchecks. | `compose.yaml` |
| 8 | The restore test re-tags local images through `docker load`. | `ops/restore-test.sh` |
| 9 | Backups are unencrypted and contain the provider key. | `ops/backup.sh` |
| 10 | No `LICENSE` file. | repository root |
| 11 | The live deployment does not serve `GET /api/alerts/{alert_id}/triage` (404) because it predates `bcdce88`. | live API check |
| 12 | The deployed Kali helper buffered full tool output in memory before truncating it. | deployment `kali-static/server.py` (fixed in Phase 2.5) |

## 2. Issues caused or exposed by our changes, and fixed

| # | Issue | Caused by | Fix |
|---|---|---|---|
| 1 | The API Dockerfile we brought into the repository ran as root and used Python 3.12 while CI tested only 3.14 and the docs claimed 3.10/3.11. | Our Phase 2/3 work | Version policy aligned (3.12+, tested 3.12 and 3.14) and the API now runs as UID 10001. |
| 2 | The RC image resolved newer packages than the pinned test environment (`fastapi 0.165.2` vs `0.165.0`, `uvicorn 0.56.0` vs `0.54.0`, `httpx 0.29.0` vs `0.28.1`), so the tested and shipped environments differed. | Our Docker build consumed unpinned requirements | `requirements-api.lock.txt` added; the image installs it with `--no-deps`; CI installs the dev lock. |
| 3 | Documentation repeated `chmod 600` for `config/api.env` without noting that DrvFs may keep `777`. | Docs we copied/edited | DrvFs caveat documented in README, RUNBOOK, and backend API docs. |
| 4 | A Dart formatting change introduced an analyzer warning (`curly_braces_in_flow_control_structures`). | Our Phase 2.5 formatting | Fixed with braces; analyze clean. |
| 5 | `.dockerignore` did not exclude `config/api.env` from build contexts. | Our Phase 2 `.dockerignore` | Fixed in Phase 2.5. |

The 300-second Kali service timeout was introduced by our Phase 2 code. It was
reviewed in Phase 3 and validated in Phases 3.5 and 5: the service performs at
most 19 bounded tool calls (19 × 15 s = 285 s hard worst case), so 300 s covers a
single inspection; concurrent inspections queue behind a lock and are a known
capacity limit, not a timeout defect.

## 3. Fixes implemented in this phase

### 3.1 Python version policy

- Chosen range: **Python 3.12 or later**, tested on **3.12** (Docker runtime) and
  **3.14** (host/CI).
- 3.12 was tested before adoption: the complete suite ran inside the RC image
  (`python:3.12-slim`) with the source mounted read-only and passed **217 tests**
  after providing `git` and `/usr/bin/python3` for tool-invocation tests.
- CI now runs a `3.12`/`3.14` matrix.
- README and project runbook updated; no claims for untested 3.10/3.11 remain.

### 3.2 Dependency strategy

- `requirements-api.txt` / `requirements-dev.txt`: declared inputs with exact direct pins.
- `requirements-api.lock.txt` (new): 22 fully pinned runtime packages, the exact
  dependency closure derived from package metadata and cross-checked against the
  packages actually installed in the previous RC image (identical set).
- `requirements-dev.lock.txt`: 27 fully pinned test packages, now used by CI.
- `api/Dockerfile`: installs the runtime lock with `--no-deps`, so resolution
  cannot drift.
- `ci.yml`: installs the dev lock; Flutter uses `flutter pub get --enforce-lockfile`.
- `security.yml`: `pip-audit` audits the dev lock.
- Verification: `docker run netsentry-api:rc pip freeze` is byte-for-byte equal to
  `requirements-api.lock.txt` (sorted), and `pip check` reports no broken requirements.

### 3.3 Non-root API

- `api/Dockerfile` creates `netsentry` (UID 10001) and sets `USER 10001:10001`.
- Adoption was conditional on a runtime write/read test, which passed:
  - API started as `uid=10001(netsentry)`;
  - `POST /api/malware/analyses/e2e-benign-fixture/kali-static` returned 200;
  - sample SHA-256 before == after;
  - the analysis store was rewritten atomically as `uid=10001`, mode `600`;
  - the record was read back successfully as UID 10001.
- Documented requirement: on a Linux host the analysis-store directory must be
  writable by UID 10001; DrvFs mounts need no change.

### 3.4 `api.env` and backup permissions

- Inspected with `stat` only: live `config/api.env` and `backups/` are `777`.
  No live permission was changed.
- A temporary dummy copy (never the real file) confirmed `chmod 600` works on a
  native filesystem.
- DrvFs modes are not enforceable without metadata; access is governed by
  Windows ACLs. This is now documented rather than claimed otherwise.

### 3.5 MongoDB

- Not required by the core path: `compose.yaml` has no MongoDB service; it exists
  only in the optional `compose.rita.yaml` + `ops/rita.sh` path (RITA).
- No configuration or data was changed. The preserved volume was not started or
  touched.
- RUNBOOK now states that MongoDB 4.4 is end-of-life and unauthenticated on loopback.

### 3.6 Documentation

- README: Python 3.12+, lockfile usage, DrvFs permission caveat, API UID 10001.
- RUNBOOK: API UID note, env-file permission caveat, MongoDB EOL note.
- `docs/backend_api.md`: DrvFs caveat on `config/api.env`.
- `docs/project_runbook.md`: Python version + lockfile statement now match CI.
- No remaining doc states a Python version or dependency strategy that CI contradicts.

## 4. Files changed in this phase

| File | Change |
|---|---|
| `requirements-api.lock.txt` | **New** — 22 exact runtime pins |
| `requirements-api.txt` | Exact direct pins matching the lock |
| `requirements-dev.txt` | `pytest==9.2.0` |
| `requirements-dev.lock.txt` | Header documenting regeneration |
| `api/Dockerfile` | Install runtime lock with `--no-deps`; non-root UID 10001 |
| `.github/workflows/ci.yml` | Python 3.12/3.14 matrix; dev lock; `--enforce-lockfile` |
| `.github/workflows/security.yml` | Audit the dev lock |
| `README.md` | Version, lockfile, permission, UID documentation |
| `RUNBOOK.md` | UID, permission, MongoDB notes |
| `docs/backend_api.md` | DrvFs permission caveat |
| `docs/project_runbook.md` | Version and lockfile consistency |
| `reports/RECOVERY_FINALIZATION_REPORT.md` | **New** — this report |

## 5. Tests and results

| Test | Command / environment | Result |
|---|---|---|
| Python suite (host) | `pytest -q`, Python 3.14.4 | **217 passed**, 7 subtests, 1 upstream warning |
| Python suite (container) | `pytest -q`, Python 3.12.16 in `netsentry-api:rc` | **217 passed**, 7 subtests |
| Kali-specific | `pytest tests/test_kali_static.py` | **18 passed** on both versions |
| Flutter analyze | `flutter analyze` (3.50.1) | **No issues** |
| Dart format | `dart format --set-exit-if-changed lib test` | **25 files, 0 changed** |
| Flutter tests | `flutter test` | **64 passed** |
| Compose validation | `docker compose config -q` (main, RITA, restore) | **Exit 0** for all |
| Workflow YAML | PyYAML parse (ci, security, dependabot) | **OK** |
| Shell syntax | `bash -n` on 4 scripts | **OK** |
| RC image build | `docker compose --profile tools -p netsentry-rc ... build` | **Exit 0** (API, pipeline, Kali) |
| Image/lock equality | `pip freeze` vs `requirements-api.lock.txt` | **Exact match** |
| Broken requirements | `pip check` in the RC image | **None** |
| API → Kali E2E | `POST /api/malware/analyses/e2e-benign-fixture/kali-static` | **200**, hashes match, 10 tools, persisted under `kali_wsl` |
| UI-triggered Kali | Browser "Run static inspection" | **OPTIONS 200, POST 200**, store updated |
| Flutter → API browser E2E | Chrome via Browser automation, `18082` → `18100` | **PASS**, no console errors, all API calls 200, 155 alerts, details, Malware Intelligence, `kali_wsl` panel |
| Failure safety | Missing sample, extra field | **422**; store hash unchanged |
| Secret scan | Diff + untracked files | **0 matches**; no `api.env`, PEM, PCAP, rule bundle, or bytecode tracked |
| Git whitespace/modes | `git diff --check`, `git diff --summary` | **Clean** |
| Canonical dataset | `sha256sum data/runtime/alerts.json` | `00b207d41bb3a28b86e93df4b0497860e7ed8f9ea9accb02d40cf8e488080e6f` |
| Live containers/images | IDs before and after | **Unchanged** (`b071a185b61f`, `b766dacfc1e4`, `6e8e322327f3`; all image tags unchanged) |
| Live data | Hashes before and after | **Unchanged** (alerts, store, sample, dashboard) |
| Original repository | `git status` | **Unchanged**, all uncommitted work preserved |

Triage on the RC API returned **200** with risk `medium` (10 facts, 1 missing
context, 4 steps, 4 limitations); an unknown alert returned **404**.
The Flutter UI has no triage screen, so UI triage is **not available**; the
endpoint is API-only.

## 6. Remaining issues

| Severity | Issue | Notes |
|---|---|---|
| Medium | `config/api.env` and `backups/` are `777` on DrvFs | Windows ACLs govern access; requires owner action (metadata or restricted folder). |
| Medium | MongoDB 4.4 is EOL and unauthenticated | Optional RITA path only; loopback-bound; upgrade needs a separate validated plan. |
| Medium | Base images and apt packages are not pinned | Reproducibility limit; the Python layer is now fully pinned. |
| Medium | Backups are unencrypted and contain the provider key | Keep them private or encrypt them. |
| Medium | Restore test re-tags local images via `docker load` | Rebuild before restarting the live stack. |
| Low | No triage UI | API-only feature. |
| Low | No API/dashboard Compose healthchecks | Kali has one. |
| Low | No `LICENSE` | Add before publication. |
| Info | Live deployment still returns 404 for `/triage` | Requires a separately approved API rebuild. |
| Info | On ext4, the store written by UID 10001 is mode 600 | The host user may need privileges to read it. |
| Info | RC resources remain running or stopped by design | `netsentry-api-final` (18100), `netsentry-kali-e2e`, `netsentry-dashboard-e2e` (18082); stopped `netsentry-api-e2e`, `netsentry-kali-functional`, `netsentry-dashboard-rc-verify`; RC image tags and networks kept. No cleanup was performed. |

## 7. Is the release actually better and stable?

**Yes.** Concretely:

- The tested and shipped Python environments are now identical: the RC image's
  installed packages exactly match `requirements-api.lock.txt`, and CI installs
  the dev lock.
- The full suite passes on both supported Python versions (3.12 and 3.14), plus
  Flutter analysis, formatting, and 64 tests.
- The API now runs as an unprivileged user, verified by a real write/read round
  trip, without breaking the Kali integration or the Flutter E2E flow.
- Documentation no longer contradicts CI or the Docker image on Python version,
  lockfile usage, or secret-file permissions.
- No functional regression was observed, and the live deployment, canonical
  dataset, original sample, dashboard, and original repository are unchanged.

The remaining Medium items are environmental or optional-path hardening that
require owner decisions or a separate validated deployment; none blocks the
local demonstration.

---

*No commit, push, merge, deploy, or cleanup was performed. The changes are uncommitted in the isolated worktree.*
