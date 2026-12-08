# NetSentry Phase 6 — Final Human Review & Release Readiness Audit

- **Date:** 2026-12-08
- **Workspace:** `/home/<user>/projects/netsentry-phase2`
- **Branch:** `finalization/phase2`, based on `origin/main` = `bcdce88`
- **Scope:** Read-only audit of the release candidate after the Phase 5 E2E validation. No code, deployment, or live state was changed. This report is the only file created.

## How to read this report

- **Verified** means observed directly in this workspace or deployment, with file/line or command evidence.
- **Assumption** means inferred context that was not proven in this audit (for example, the intended deployment audience).
- **Recommendation** means a proposed change, not an existing defect.

The live deployment was not touched: containers `netsentry-api` (`b071a185b61f`), `netsentry-dashboard` (`b766dacfc1e4`), and `netsentry-kali-static` (`6e8e322327f3`) remain running with unchanged image IDs. `config/api.env` values were never read or printed.

---

## 1. Executive summary

The release candidate is functionally complete and rigorously tested:

- Python: **217 passed** (+7 subtests), Kali-specific: **18 passed**.
- Flutter: **analyze clean**, **format clean**, **64 tests passed**.
- Compose configuration valid for all three Compose files.
- Canonical dataset: `00b207d41bb3a28b86e93df4b0497860e7ed8f9ea9accb02d40cf8e488080e6f`, 155 alerts, 2 captures.
- Full E2E validated in Phase 5: Flutter → API → Kali → persisted `kali_wsl` → rendered in the UI, with no console errors and all requests returning 200.

No release blocker was found. The remaining findings are pre-existing environmental hardening items (secret-file permissions on the Windows mount, root containers, optional MongoDB without auth) and reproducibility gaps (unpinned Python dependencies, a lockfile that CI does not use). None of them prevents the intended local, loopback-only demonstration, and none should be fixed by risky changes to the verified live deployment without separate testing.

**Recommendation: Ready for release**, scoped to the local single-user demonstration. It is **not** ready for multi-user or network-exposed operation.

---

## 2. Security findings

### Applies to: NetSentry (local API/dashboard demonstration)

| ID | Severity | Finding | Exact location | Evidence | Safe remediation |
|---|---|---|---|---|---|
| S1 | **Medium** | `config/api.env` is world-writable/readable (`777`), and backup archives containing it live under a `777` directory. | `D:\DockerData\NetSentry\config\api.env`; backups at `D:\DockerData\NetSentry\backups`; archive logic `ops/backup.sh:38-49`; docs claim `chmod 600` at `README.md:260`, `docs/backend_api.md:32`, `docs/project_runbook.md:46`. | `stat` (no content read): env file `mode=777 owner=moemen`; backups dir `mode=777`. The backup README (`ops/backup.sh:14-20`) states `project.tar.gz` contains `config/api.env`. | Enable DrvFs metadata (`/etc/wsl.conf` options `metadata,umask=...`) or store the env file and backups on an ext4 path/Windows-restricted folder; verify with `stat` after `chmod 600`; consider Docker secrets. Effective exposure depends on Windows ACLs (assumption: single-user workstation). |
| S2 | **Medium** | API container runs as **root** with a writable root filesystem and no capability drop. | `api/Dockerfile:1-14` (no `USER`); `compose.yaml:2-28` (no `read_only`, no `cap_drop`). | Dockerfile contains no `USER`; compose api service has only `security_opt: no-new-privileges`. Phase 5 also showed the API writes root-owned `600` store files on ext4. | Create a non-root user in the image, `chown` the store, add `read_only: true` + tmpfs, `cap_drop: [ALL]`, and `user:` in Compose. Requires a full build and restore test before deployment. |
| S3 | **Low** | Dashboard nginx runs as root (master process). | `compose.yaml:30-43`; image `nginx:alpine`. | No `user:` or `cap_drop` for the dashboard service. | Use `nginxinc/nginx-unprivileged` or a non-root config on port >1024; test the published port mapping. |
| S4 | **Medium** | Optional MongoDB 4.4 has no authentication and is published on `127.0.0.1:27017`; 4.4 is end-of-life. | `compose.rita.yaml:8-17`. | Service has no Mongo auth environment; port mapping is loopback-only; stack is not running (`docker ps` has no `netsentry-mongo`). | Remove the published port (RITA runs on the same network), or enable auth with a protected key file; plan an upgrade. |
| S5 | **Low** | CORS accepts any loopback origin on any port. | `api/main.py:300-305`. | `allow_origin_regex=r"^http://(localhost|127\.0\.0\.1)(:\d+)?$"`, `allow_credentials=False`, methods GET/POST. | If only the dashboard needs access, restrict to its exact origin. CORS is not authentication; the loopback binding is the real control. |
| S6 | **Low (accepted)** | API has no authentication. | Whole `api/` tree; documented in `README.md:487`-region and `RUNBOOK.md`. | No `Depends`, `Bearer`, `HTTPBasic`, `APIKeyHeader`, or `Authorization` usage in `api/`. | Keep it bound to loopback; add auth before any LAN/public exposure. |
| S7 | **Low** | Kali HTTP service binds `0.0.0.0` inside its container. | `kali-static/server.py:410`. | Default `KALI_SERVICE_HOST=0.0.0.0`; in Compose it is attached only to `analysis` (`compose.yaml:77,93-98`, `internal: true`), with no published ports. | Bind `127.0.0.1` if the API is ever co-located in the same container; otherwise keep the internal-network-only attachment. |
| S8 | **Low** | Restore test re-tags local `netsentry-*` images via `docker load`. | `ops/restore-test.sh:7,123`. | Documented in the header and `RUNBOOK.md`; running containers are unaffected because they use image IDs. | Rebuild images after a restore test before restarting the live stack; or capture IDs and retag afterward (untested). |

### Verified security controls (no finding)

- **No Docker socket exposure:** `grep -rn docker.sock` over the release tree returns nothing.
- **Path validation (API):** `api/kali_static.py:75-105` rejects absolute paths, `..`, backslashes, NUL, symlinked components, non-regular files, and files outside the root; 1 byte–64 MiB enforced at `:102`.
- **Path validation (service):** `kali-static/server.py:84-115` applies the same rules independently.
- **Hash integrity:** checked before/after in `api/kali_static.py:409-410` and `kali-static/server.py`; service responses are validated against the expected hash at `api/kali_static.py:331-335`.
- **Output and request bounds:** 24 KiB per tool (`api/kali_static.py:28`, `server.py:30`), 12 s per tool (`:34`/`:31`), 300 s service timeout (`api/kali_static.py:33`), 8 KiB HTTP body (`server.py:36,377`), 1 MiB telemetry batch (`api/main.py:35,603`), 4 MiB service response (`api/kali_static.py:29,309`).
- **Kali hardening:** non-root UID 10001 (`kali-static/Dockerfile:34`), read-only root + 64 MiB tmpfs, `cap_drop: ALL`, `no-new-privileges` (`compose.yaml:79-85`), internal-only network.
- **Error handling:** sanitized JSON errors; the service returns a generic 500 without tracebacks (`server.py:402-404`); the API maps typed errors with no filesystem paths in messages.

---

## 3. Dependency reproducibility findings

| ID | Severity | Finding | Exact location | Evidence | Remediation |
|---|---|---|---|---|---|
| D1 | **Medium** | Direct Python dependencies are unpinned. | `requirements-api.txt:1-4` (`fastapi`, `uvicorn`, `httpx` unpinned; `jsonschema>=4.20,<5`); `requirements-dev.txt:1-2` (`pytest>=8,<10`). | Files read directly. | Pin exact versions (or use the lockfile below). |
| D2 | **Medium** | A lockfile exists but **CI does not use it**, and it is **stale** relative to the RC image. | `requirements-dev.lock.txt` (27 exact pins); CI installs `requirements-dev.txt` at `.github/workflows/ci.yml:35` and audits it at `security.yml:54`; `docs/project_runbook.md:11,26` claims the lockfile is used. | Lock has `fastapi==0.165.0`, `httpx==0.28.1`, `uvicorn==0.54.0`; the RC API image built from `requirements-api.txt` installed `fastapi 0.165.2`, `httpx 0.29.0`, `uvicorn 0.56.0`. | Either make CI install the lockfile (`pip install -r requirements-dev.lock.txt`), regenerate it, and keep the docs consistent; or delete it and state that resolution is floating. |
| D3 | **Low** | Flutter lockfile is tracked, but CI does not enforce it. | `frontend/pubspec.lock` (tracked); `.github/workflows/ci.yml:56` runs `flutter pub get`. | `git ls-files --error-unmatch frontend/pubspec.lock` succeeds. | Add `flutter pub get --enforce-lockfile` in CI. |
| D4 | **Medium** | Docker base images use floating tags. | `api/Dockerfile:1` (`python:3.12-slim`), `pipeline/Dockerfile:1` (`ubuntu:24.04`), `kali-static/Dockerfile:1` (`kalilinux/kali-rolling`), `compose.yaml` (`nginx:alpine`), `compose.rita.yaml` (`mongo:4.4`), `ops/backup.sh` image list. | Files read directly. | Pin by digest where practical; document the update procedure. |
| D5 | **Medium** | Apt packages are unpinned, so pipeline/Kali images are not bit-reproducible. | `pipeline/Dockerfile:8-25`, `kali-static/Dockerfile:17-30`. | Install lists read directly. | Accept as a limitation or add a dated package snapshot; verify builds regularly. |
| D6 | **Low** | CI tests only Python 3.14 while the API image runs Python 3.12. | `.github/workflows/ci.yml:28` vs `api/Dockerfile:1`. | Files read directly. | Test the image's Python version too, or state the supported version explicitly. |

Flutter declarations (`frontend/pubspec.yaml:7,12,13`) are constraint-based but the lockfile resolves them; no conflict was observed in the Phase 4/5 builds.

---

## 4. Deployment and recovery findings

| ID | Severity | Finding | Exact location | Evidence | Remediation |
|---|---|---|---|---|---|
| P1 | **Medium** | Repository layout differs from the live deployment layout: repo `api/`, `scripts/`, `frontend/`, `pipeline/entrypoint.sh` vs live `app/`, `pipeline/scripts/`, `frontend-src/`. Copying `compose.yaml` to the live root without migrating directories breaks build contexts. | `compose.yaml:4-5,51-52`; `api/Dockerfile:10-11`; `pipeline/Dockerfile:32-34`; documented in `RUNBOOK.md:1-20` and `FINAL_MIGRATION_REPORT.md:1-10`. | Compose references `api/Dockerfile` and `pipeline/Dockerfile`; the live deployment has `app/api` and `pipeline/scripts`. | Keep the two deployment models separate; for the live update use the minimal copy path (`app/api/main.py`, `app/api/kali_static.py`) documented in Phase 2, or plan a full layout migration with a restore test. |
| P2 | **Low** | `env_file: ./config/api.env` is mandatory; Compose fails without it. | `compose.yaml:11-12`; `ops/restore.compose.yaml:9-10`. | `docker compose config` fails when the file is absent. | Documented in `README.md:255-261`; keep it. |
| P3 | **Low** | Bind-mounted runtime paths must be populated before `up`. | `compose.yaml:20-22,55-60,75-76`. | Static context check showed `data/*`, `rules/`, `dashboard-web/` absent in the source tree. | Documented in `README.md:238-252`; an empty stack still starts but is degraded. |
| P4 | **Low** | Only the Kali service has a Compose healthcheck; API and dashboard do not. | `compose.yaml:86-91` vs `compose.yaml:2-43`. | Compose file read directly. | Add `/health` checks and `depends_on: condition: service_healthy` for the dashboard. |
| P5 | **Medium** | `docker load` in the restore test overwrites local image tags. | `ops/restore-test.sh:7,123`; documented at `RUNBOOK.md` backup section. | Header comment and runbook. | Rebuild before restarting the live stack, or implement tag capture/restore after a tested design. |
| P6 | **Low** | Restore test deletes its destination directory before extraction. | `ops/restore-test.sh:43`. | Guard requires the path to end in `NetSentry-restore-test`; otherwise it refuses. | Keep the guard; never relax it. |
| P7 | **Low** | `ops/restore.compose.yaml` is not self-contained; it requires `--project-directory`. | `ops/restore.compose.yaml:4-5`; `ops/restore-test.sh:136,167`. | Running `docker compose -f ops/restore.compose.yaml config` alone resolves paths under `ops/`. | Documented in-file; keep invoking it through the script. |
| P8 | **Medium** | Backups are unencrypted and contain the provider key. | `ops/backup.sh:14-20,38-49`. | Backup README says `project.tar.gz` contains `config/api.env`. | Encrypt archives (`age`/GPG) or store them on an access-controlled volume; rotate the key if a backup is shared. |
| P9 | **Medium** | Optional MongoDB 4.4 is EOL. | `compose.rita.yaml:8`. | Image tag `mongo:4.4`; stack not running. | Plan an upgrade after validating RITA compatibility. |
| P10 | Verified | Backup handles missing images and conditional checksums. | `ops/backup.sh:52-79`. | Code read; logic exercised in Phase 3. | None. |
| P11 | Verified | The RITA volume name in Compose matches the preserved volume. | `compose.rita.yaml` (`name: netsentry-rita-mongo-data`) | `docker volume ls` shows `netsentry-rita-mongo-data`. | None. |

**Environment variables required:** `UNIFIED_ALERTS_PATH`, `MALWARE_ANALYSIS_STORE_PATH`, `KALI_STATIC_ANALYSIS_ROOT`, `KALI_STATIC_SERVICE_URL` (Compose sets these); optional `MALWAREBAZAAR_AUTH_KEY` / `MALWAREBAZAAR_ENV_FILE`, `KALI_YARA_RULES_DIR`, `KALI_STATIC_WORKDIR`, `NETSENTRY_ROOT`, `NETSENTRY_RESTORE_DIR`, `NETSENTRY_RESTORE_SMOKE`.

**Startup/health behavior:** the API starts immediately; Kali is gated by its healthcheck; the dashboard starts without waiting for API health. The API serves degraded health if the alerts file is missing. The restore test starts the restored stack on `18000/18080`, checks health, stats, dashboard, and the Kali endpoint, then stops it.

---

## 5. Documentation gaps

| ID | Severity | Gap | Location | Evidence | Fix |
|---|---|---|---|---|---|
| G1 | **Low** | Python version is stated differently across documents: 3.10+, 3.11+, 3.12 (image), 3.14 (CI). | `README.md:170`; `docs/project_runbook.md:11`; `api/Dockerfile:1`; `.github/workflows/ci.yml:28`. | Grep of the files. | State one tested minimum (or "tested on 3.14; image uses 3.12") everywhere. |
| G2 | **Medium** | The project runbook tells users to install `requirements-dev.lock.txt`, while the README and CI use `requirements-dev.txt`. | `docs/project_runbook.md:11,26` vs `README.md:173,189`, `.github/workflows/ci.yml:35`. | Grep of the files; lockfile is stale (§3 D2). | Align on one file and update the runbook. |
| G3 | **Low** | Docs claim `chmod 600` for `config/api.env`, but the deployment file is `777`. | `README.md:260`; `docs/backend_api.md:32,96`; `docs/project_runbook.md:46,299`; actual `stat` mode 777. | Stat only; content never read. | Document the DrvFs limitation and the mitigation (§2 S1). |
| G4 | Verified | README marks the `8131/8132` launcher as an alternative; Docker is primary. | `README.md:362-371`; `docs/FINAL_DEMO_GUIDE.md:13-20,30-41`; `docs/project_runbook.md:232-236`. | Files read. | None. |
| G5 | Verified | `RUNBOOK.md` describes ports 8000/8080, Docker Kali, backup/restore, optional RITA, and the triage caveat. | `RUNBOOK.md:1-20,22-44`. | File read. | None. |
| G6 | Verified | The migration report is annotated as historical and no longer reads as current instructions. | `FINAL_MIGRATION_REPORT.md:1-10`. | File read. | None. |
| G7 | **Low** | No `LICENSE` file in the repository. | Repository root. | `ls` shows none. | Add a licence before publishing. |
| G8 | Verified | All local Markdown links in the changed docs resolve. | 18 Markdown files checked. | 0 broken links. | None. |

Contradictions found: **G1, G2, G3**. Everything else is consistent with the RC.

---

## 6. Known limitations

1. The **live deployment still returns 404** for `/api/alerts/{alert_id}/triage` until its API image is rebuilt (separate approval).
2. There is **no triage UI** in Flutter; the endpoint is API-only.
3. The API and dashboard containers run as **root**; the API has a writable root filesystem.
4. Python dependencies and Docker base images are **not fully pinned**; CI resolution is floating.
5. The optional **MongoDB 4.4** is EOL and unauthenticated on loopback.
6. Kali `capa`, YARA rules, and refreshed ClamAV signatures are **unavailable by design**; status is `partial`.
7. There is **no dynamic analysis, sandbox, or automated verdict**; the API is unauthenticated and loopback-only.
8. The 155-alert dataset's 26-row source bundle hash **cannot be independently rechecked** (source bundle not found).
9. The **restore test** has not been run end-to-end against a real backup recently; its smoke gate was validated with a synthetic archive.
10. Docker image builds are non-reproducible (floating tags + apt).
11. Secrets on the Windows mount rely on Windows ACLs; WSL shows `777`.

---

## 7. Recommended fixes in priority order

**P1 — before multi-user or non-loopback use**
1. Protect `config/api.env` and backups (S1, P8): enable DrvFs metadata or move them to a restricted path; verify with `stat`.
2. Remove the MongoDB published port or add authentication (S4, P9).
3. Run the API as a non-root user with a read-only root filesystem and dropped capabilities (S2).

**P2 — release hygiene**
4. Align Python version statements and the lockfile instructions (G1, G2); make CI use a lockfile or drop the claim (D2).
5. Pin Python dependencies and Docker base images (D1, D4).

**P3 — operational robustness**
6. Add API/dashboard healthchecks and a `service_healthy` dependency (P4).
7. Document the image re-tag mitigation prominently (P5) and keep the restore-test guard (P6).

**P4 — packaging**
8. Add a `LICENSE` (G7).

---

## 8. Release decision

### Ready for release

**Scoped to the intended deployment:** a local, single-user, loopback-only demonstration on a trusted workstation.

Rationale (verified): all functional, unit, E2E, and integrity tests pass; the canonical dataset is unchanged; the live deployment is unaffected; no secrets, runtime data, or captures are tracked. The Medium findings are pre-existing environmental hardening items or reproducibility gaps that do not affect the demonstrated function, and fixing them requires separate builds and restore tests. They must be resolved before any shared-host or network-exposed deployment, which is outside the current scope.

**Assumption:** the target environment is a single-user workstation and only loopback access is expected. If that assumption is wrong, the decision changes to **Ready after specified fixes** (P1 items first).

**Deployment reminder:** publishing this RC does not update the running deployment. The live API needs a separately approved rebuild before `/triage` responds, and `docker compose build` must be run from the repository layout rather than copied over the existing `app/` layout.

---

*End of audit. No code, deployment, or live state was modified; this report is the only new file.*
