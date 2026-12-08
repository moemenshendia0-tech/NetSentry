# Phase 8 — Deep Verification & Hardening Report

- **Date:** 2026-12-08
- **Workspace:** `/home/<user>/projects/netsentry-phase2`
- **Branch:** `finalization/phase2` (base `origin/main` = `bcdce88`)
- **Scope:** Deep technical review of the Phase 7 changes, with safe fixes and regression tests in the isolated worktree.

Documents read: `reports/PHASE7_REMEDIATION_REPORT.md`,
`reports/FINAL_RELEASE_REVIEW.md`, `docs/docker-reproducibility.md`,
`docs/backup_encryption.md`.
Skills consulted: `netsentry-docker-safety`, `netsentry-cross-platform`,
`netsentry-python-quality`, `netsentry-precommit-review` (their `SKILL.md`
files; the session skill catalog cannot hot-load them).

No live deployment, original repository, secret, backup, PCAP, dataset, or
Docker resource was touched. `config/api.env` was never read.

---

## 1. Findings by severity

### Critical

None.

### High

#### H1 (FIXED) — A failed or partial `docker load` could leave live tags on backup images

- **Where:** `ops/restore-test.sh`, `load_backup_images()` (was lines 43-68; now 45-87).
- **Problem:** tags were restored only after a successful `docker load`. `docker load` tags images as it processes the archive, so a corrupt archive, full disk, or failed `docker tag` followed by `set -e` would exit with `netsentry-api:latest` (etc.) still pointing at the backup images. A later live restart could then run the old images.
- **Evidence:** the code path had no trap; the restore loop came after the load under `set -euo pipefail`.
- **Fix:** recorded IDs are kept in `ORIGINAL_IMAGE_IDS` (line 45) and an `EXIT` trap calls `restore_original_tags()` (lines 47-57, 72). The loaded images are tagged `:restore-test` first (lines 74-82), then all original tags are restored (line 85) and the trap is cleared (line 86).
- **Test:** `tests/test_ops_scripts.py:94` `test_load_backup_images_restores_tags_when_load_fails` uses a fake `docker` that applies a partial load and exits 1, then asserts the original tag is back. **PASS**.

### Medium

#### M1 (FIXED) — A failed `chown` aborted the restore test

- **Where:** `ops/restore-test.sh:89-101` (`prepare_restored_data`).
- **Problem:** under `set -e`, a `chown` failure (possible on some DrvFs configurations) ended the run even though ownership is best-effort there.
- **Fix:** `chown` is now checked; failure prints a warning and continues (`:96-100`). The non-root path still prints the exact `sudo chown` command.
- **Test:** the non-root guidance path is covered (`test_prepare_restored_data_gives_chown_guidance_when_not_root`). The root branch is **not verified** here (no root/sudo).

#### M2 (FIXED) — RC isolation depended on remembering `-p`

- **Where:** `compose.rc.yaml`.
- **Problem:** without `-p netsentry-rc`, the project name came from the directory. Container names were already `-rc`, but the project name was implicit.
- **Fix:** top-level `name: netsentry-rc` (line 19). Verified: `docker compose -f compose.yaml -f compose.rc.yaml config` now reports `name: netsentry-rc` with no `-p`, and still exits 0.

#### M3 (DOCUMENTED) — RC bind mounts resolve against the project directory

- **Where:** `compose.rc.yaml:16-18`.
- **Problem:** if the override is run with `--project-directory` pointing at the live deployment, the RC API would mount live `data/demo` read-write.
- **Fix:** explicit warning added. Compose cannot enforce a working directory, so this remains an operator discipline issue.

#### M4 (FIXED) — The backup-encryption design deleted plaintext before verification

- **Where:** `docs/backup_encryption.md`, proposed `ops/backup.sh` snippet.
- **Problem:** the snippet removed each plaintext archive immediately after encryption. A failure on the second archive would leave an incomplete backup, and no ciphertext was verified before deletion.
- **Fix:** the design now verifies every ciphertext by decrypting to a private temp file and comparing against `SHA256SUMS`, writes `SHA256SUMS.enc`, and removes plaintext only after all verifications (last loop). A failure leaves the plaintext and exits non-zero, so the backup is not treated as final. It also warns against `--passphrase` on the command line (visible in `ps`).

### Medium (open, requires resources or owner action)

| ID | Issue | Why not fixed here |
|---|---|---|
| O1 | `python:3.12-slim` is not digest-pinned | The local image has no `RepoDigests`; a pin must be build-verified (no builds in this phase) |
| O2 | apt packages are recorded, not pinned; Kali rolling still moves | Pinning needs verified versions from a build (`docs/docker-reproducibility.md`) |
| O3 | Healthchecks were not observed running | Needs container startup |
| O4 | MongoDB 4.4 is EOL and unauthenticated on loopback | Optional RITA path; changing it needs a validated upgrade |
| O5 | `compose.rita.yaml` shares the live named volume | Renaming would orphan the preserved data; guarded by a single-instance warning |
| O6 | `config/api.env` and backups are `777` on DrvFs | Owner action outside the repository |

### Low

- `compose.yaml` dashboard `depends_on: service_healthy` is **not strictly necessary**: the static UI already renders an explicit backend-unavailable state. It was kept as a deliberate start-order choice. The API healthcheck is a liveness check (it returns 200 even when the dataset is degraded), so it does not guarantee data readiness.
- The API healthcheck timings are generous but sane: `interval 30s`, `timeout 5s`, `retries 3`, `start_period 15s` (dashboard `start_period 10s`). `/health` answers in milliseconds.
- Healthcheck commands exist in the images: `python3` in the API image; `wget` in `nginx:alpine` (verified in the Phase 7 layer inspection; the nginx reference is unchanged).
- `:restore-test` image tags remain after a restore test by design (no tag deletion).
- PyYAML cannot parse `!override`; Docker Compose can (validated, exit 0). `!override` needs Compose 2.24.4+.

---

## 2. Task-by-task verification

### 2.1 Restore-test correctness

| Question | Verified answer |
|---|---|
| Tags restored on success | Yes: load → create `:restore-test` → restore originals → clear trap |
| Tags restored on failure | Yes: `EXIT` trap covers a failed/partial load, a failed tag, or an interrupt |
| Lost pre-existing tags | None if the image still exists; if Docker garbage-collected it, the tag cannot be restored and a warning is printed |
| Live image references replaced | No: running containers use image IDs, and tags are restored |
| `chown` with UID 10001 | Root: `chown -R 10001:10001 data/demo`; non-root: exact command printed; DrvFs needs nothing |
| `main` guard | `[[ "${BASH_SOURCE[0]}" == "$0" ]]`; sourcing does not run the restore |
| Mocks | Fake `docker` CLI with tag state; 5 tests pass, 1 root-only test skipped |

Remaining caveat: the retag window between `docker load` and tag restoration is milliseconds, but not zero. A live container restart in that window could use the backup images; the trap minimizes it.

### 2.2 Compose isolation

Verified with `docker compose config` (no containers started):
- Names: `netsentry-api-rc`, `netsentry-dashboard-rc`, `netsentry-kali-static-rc`, `netsentry-pipeline-rc` vs live `netsentry-*`.
- Tags: `:rc` vs `:latest`.
- Ports: `18100`/`18081` only vs live `8000`/`8080`.
- Networks: `netsentry-rc_netsentry`, `netsentry-rc_analysis` vs live `netsentry_netsentry`, `netsentry_analysis`.
- Project: `netsentry-rc` even without `-p`.
- No shared writable volume in the main RC stack when run from the worktree (mount sources resolve under `/home/<user>/projects/netsentry-phase2`). The optional RITA stack is the documented exception.

### 2.3 Reproducible builds

- The four pinned digests are index/list manifests that include `linux/amd64` (plus arm and other platforms) — verified with `docker buildx imagetools inspect --raw` (read-only). They are valid for every architecture in the index, not just the host.
- apt packages are **only recorded after installation** (`dpkg-query`), not pinned. The base digest freezes the starting filesystem, not the apt resolution.
- Kali rolling keeps the apt layer non-reproducible even with the base digest pinned.
- `python:3.12-slim` should be digest-pinned; it is **Pending** until a build can verify the chosen digest (the local image has no manifest digest).
- MongoDB 4.4 is EOL; it remains optional (separate `compose.rita.yaml`), loopback-bound, and untouched. That is the right containment until an upgrade is planned.

### 2.4 Healthchecks

- Commands exist in the images (`python3`; `wget`).
- Ports/paths match the services (`8000/health`, dashboard port 80 `/`).
- Timings are appropriate; `service_healthy` is optional but kept deliberately.
- Optional MongoDB/RITA services are in a separate Compose file and cannot gate the core stack.

### 2.5 Backup encryption

- Integrity: GPG's MDC plus SHA-256 over plaintext and ciphertext.
- Key separation: encryption-only public key on the host; private key offline; never next to the backup.
- Failure handling: corrected so plaintext survives until every ciphertext is verified; a failed run is not a final backup.
- Future integration: the mode activates only when `NETSENTRY_BACKUP_RECIPIENT` is set, so existing backup behavior is unchanged.
- Dummy-data test (Phase 7, re-read here): encrypt/decrypt exit 0, round-trip hash OK, wrong key exit 2 with no output. Not re-executed in this phase.

---

## 3. Tests executed in this phase

| Test | Result |
|---|---|
| Full Python suite (`pytest -q -p no:cacheprovider`) | **222 passed, 1 skipped**, 7 subtests |
| Kali tests | **18 passed** |
| Ops-script tests (incl. the new failure-path test) | **5 passed, 1 skipped** |
| Flutter analyze | **No issues** |
| Dart format check | **25 files, 0 changed** |
| Flutter tests | **64 passed** |
| Compose validation (main, RC, RITA, restore) | **Exit 0** for all |
| `bash -n` (4 scripts) | OK |
| `git diff --check` | Exit 0 |

## 4. Not verified in this phase

- Any Docker build with the new digest pins or `dpkg-query` layer.
- A real restore or stack startup (forbidden without approval).
- The root-only `chown` branch (no root/sudo).
- Runtime healthcheck behavior.
- GPG asymmetric mode (only the symmetric dummy round trip was run).

## 5. Remaining release risks

1. Live API still lacks `/triage` until rebuilt (separate approval).
2. `api.env`/backups permissions on DrvFs (owner action).
3. apt layer and `python:3.12-slim` not reproducible yet.
4. MongoDB 4.4 EOL; shared RITA volume.
5. Restore-test has a milliseconds-long retag window.
6. Healthchecks are config-validated only.

## 6. Files modified or created in this phase

**Modified (in the worktree):**

- `ops/restore-test.sh`
- `tests/test_ops_scripts.py`
- `compose.rc.yaml`
- `docs/backup_encryption.md`
- `docs/docker-reproducibility.md`

**Created:**

- `reports/PHASE8_DEEP_VERIFICATION_REPORT.md`

No other file changed. Live containers, live image tags, the canonical dataset
(`00b207d4…e6f`), and the original repository are unchanged.

---

## 7. Decision

### READY FOR NEXT VALIDATION

No Critical or High finding remains open; the one High issue was fixed and has
a regression test. The open items are environmental or need an approved Docker
build/restore to verify. No commit, push, merge, deploy, or cleanup was
performed.
