# Phase 7 — Safe Remediation Report

- **Date:** 2026-12-08
- **Workspace:** `/home/<user>/projects/netsentry-phase2`
- **Branch:** `finalization/phase2` (base `origin/main` = `bcdce88`)
- **Scope:** Fix the issues recorded in `reports/FINAL_RELEASE_REVIEW.md` and
  `reports/SKILLS_ACTIVATION_AND_FIRST_AUDIT.md`, test them, and stop before any
  Git or deployment action.

No live deployment, original repository, secret, backup, PCAP, dataset, or Docker
resource was touched. `config/api.env` was never read.

## Summary

| Task | Status | Docker run? |
|---|---|---|
| 1. Restore-test correctness | Done, tested with mocks/fixtures | No |
| 2. Compose isolation | Done, validated with `docker compose config` | No |
| 3. Reproducible Docker builds | Base images pinned; apt strategy documented | No build |
| 4. Healthchecks | Added and syntax-validated; image commands verified statically | No |
| 5. Backup encryption design | Design + documentation + verified dummy-data test | No real data |

---

## Task 1 — Restore-test correctness

### Changed files

- `ops/restore-test.sh`
- `ops/restore.compose.yaml`
- `ops/restore.pipeline.yaml` (new)
- `tests/test_ops_scripts.py` (new)

### Problem before

1. `docker load -i images.tar` re-pointed every local `netsentry-*` (and base)
   image tag at the backup images. A later restart or rebuild could silently use
   the older images.
2. The archive was extracted with the invoking user's ownership, but the
   restored API runs as UID 10001. On a native Linux filesystem the Kali write
   would fail; it only worked on DrvFs because everything is permissive.

### Change made

- `load_backup_images()`:
  - records the image ID behind every tag that `docker load` can re-point,
  - loads the archive,
  - tags the loaded images as `<name>:restore-test`,
  - restores every pre-existing tag to its original ID.
  Running containers are unaffected because they reference image IDs.
- `ops/restore.compose.yaml` uses `netsentry-api:restore-test`,
  `netsentry-kali-static:restore-test`, and `nginx:restore-test`;
  `ops/restore.pipeline.yaml` points the restored pipeline run at
  `netsentry-pipeline:restore-test`.
- `prepare_restored_data()`:
  - when root: `chown -R 10001:10001 <restore>/data/demo`,
  - otherwise prints the exact `sudo chown` command and explains that DrvFs
    needs nothing.
- The script is sourceable (`main()` guard) so its logic can be tested without
  running a restore.

### Tests and results

`python -m pytest -q tests/test_ops_scripts.py` → **4 passed, 1 skipped**:

| Test | Result |
|---|---|
| `test_load_backup_images_preserves_existing_tags` (fake docker CLI) | PASS — `netsentry-api:latest`/`nginx:alpine` keep their original IDs; `:restore-test` tags point at the backup images |
| `test_prepare_restored_data_gives_chown_guidance_when_not_root` | PASS |
| `test_prepare_restored_data_chowns_when_root` | SKIPPED — no root/passwordless sudo in this environment |
| `test_restore_test_refuses_unexpected_destination` | PASS |
| `test_restore_test_smoke_skip_stops_after_verification` | PASS |

### Remaining risks

- No real restore was run (forbidden this phase); the full path still needs an
  approved `NETSENTRY_RESTORE_SMOKE=full` run against a real backup.
- The root ownership branch is unexecuted here.

---

## Task 2 — Compose isolation

### Changed files

- `compose.rc.yaml` (new)
- `compose.yaml` (header warning only; no identifier changed)
- `compose.rita.yaml` (warning comment only)

### Problem before

The deployment Compose file uses the same container names, host ports, and
image tags as the running deployment. A developer running it on the same host
would recreate the live stack or overwrite its tags.

### Change made

- `compose.rc.yaml` is an explicit RC override:
  - images `netsentry-api:rc`, `netsentry-pipeline:rc`, `netsentry-kali-static:rc`,
  - containers `*-rc`,
  - ports `18100`/`18081` via `!override` (plain lists are appended),
  - networks `netsentry-rc_netsentry` / `netsentry-rc_analysis`.
- Usage: `docker compose -p netsentry-rc -f compose.yaml -f compose.rc.yaml …`
- Warnings added to `compose.yaml` (do not run it on a host that already runs
  NetSentry) and `compose.rita.yaml` (single-instance RITA stack).

### Tests and results

- `docker compose -p netsentry-rc -f compose.yaml -f compose.rc.yaml config -q`
  → **exit 0**.
- Effective config verified: only ports `18100`/`18081`, only `:rc` tags and
  `-rc` names, project `netsentry-rc`, prefixed networks.
- Live identifiers were not changed.

### Remaining risks

- `!override` needs Docker Compose 2.24.4+ (documented in the file; the
  environment has v5.8.1).
- Someone can still run the base file intentionally; the warning is the guard.

---

## Task 3 — Reproducible Docker builds

### Changed files

- `pipeline/Dockerfile`
- `kali-static/Dockerfile`
- `compose.yaml`, `compose.rita.yaml`
- `docs/docker-reproducibility.md` (new)

### Problem before

Base images used floating tags and apt packages were untracked, so the same
commit could build differently.

### Change made

- Pinned by exact manifest digest (each verified with
  `docker buildx imagetools inspect`, no build):

| Reference | Digest |
|---|---|
| `ubuntu:24.04` (pipeline) | `sha256:168a88cc…ecc7c391` |
| `kalilinux/kali-rolling` | `sha256:007d88a0…b56a3ee8cd` |
| `nginx:alpine` (compose) | `sha256:7fc0fb4a…a9b7aa673d` |
| `mongo:4.4` (compose) | `sha256:4be76f67…f369e1942` |

- `python:3.12-slim` is deliberately **not** pinned: the local image has no
  `RepoDigests`, so the tested manifest cannot be proven. The current registry
  digest is documented for the next approved build.
- Apt: each pipeline/Kali image now records
  `/usr/share/netsentry-apt-versions.txt` via `dpkg-query`. Exact apt pins are
  not hard-coded because repository versions rotate and no build was allowed to
  verify them; the documented next step is to read that inventory and pin, or
  use a snapshot archive.
- Python locks were not changed.

### Tests and results

No Docker build was run. Digests were verified as real registry manifests.
`docker compose config -q` passes with the digest references.

### Remaining risks

- Digest pins and the `dpkg-query` layer are **not build-verified** in this
  phase; they need an approved RC build.
- Apt layers are still not bit-reproducible.

---

## Task 4 — Healthchecks

### Changed files

- `compose.yaml`

### Problem before

Only the Kali service had a Compose healthcheck; `docker compose ps` could not
show API/dashboard readiness, and the dashboard started without waiting for the
API.

### Change made

- API: `python3` HTTP check against `http://127.0.0.1:8000/health`
  (`interval 30s`, `timeout 5s`, `retries 3`, `start_period 15s`).
- Dashboard: `wget -q -O /dev/null http://127.0.0.1/`
  (`interval 30s`, `timeout 5s`, `retries 3`, `start_period 10s`) and
  `depends_on: api: condition: service_healthy`.
- Optional services (RITA/MongoDB) remain in their own Compose file and do not
  gate the core stack.

### Tests and results

- `wget` verified inside the `nginx:alpine` layers (read-only `docker save`
  inspection; `curl`, `nc`, and busybox are also present).
- `python3` is the API image's interpreter (the image is Python-based and the
  binary was used in earlier verified runs).
- `docker compose config -q` for main, RC, RITA, and restore → **exit 0**.
- Effective config shows 3 healthchecks (API, dashboard, Kali).

### Remaining risks

- Healthchecks were not observed running (no containers started this phase).

---

## Task 5 — Backup security design

### Changed files

- `docs/backup_encryption.md` (new)
- `RUNBOOK.md` (pointer only)

### Problem before

Backups are unencrypted and contain `config/api.env`, while the backup
directory is world-accessible on DrvFs.

### Change made (design only)

- GPG public-key encryption (encryption-only key on the host, private key
  offline), ciphertext checksums, plaintext removal only after verification.
- Key-protection table and restore procedure (private temp dir, decrypt, verify,
  restore, remove).
- Proposed script change, explicitly not implemented.
- Documented rollout steps.

### Tests and results

Dummy-data round trip only (never real data), with an isolated `GNUPGHOME` in
`/tmp`:

| Check | Result |
|---|---|
| Encrypt / decrypt | Exit 0 / 0 |
| Round-trip SHA-256 | `ROUNDTRIP_HASH_OK` |
| Wrong passphrase | Exit 2, `Bad session key`, no output file |

### Remaining risks

- Encryption is not implemented in `ops/backup.sh` yet.
- Key custody and escrow are operational decisions for the owner.

---

## Regression results

| Check | Result |
|---|---|
| Full Python suite | **221 passed, 1 skipped**, 7 subtests |
| Kali tests | **18 passed** |
| Ops-script tests | **4 passed, 1 skipped** |
| Flutter analyze | **No issues** |
| Dart format | **25 files, 0 changed** |
| Flutter tests | **64 passed** |
| Compose validation (main/RC/RITA/restore) | **Exit 0** for all |
| Shell syntax (`bash -n`, 4 scripts) | OK |
| YAML validation (workflows, compose, pubspec) | OK |
| `git diff --check` | Exit 0 |
| Secret scan (diff + new files) | 0 real matches (only the scan regex in the precommit skill) |
| Forbidden tracked/untracked names | None |

The YAML parser rejects `!override` in `compose.rc.yaml` (a Compose extension); Compose itself parses it successfully.

## Files changed in this phase

**Modified:** `README.md`, `RUNBOOK.md`, `compose.yaml`, `compose.rita.yaml`, `ops/restore-test.sh`, `ops/restore.compose.yaml`, `pipeline/Dockerfile`, `kali-static/Dockerfile`.

**New:** `compose.rc.yaml`, `ops/restore.pipeline.yaml`, `tests/test_ops_scripts.py`, `docs/backup_encryption.md`, `docs/docker-reproducibility.md`, `reports/PHASE7_REMEDIATION_REPORT.md`.

## What could not be verified

- Any Docker build, restore, or E2E that starts containers (not permitted without separate approval).
- The root-only ownership test (no root/sudo here).
- Runtime healthcheck behavior.
- The pinned base images actually building.

## Final Git state

- 19 tracked files modified vs `origin/main` (+583/−95), plus untracked release files.
- Live deployment: `netsentry-api b071a185b61f`, `netsentry-dashboard b766dacfc1e4`, `netsentry-kali-static 6e8e322327f3` — unchanged; `netsentry-api:latest` still `sha256:0e594e99…4d658`.
- Canonical dataset: `00b207d41bb3a28b86e93df4b0497860e7ed8f9ea9accb02d40cf8e488080e6f`.
- Original repository: unchanged, all uncommitted work preserved.
- No commit, push, merge, deploy, or cleanup was performed.
