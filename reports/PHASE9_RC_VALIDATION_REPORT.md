# Phase 9 — Isolated Release Candidate Validation Report

- **Date:** 2026-12-08
- **Workspace:** `/home/<user>/projects/netsentry-phase2`
- **Branch:** `finalization/phase2`
- **Evidence:** `/tmp/netsentry-p9/evidence/` (`build.log`, `image-ids.txt`, `up.log`, `ps.txt`, `functional.txt`, `encryption.txt`, `final-state.txt`)
- **Reports read first:** `reports/PHASE7_REMEDIATION_REPORT.md`, `reports/PHASE8_DEEP_VERIFICATION_REPORT.md`

No live deployment, original repository, secret, backup, PCAP, dataset, or existing Docker resource was touched. `config/api.env` was never read.

---

## 1. Preflight

| Item | Value |
|---|---|
| Docker engine | 29.10.1 |
| Docker Compose | v5.8.1 |
| buildx | v0.39.0 |
| Existing containers | 10 (live 3, RC leftovers 7) — none using p9 names |
| Existing netsentry tags | `:latest` and `:rc` variants — none using p9 tags |
| Existing networks | live, e2e, rc, restore-test — no p9 names |
| Existing volumes | 7, including `netsentry-rita-mongo-data` — p9 uses bind mounts only |
| Planned identifiers | all free: containers/netsentry-*‑p9, images `:p9`, networks `netsentry-p9-*`, ports 18200/18201 |
| Capacity | 946 GB free on WSL ext4, 24 GB free on D: |

No collision existed, so the validation proceeded.

---

## 2. Docker builds

Command:

```bash
docker compose --profile tools -p netsentry-p9 \
  -f compose.yaml -f /tmp/netsentry-p9/override.yaml build
```

**Result: PASS** (exit 0, 13 s with layer cache).

| Image | Image ID | Registry digest |
|---|---|---|
| `netsentry-api:p9` | `sha256:05b154f71ef1ce4347a63f0642d06ed21e3879ec9d1fb29759c30ea2e54d1bff` | none (local-only; `RepoDigests` records the local ID) |
| `netsentry-pipeline:p9` | `sha256:c29171cbe09ad8810baa9c070f5a216a31ca68dc78011eee111b8e298eecb58a` | none (local-only) |
| `netsentry-kali-static:p9` | `sha256:777ec36b5e1471cf43ba53217b8914f6ef1726dd3e2534db0808a3e678b732b6` | none (local-only) |

The images were never pushed, so no distribution digest exists; the IDs above are the exact local references. All six live/base image tags were re-checked immediately after the build and were unchanged.

---

## 3. Isolated RC

| Setting | RC value | Live value |
|---|---|---|
| Project | `netsentry-p9` | (deployment) |
| Containers | `netsentry-api-p9`, `netsentry-dashboard-p9`, `netsentry-kali-p9`, `netsentry-pipeline-p9` | `netsentry-api`, `netsentry-dashboard`, `netsentry-kali-static` |
| Images | `:p9` | `:latest` |
| Ports | `127.0.0.1:18200` (API), `127.0.0.1:18201` (dashboard) | `8000`, `8080` |
| Networks | `netsentry-p9-outer`, `netsentry-p9-internal` (internal) | `netsentry_netsentry`, `netsentry_analysis` |
| Volumes | none (bind mounts under `/tmp/netsentry-p9` only) | live bind mounts |

Verified with `docker compose config`: zero references to `/mnt/d/DockerData/NetSentry`; both published ports loopback-only; all p9 mounts are `/tmp` paths (`RW=false` except the temporary store).

---

## 4. Functional tests

**Result: PASS**

| Test | Command | Result |
|---|---|---|
| API health | `curl 18200/health` | 200 `{"status":"ok","alerts_file_available":true}` |
| API stats | `curl 18200/api/stats` | 155 total; Suricata 149, Zeek 6; high 1, medium 60, low 94 |
| Alerts list | `/api/alerts?page=1&page_size=5` | 5 rows, total 155, first `alert-000001` |
| Alert details | `/api/alerts/alert-000001` | 200 |
| Captures | `/api/captures` | 2 captures, 0 unassigned |
| Triage | `/api/alerts/alert-000001/triage` | 200, risk `medium`, 10 facts, 1 missing, 4 steps |
| Triage unknown | `/api/alerts/alert-999999/triage` | 404 |
| Dashboard | `/` and `/main.dart.js` on 18201 | 200 / 200; container healthcheck healthy |
| API → Kali | `POST /api/malware/analyses/p9-benign-fixture/kali-static` | 200, `status=partial`, before == after == `d909f8d1…2ce913`, 10 tools, 10 versions, 6 limitations, backend `docker-kali-static` |
| Hash integrity | recorded fixture hash vs response | Identical |
| Invalid inputs | missing sample / traversal / absolute path / extra field | 422 / 422 / 422 / 422 |
| Unknown case | `POST .../missing-case/kali-static` | 404 |
| Store safety | SHA-256 of temp store before/after invalid calls | Unchanged (`STORE_UNCHANGED_ON_INVALID_INPUT`) |
| `kali_wsl` compatibility | API source and Flutter source | `api/main.py:543`, `malware_intelligence_screen.dart:1640` |

The API and dashboard healthchecks were observed **healthy at runtime** in this phase (previously config-only).

---

## 5. Restore tests

**Result: PASS (mocked only; no real backup was used)**

The fake `docker` CLI in `tests/test_ops_scripts.py` models tag state and can fail either the load or a tag operation.

| Scenario | Command | Observed |
|---|---|---|
| Successful load | `pytest ... -k preserves_existing_tags` | Original tags restored; `:restore-test` tags point at backup images |
| `docker load` fails after partial tagging | `test_load_backup_images_restores_tags_when_load_fails` | Exit non-zero; original tag restored |
| `docker tag` to `:restore-test` fails | `test_load_backup_images_restores_tags_when_restore_tag_fails` | Exit non-zero; original tag restored |
| Restoring an original tag fails | `test_load_backup_images_warns_when_original_tag_cannot_be_restored` | Exit non-zero, explicit `WARNING`, tag cannot be restored |
| Unexpected restore destination | `test_restore_test_refuses_unexpected_destination` | Exit 1, path refused, nothing deleted |
| Smoke skip path | `test_restore_test_smoke_skip_stops_after_verification` | Exit 0 after checksum/hash verification |

All 7 ops tests pass; the root-only ownership test is skipped.

---

## 6. Encryption tests

**Result: PASS** (GPG asymmetric, throwaway keys, isolated `GNUPGHOME` under `/tmp`; no production keys)

| Check | Result |
|---|---|
| Generate receiver test keypair | OK |
| Sender keyring holds the public key only | `secret keys: 0` |
| Encrypt using the public key only | Exit 0 |
| Decrypt with the receiver private key | Exit 0 |
| Round-trip integrity | `ROUNDTRIP_IDENTICAL`, SHA-256 `b12914e2…210da` |
| Wrong key | Exit 2, `decryption failed: No secret key`, no output |
| Tampered ciphertext | Exit 2, no output |

The keyrings remain at `/tmp/netsentry-p9-gpg` (test-only).

---

## 7. Regression

**Result: PASS**

| Check | Result |
|---|---|
| Full Python suite | **224 passed, 1 skipped**, 7 subtests |
| Kali tests | **18 passed** |
| Ops tests | **7 passed, 1 skipped** |
| Flutter analyze | No issues |
| Dart format | 25 files, 0 changed |
| Flutter tests | **64 passed** |
| Compose validation (main, RC, RITA, restore) | Exit 0 for all |
| `git diff --check` | Exit 0 |
| Pipeline image entrypoint | `docker run --rm --network none netsentry-pipeline:p9 help` → exit 0 |

---

## 8. Limitations

1. Restore was validated with mocks only; a real restore of a real backup was not run (prohibited).
2. No interactive browser E2E in this phase: the dashboard was validated at HTTP/asset level and via its healthcheck, not by driving the UI. (Phase 5 covered browser E2E with the previous build.)
3. RITA/MongoDB were not started; the optional stack is untouched.
4. The pipeline image was validated by its entrypoint only, not by a PCAP run.
5. The root-only `chown` branch of the restore test remains unexecuted.
6. Locally built images have no registry digest; only local image IDs are recorded.
7. The Flutter build uses the committed `pubspec.lock`; the Python set in the p9 API image comes from the pinned lock.

---

## 9. RC resources created and kept (no cleanup performed)

| Type | Resources |
|---|---|
| Containers (running) | `netsentry-api-p9` (`ffbcde2e58e8`), `netsentry-kali-p9` (`c6419e484127`), `netsentry-dashboard-p9` (`f9661d3a7d5e`) |
| Images | `netsentry-api:p9`, `netsentry-pipeline:p9`, `netsentry-kali-static:p9` |
| Networks | `netsentry-p9-outer` (`576ea012a613`), `netsentry-p9-internal` (`87e80240486a`) |
| Volumes | none |
| Temporary data | `/tmp/netsentry-p9` (runtime copy, sample copy, store, web build, evidence), `/tmp/netsentry-p9-gpg` (test keyrings) |

Stop later with `docker compose -p netsentry-p9 -f compose.yaml -f /tmp/netsentry-p9/override.yaml down` (no `-v`) after owner approval.

---

## 10. Live deployment integrity

| Item | Before | After |
|---|---|---|
| `netsentry-api` | `b071a185b61f` | `b071a185b61f` |
| `netsentry-dashboard` | `b766dacfc1e4` | `b766dacfc1e4` |
| `netsentry-kali-static` | `6e8e322327f3` | `6e8e322327f3` |
| `netsentry-api:latest` | `sha256:0e594e99…4d658` | unchanged |
| `netsentry-pipeline:latest` | `sha256:e4427546…616bb` | unchanged |
| `netsentry-kali-static:latest` | `sha256:284b41bf…5aa5e` | unchanged |
| Canonical dataset | `00b207d4…e6f` | unchanged |
| Original repository | preserved uncommitted work | unchanged |

---

## 11. Decision

### RC VALIDATED WITH LIMITATIONS

Every requested test that could be run safely passed: all three RC images built, the isolated stack ran on unique resources, the API/dashboard/Kali functional checks passed (including triage, `kali_wsl`, hash integrity, and invalid-input handling), restore tag handling was proven under load and tag failures with mocks, and asymmetric encryption passed round-trip, wrong-key, and tamper tests. The limitations above are inherent to the no-live/no-real-restore rules or are optional paths that were not started.

No commit, push, merge, deploy, or cleanup was performed.
