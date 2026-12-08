# NetSentry Docker Migration — Final Report

> **Historical deployment record.** This report describes the one-time move to
> `D:\DockerData\NetSentry`. References to a “deleted” old project mean the
> retired host-side working copy, not the Git repository, backups, evidence, or
> the deployment itself. Current source-of-truth instructions are in
> [`README.md`](README.md), [`RUNBOOK.md`](RUNBOOK.md), and
> [`docs/backend_api.md`](docs/backend_api.md).

- **Date:** 2026-12-07 (UTC)
- **Project root:** `D:\DockerData\NetSentry` (`/mnt/d/DockerData/NetSentry`)
- **Status:** Migration complete and tested; old project **deleted** on 2026-12-07 after preservation checks; Ubuntu VHDX **compacted** on 2026-12-07 (item B).
- **Scope:** Run NetSentry entirely from D:, including Kali static analysis, with no operational dependency on the old Ubuntu project or on Kali WSL.

## 1. Executive summary

NetSentry now runs from `D:\DockerData\NetSentry` with:

- API and dashboard on loopback ports `127.0.0.1:8000` and `127.0.0.1:8080`.
- Kali static analysis in a dedicated, unprivileged, network-isolated container.
- Offline Zeek + Suricata pipeline in a separate image/profile.
- Optional RITA 4.8.2 + MongoDB 4.4 path with the binary bundled on D.
- Backup and restore verified, including the Kali endpoint.

The canonical dataset is still the 155-alert baseline (`Suricata: 149`, `Zeek: 6`).
The old project was clean in Git, fully pushed, and preserved in a verified
Git bundle plus an evidence/reports archive before deletion. The old project was
then deleted. A full WSL export of Ubuntu was created on D: before the Ubuntu
VHDX was compacted with the supported `wsl --manage Ubuntu --compact` command;
Kali and all distros were kept.

## 2. Final layout

| Piece | Runtime | Endpoint / location |
|---|---|---|
| API (FastAPI) | `netsentry-api` | `http://127.0.0.1:8000` |
| Dashboard (Flutter Web + Nginx) | `netsentry-dashboard` | `http://127.0.0.1:8080` |
| Kali static analysis | `netsentry-kali-static` | internal `analysis` network, port `9000` |
| Offline PCAP pipeline | `netsentry-pipeline:latest`, profile `tools` | on demand |
| RITA MongoDB 4.4 | `netsentry-mongo` | `127.0.0.1:27017` |
| RITA 4.8.2 binary | one-shot container, binary from D | `data/rita/bin/rita` |

Persistent data under `D:\DockerData\NetSentry\data`:

- `data/pcaps` — input captures.
- `data/analysis/runs` — pipeline output.
- `data/runtime/alerts.json` — API dataset (SHA-256
  `00b207d41bb3a28b86e93df4b0497860e7ed8f9ea9accb02d40cf8e488080e6f`).
- `data/demo` — demo analysis store and harmless sample.
- `data/rita` — RITA binary, config and preserved BSON dumps.

## 3. What changed

1. **Kali static analysis moved from `wsl.exe -d kali-linux` into Docker.**
   - New service: `kali-static/` (`Dockerfile`, `server.py`, `README.md`).
   - Base image: `kalilinux/kali-rolling`; only the tools referenced by the
     project are installed.
   - API calls it over `http://kali-static:9000` when
     `KALI_STATIC_SERVICE_URL` is set.
   - The response contract is unchanged; the result key remains `kali_wsl` so the
     existing Flutter dashboard keeps working.
   - The execution backend is recorded as `docker-kali-static`.
   - The legacy `wsl.exe` path remains as a host-side fallback only and is not
     used by the Docker stack.

2. **Compose updated.**
   - `compose.yaml` adds `kali-static`, the internal `analysis` network, and the
     API/Kali environment variables.
   - `compose.rita.yaml` keeps MongoDB 4.4 on a named volume.

3. **RITA made independent of the host.**
   - `data/rita/bin/rita` (SHA-256
     `5822d6a393d22dbb24f8109be51ba3a61b03e7c412354f1e3024328db5ed4130`)
     is the 4.8.2 binary.
   - `ops/rita.sh` runs it as a non-root, read-only one-shot container on the
     `netsentry-rita` network.

4. **Dashboard wording corrected.**
   - Legacy “Kali WSL” labels changed to isolated-container wording in the built
     JS, Dart source, and tests.
   - API limitation merging was fixed so a previous host-WSL limitation cannot
     survive a container re-run.

5. **Operations updated.**
   - `ops/backup.sh` includes the Kali image and `kali-static/` sources.
   - `ops/restore-test.sh` and `ops/restore.compose.yaml` include the Kali
     service and test its endpoint.
   - `RUNBOOK.md` rewritten for the final architecture.

## 4. Functional verification

| Test | Result |
|---|---|
| API `/health` | HTTP `200` |
| API `/api/stats` | `155` total — `Suricata: 149`, `Zeek: 6` |
| Canonical dataset hash | unchanged, `00b207d4…e6f` |
| Dashboard HTTP | `200` |
| Dashboard browser render | “API connected”, 155 alerts, severity `1/60/94`, sources `Suricata 149`, `Zeek 6`, alert queue `1–20 of 155`, pagination `1/8` |
| Malware Intelligence screen | record opens, all tools render, no stale “Kali WSL” text |
| Kali endpoint | HTTP `200`, status `partial`, backend `docker-kali-static` |
| Kali sample hash | unchanged before/after: `d909f8d1…e913` |
| Kali egress | blocked (`Network is unreachable`) |
| API container `wsl.exe` | absent |
| Pipeline check | Zeek `9.0.2`, Suricata `8.0.8 RELEASE`, Python `3.12.3`, rules `45,985,546` bytes |
| Pipeline analyze | run `complete`; Zeek 4, Suricata 22, unified 31, project findings 5 |
| Zeek output | 269 `conn.log` records and standard logs |
| Suricata output | 824 `eve.json` records, 22 alerts |
| RITA / MongoDB | Mongo `4.4`; `host=56`, `uconn=55`, `useragent=6`, `explodedDns=113`, `SNIconn=52`, `beaconSNI=1`; `rita list` and `test-config` succeeded |
| RITA volume | `netsentry-rita-mongo-data` retained after stop |
| Backup | `backups/netsentry-backup-20261207T004036Z` (`images.tar` 599 MB, `project.tar.gz` 57 MB) |
| Restore test | checksums OK; restored on `18000/18080`; health `200`; stats `155`; dashboard `200`; Kali `partial` / `docker-kali-static` |

### Kali tool result

| Tool | Status |
|---|---|
| `file` | complete — `file-5.47` |
| `strings`, `readelf`, `objdump` | complete — binutils `2.47.50.20261021` |
| `exiftool` | complete — `13.55` |
| `yara` | `not_run` — no project rules configured |
| `ssdeep` | complete — `2.14.1` |
| `clamscan` | `unavailable` — no signature database bundled |
| `capa` | `unavailable` — not installed |
| `binwalk` | complete — `v2.4.3` |

Consequently the endpoint reports `partial`, which matches the previous Kali
behaviour and is documented in `RUNBOOK.md`.

### Kali isolation controls

- Runs as UID `10001`, not root.
- Read-only root filesystem, `tmpfs` `/tmp` with `nosuid`, 64 MiB.
- All capabilities dropped; `no-new-privileges`.
- No published ports.
- Attached only to the internal `analysis` network.
- Sample mounted read-only.
- No execution, extraction, upload or download of samples.
- Per-tool timeout and output cap.

## 5. Independence from the old project

Live bind mounts are all under D:

- `netsentry-api`: `data/demo → /data` and `data/runtime → /runtime`.
- `netsentry-dashboard`: `dashboard-web → /usr/share/nginx/html`.
- `netsentry-kali-static`: `data/demo/samples → /samples`.

Repository scan of live code/config found no old-project paths except:

- a documentation `grep` example in `RUNBOOK.md`, and
- the intentional legacy `wsl.exe` fallback in `app/api/kali_static.py` and its
  comments. The Docker stack sets `KALI_STATIC_SERVICE_URL`, so the fallback is
  not used.

No live service reads from `/home/<user>/projects/soc-migration/network-traffic-project`.

## 6. Old project preservation

Before any deletion, the old project was preserved at:

`D:\DockerData\NetSentry\backups\old-project-preservation-20261206T205928Z`

| Item | Detail |
|---|---|
| `git-all.bundle` | complete local history; all branches plus `preserve-stash-0/1/2` |
| `git-info.txt` / `git-refs.txt` | HEAD, origin, branch and stash commit IDs |
| `reports-evidence-analysis.tar.gz` | 39 MB, 42,315 entries — reports, docs, evidence, analysis, simulations, PCAPs, Zeek/Suricata/Wireshark artifacts, RITA notes |
| `sensitive/old-config-api.env` | old API key file, kept separate; directory must be treated as sensitive |
| `SHA256SUMS` | all preserved artifacts verified |

Verification performed:

- `git bundle verify`: complete history.
- Test clone from the bundle: branches and all three stashes recoverable.
- Archive checksum verified.
- Old project working tree: clean, `main` equals `origin/main`, no unique
  commits on any local branch.
- `config/api.env` is excluded from the general archive and preserved only in
  the sensitive subdirectory. No secret value was printed.

## 7. Known gaps and deliberate limitations

- `capa` is not installed.
- No YARA rules are bundled; `yara` is reported `not_run`.
- No ClamAV signature database is bundled; `clamscan` is reported `unavailable`.
- These make the Kali endpoint `partial`, not failed.
- RITA/MongoDB is an optional compose path, not part of the default stack.
- The stored result key remains `kali_wsl` for dashboard compatibility; renaming
  it would require rebuilding the Flutter app.
- The Docker stack still requires Docker Desktop/WSL 2 on Windows.
- `D:\DockerData\NetSentry-restore-test` is the restore-test extraction; it is
  not part of the running stack.

## 8. Completed — old project deleted (item A)

**Target:** `/home/<user>/projects/soc-migration/network-traffic-project`
(`1.2 GB`)

**Executed on 2026-12-07** after all final checks passed:

1. Target resolved to the exact approved path, had the expected basename and a
   `.git` directory; no parent or root path was targeted.
2. Preservation `SHA256SUMS` verified: Git bundle, evidence archive, sensitive
   config and README all `OK`.
3. `git bundle verify` reported a complete history.
4. Archive contained 42,315 entries, including 59 `reports/` and 79 `evidence/`
   entries; the real `config/api.env` was absent (0 matches).
5. No running container mounted the target path.

Deletion used `rm -rf --one-file-system` on that exact path only.

Result:

- Target confirmed absent.
- Ubuntu available space increased by `1,244,508,160` bytes (`1.2 GB`):
  `df` used dropped from `12G` to `10G`, available `946G`.
- Other entries under `soc-migration` were untouched.
- Docker was not stopped or restarted:
  - API `200`, dashboard `200`, Kali `healthy`.
  - `/api/stats` still `155` (`Suricata: 149`, `Zeek: 6`).
- `C:` did not change, because the Ubuntu VHDX remains allocated until optional
  compaction (item B).
- RITA volume `netsentry-rita-mongo-data` and all D: backups remain present.

Rollback: restore from `git-all.bundle` and the evidence archive.

## 9. Completed — Ubuntu VHDX compaction (item B)

Executed on 2026-12-07 with a preservation-first sequence: verify → export →
compact Ubuntu only → restart → retest.

### B1 — Preconditions rechecked

- NetSentry healthy: API `200`, dashboard `200`, Kali `healthy`, stats `155`.
- Latest project backup `backups/netsentry-backup-20261207T004036Z`:
  `project.tar.gz`, `images.tar`, `README-BACKUP.txt` all `OK` (656 MB).
- Old-project preservation `SHA256SUMS`: all `OK`.
- `git bundle verify` in a throwaway bare repo: complete history, all branches
  and `preserve-stash-0/1/2` present. The throwaway repo was removed afterwards.
- Ubuntu VHDX: `C:\Users\<user>\AppData\Local\wsl\{507e307d-…}\ext4.vhdx`,
  `14,104,395,776` bytes (13.136 GiB); `10G` used inside Ubuntu.
- Free space: `C:` 1.484 GiB, `D:` 32.5 GiB — enough for the export.
- Windows 10 19045, WSL `3.0.5.0`; supported command confirmed in `wsl --help`:
  `--manage <Distro> --compact`.

### B2 — Full Ubuntu export on D

1. `docker compose down` (containers and networks removed, **volumes kept**).
2. `docker desktop stop` (orderly, exit `0`).
3. `wsl --shutdown`, all three distros confirmed `Stopped`.
4. `wsl --export Ubuntu <file> --format tar.gz` — exit `0`, 555.6 s.

| Property | Value |
|---|---|
| File | `D:\DockerData\NetSentry\backups\wsl\ubuntu-20261207T005828Z.tar.gz` |
| Size | `3,992,176,640` bytes (3.718 GiB) |
| SHA-256 | `FED91CABA6449163A940AA6F80B67C373A5E39155396BDE7FDA364F5C570C45A` |
| Entries | `155,265` |
| Format | `tar.gz`; full filesystem archive (not a VHDX container) |
| Integrity | Two complete list/read passes exited `0` |

`bsdtar` reported 13 skipped Unix sockets under
`/home/<user>/.local/state/Dart/perf/`; sockets cannot be archived. No regular
file was omitted. Checksum and notes are stored in
`backups/wsl/ubuntu-export-SHA256.txt`.

Import-as-a-separate-distro was intentionally **not** performed: removing a test
distro requires `wsl --unregister`, which was explicitly forbidden. Archive
integrity was instead proven by full listing and double decompression. No import
was created, so no extra distro is left behind.

### B3 — Compact Ubuntu VHDX only

- Command: `wsl --manage Ubuntu --compact` (Ubuntu stopped; no elevation needed).
- Exit `0`, 19.8 s.
- VHDX: `14,104,395,776` → `12,557,746,176` bytes
  (13.136 → 11.695 GiB, reduced 1.44 GiB).
- `C:` free while stopped: `2.055` → `3.464` GiB (recovered 1.409 GiB).

Kali VHDX was **not** compacted (potential gain only a few hundred MB). No VHDX
was deleted, no distro was unregistered.

### B4 — Restart and post-compact verification

- `docker desktop start` and Ubuntu booted normally; Docker socket reattached.
- `docker compose up -d`: API, dashboard and Kali all started.
- API `/health` `200`; `/api/stats` `155` (`Suricata: 149`, `Zeek: 6`).
- Dashboard HTTP `200`; browser shows “API connected”, `155` alerts, severity
  `1/60/94`, sources `Suricata 149` / `Zeek 6`, and no “Kali WSL” text.
- Kali endpoint: `200`, `partial`, backend `docker-kali-static`; sample SHA-256
  unchanged `d909f8d1…e913`; all expected tools returned.
- Canonical dataset hash unchanged: `00b207d4…e6f`, 155 alerts.
- All live mounts remain under `D:\DockerData\NetSentry`; no `wsl.exe` in the API
  container.
- RITA volume `netsentry-rita-mongo-data` present; RITA binary hash
  `5822d6a3…4130` unchanged.
- Distros present after all steps: `Ubuntu`, `kali-linux`, `docker-desktop`.
- Project backup and preservation checksums re-verified `OK` after restart.

### B5 — Space result

| Metric | Before B | After B |
|---|---:|---:|
| Ubuntu VHDX | 13.136 GiB | 11.727 GiB (grown slightly on boot) |
| `C:` free | 1.484 GiB | 3.398 GiB |
| Ubuntu used | 10 GiB | 10 GiB |
| `D:` free | 32.5 GiB | 31.6 GiB (export retained) |

Net `C:` recovery: **≈1.9 GiB**. The full Ubuntu export remains on D: as a
fallback (3.718 GiB) and was not deleted.

## 10. Sign-off checklist

- [x] API and canonical 155-alert dataset verified.
- [x] Dashboard rendered in a real browser.
- [x] Kali endpoint tested with a safe sample; hash unchanged.
- [x] Kali isolation and egress blocking verified.
- [x] Pipeline, Zeek and Suricata verified.
- [x] RITA and MongoDB verified; volume retained.
- [x] Backup created and restore-tested.
- [x] `RUNBOOK.md` updated.
- [x] Old project preserved and preservation verified.
- [x] Old project deleted; Docker and NetSentry rechecked afterwards.
- [x] Full Ubuntu WSL export created on D: and integrity-verified.
- [x] Ubuntu VHDX compacted; all distros, volumes and backups preserved.
- [x] NetSentry, Kali, dashboard and RITA volume re-tested after compaction.
