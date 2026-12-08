# NetSentry Docker Runbook

The migration status, test evidence and pending approval items are recorded in
`FINAL_MIGRATION_REPORT.md`.

This runbook describes the self-contained Docker deployment. The example paths
(`/mnt/d/DockerData/NetSentry`, `D:\DockerData\NetSentry`) match the verified
deployment; substitute your own checkout path. The running stack does not read
from the retired Ubuntu project, does not need a host-side RITA or Kali
installation, and uses the containerised `kali-static` backend. The API retains
a `wsl.exe -d kali-linux` fallback only when `KALI_STATIC_SERVICE_URL` is
unset.

`config/api.env` is sensitive; it is ignored by Git and must never be printed,
committed, or copied into documentation. The evidence-backed
`GET /api/alerts/{alert_id}/triage` route exists in the current source. A
deployment built before that change does not serve it until the API image is
rebuilt; verify the running service instead of assuming it is live.

## 1. What runs where

| Piece | Runtime | Endpoint / location |
|---|---|---|
| API (FastAPI) | container `netsentry-api` | http://127.0.0.1:8000 |
| Dashboard (Flutter Web via Nginx) | container `netsentry-dashboard` | http://127.0.0.1:8080 |
| Kali static analysis | container `netsentry-kali-static` | internal `analysis` network, `:9000` |

The API container runs as UID 10001. On DrvFs this needs no setup; on a Linux
host the analysis-store directory must be writable by that UID.
| Offline PCAP pipeline (Zeek + Suricata + Python) | image `netsentry-pipeline`, profile `tools` | on demand |
| RITA MongoDB 4.4 (optional) | container `netsentry-mongo` | 127.0.0.1:27017 |
| RITA 4.8.2 binary (optional) | one-shot container, binary mounted from D | `data/rita/bin/rita` |

Persistent data lives under `D:\DockerData\NetSentry\data`:

- `data/pcaps` – input captures (read-only in the pipeline container)
- `data/analysis/runs` – one directory per pipeline run
- `data/analysis/combined` – multi-capture bundles
- `data/runtime/alerts.json` – the dataset served by the API
- `data/runtime/backups` – automatic backups made before each publish
- `data/demo` – demo malware-analysis store and harmless sample
- `data/rita/dumps` – preserved RITA BSON dumps
- `data/rita/bin/rita` – RITA 4.8.2 static binary (SHA-256
  `5822d6a393d22dbb24f8109be51ba3a61b03e7c412354f1e3024328db5ed4130`)
- `data/rita/rita-container-config.yaml` – RITA config pointing at `mongo:27017`

`config/api.env` is sensitive and must never be printed or committed. On
DrvFs the mode may stay `777` after `chmod 600` (check with
`stat -c '%a %n' config/api.env`); access is then governed by Windows ACLs.
Keep the file and its backups private, and never place them in a shared folder.

## 2. Start, stop, and check the default stack

First build (or after changing source):

```bash
cd /mnt/d/DockerData/NetSentry
docker compose build
docker compose up -d
```

Normal start after images exist:

```bash
cd /mnt/d/DockerData/NetSentry
docker compose up -d
docker compose ps
curl -fsS http://127.0.0.1:8000/health
curl -fsS http://127.0.0.1:8000/api/stats
curl -fsS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/
docker exec netsentry-kali-static python3 -c \
  "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:9000/health', timeout=3).read().decode())"
```

Stop without deleting data:

```bash
docker compose down
```

## 3. Offline PCAP pipeline

The `pipeline` service is behind the `tools` profile, so it does not start with
the API/dashboard.

Check the container tools and mounts:

```bash
docker compose --profile tools run --rm --no-deps pipeline check
```

Analyze one capture (relative names resolve under `/pcaps`):

```bash
docker compose --profile tools run --rm --no-deps \
  pipeline analyze netmetria-focused-scenario.pcap
```

Analyze and immediately publish to the API dataset:

```bash
docker compose --profile tools run --rm --no-deps \
  pipeline analyze netmetria-focused-scenario.pcap --publish
```

A run produces:

```
data/analysis/runs/<UTC>-<name>/
  run_manifest.json
  zeek/            Zeek logs (conn, dns, http, ssl, ...)
  suricata/eve.json
  zeek_adapter/alerts.json
  suricata_adapter/alerts.json
  project_findings/findings.json
  unified/alerts.json
  unified/alerts.csv
```

`run_manifest.json` records the PCAP hash, tool versions, configuration and
rules hashes, input counts, output counts, artifact hashes, execution status,
and errors.

List runs and combined bundles:

```bash
docker compose --profile tools run --rm --no-deps pipeline list
```

Combine every completed run:

```bash
docker compose --profile tools run --rm --no-deps pipeline combine --all
```

Publish an existing run. Pass the **container** path (`/analysis/...`), not the
host path:

```bash
docker compose --profile tools run --rm --no-deps \
  pipeline publish /analysis/runs/<run-directory>
```

Publishing validates `alert_count`, backs up the previous dataset to
`data/runtime/backups/alerts-<UTC>.json`, and atomically replaces
`data/runtime/alerts.json`. The API reads the file per request, so no restart is
needed.

### Restore the original 155-alert demo dataset

```bash
cd /mnt/d/DockerData/NetSentry
cp -p data/runtime/backups/alerts-20261206T200552Z.json data/runtime/alerts.json
sha256sum data/runtime/alerts.json   # 00b207d41bb3a28b86e93df4b0497860e7ed8f9ea9accb02d40cf8e488080e6f
```

## 4. Kali static analysis (containerised)

`POST /api/malware/analyses/{analysis_id}/kali-static` is served by
`netsentry-kali-static`, a Kali rolling container built from
`kali-static/Dockerfile`. The API validates the relative path and SHA-256, then
calls the service over the internal Docker network.

```bash
# Start/check
docker compose up -d kali-static
docker inspect -f '{{.State.Health.Status}}' netsentry-kali-static

# Exercise the real API endpoint with the demo sample
curl -s -X POST \
  http://127.0.0.1:8000/api/malware/analyses/demo-benign-elf-20261203/kali-static \
  -H 'Content-Type: application/json' \
  -d '{"relative_path":"netsentry_benign_fixture.elf"}' \
  | python3 -c 'import json,sys; r=json.load(sys.stdin)["static_analysis"]["results"]["kali_wsl"]; print(r["status"], r["execution_policy"]["execution_backend"])'
```

Expected result: `partial docker-kali-static`. The status is `partial` because
the project intentionally has no bundled YARA rules, no ClamAV signature
database, and no `capa` installation. The tools that are present (`file`,
`strings`, `readelf`, `objdump`, `exiftool`, `ssdeep`, `binwalk`) run to
completion.

Tools and isolation:

- `file`, `binutils` (`strings`, `readelf`, `objdump`),
  `libimage-exiftool-perl`, `yara`, `ssdeep`, `clamav`, `binwalk`.
- `capa` is not installed; the API reports it as unavailable.
- No sample is executed, extracted, uploaded, or downloaded.
- Each tool has a 12-second timeout and a 24 KiB output cap.
- The SHA-256 is checked before and after inspection.
- The container runs as UID 10001, with a read-only root filesystem, a 64 MiB
  `nosuid` `/tmp`, all capabilities dropped, and `no-new-privileges`.
- It is attached only to the `analysis` network (`internal: true`) and has no
  published ports. Egress is blocked.

Configuration:

- API: `KALI_STATIC_ANALYSIS_ROOT=/data/samples`,
  `KALI_STATIC_SERVICE_URL=http://kali-static:9000`.
- Kali service: `KALI_STATIC_ANALYSIS_ROOT=/samples`.
- Samples are mounted read-only from `data/demo/samples`.

The legacy `wsl.exe -d kali-linux` code path remains only as a host-side
fallback when `KALI_STATIC_SERVICE_URL` is unset. It is not used by the Docker
stack, and `netsentry-api` has no `wsl.exe` binary.

To add operator YARA rules (optional):

```yaml
# compose.yaml, kali-static service
environment:
  KALI_YARA_RULES_DIR: /rules
volumes:
  - ./data/yara:/rules:ro
```

Only reviewed `.yar`/`.yara` files under 1 MiB total are accepted. Rules are not
bundled with the project.

## 5. Optional RITA + MongoDB path

This path is independent of the main compose file and the PCAP pipeline. The
core API, dashboard, pipeline, and Kali services do not need MongoDB. MongoDB
4.4 is end-of-life and unauthenticated on loopback: keep the port bound to
`127.0.0.1` and plan an upgrade.

MongoDB uses a named Docker volume (`netsentry-rita-mongo-data`) because
WiredTiger cannot run on a Windows bind mount. The volume lives inside the
Docker Desktop disk image on D: (`D:\DockerData\DockerDesktopWSL`).

Use the helper, which mounts the binary and config from D:

```bash
cd /mnt/d/DockerData/NetSentry
bash ops/rita.sh up
bash ops/rita.sh status
bash ops/rita.sh list
bash ops/rita.sh test-config
bash ops/rita.sh down
```

`ops/rita.sh` runs RITA as a non-root, read-only one-shot container on the
`netsentry-rita` network. The binary is `data/rita/bin/rita`, so no host-side
RITA installation is required.

Restore the preserved BSON dumps:

```bash
docker run --rm --network container:netsentry-mongo \
  -v /mnt/d/DockerData/NetSentry/data/rita/dumps/mongodb-27017:/dumps:ro \
  mongo:4.4 mongorestore --host 127.0.0.1:27017 --drop /dumps
```

Query the restored data:

```bash
docker exec netsentry-mongo mongo rita_netsupport --quiet --eval \
  'print("host="+db.host.countDocuments({})+" uconn="+db.uconn.countDocuments({}))'
```

Expected preserved counts: `host=56`, `uconn=55`, `useragent=6`,
`explodedDns=113`, `SNIconn=52`, `beaconSNI=1`.

Stop it without deleting the restored volume:

```bash
bash ops/rita.sh down
```

## 6. Backup and restore

Backups are unencrypted by default and contain `config/api.env`. The encryption
design, key protection, and verified dummy-data test plan are in
[`docs/backup_encryption.md`](docs/backup_encryption.md).

Create a timestamped backup (project files + Docker images):

```bash
cd /mnt/d/DockerData/NetSentry
bash ops/backup.sh
```

The backup directory contains:

- `project.tar.gz` – compose files, `RUNBOOK.md`, `FINAL_MIGRATION_REPORT.md`,
  app, pipeline, kali-static, config (including `config/api.env`, sensitive),
  rules, data (including the RITA binary, dumps, demo store, runtime alerts),
  dashboard, frontend source, ops
- `images.tar` (only when the images exist locally) – `netsentry-api`,
  `netsentry-pipeline`, `netsentry-kali-static`, `nginx:alpine`, `mongo:4.4`,
  `ubuntu:24.04`
- `SHA256SUMS` – covers the files that were actually created
- `README-BACKUP.txt`

Restore-test into a separate directory on D and start the restored stack on
alternate ports (`18000`/`18080`):

```bash
cd /mnt/d/DockerData/NetSentry
bash ops/restore-test.sh backups/netsentry-backup-<UTC>
```

The script verifies checksums, extracts to
`/mnt/d/DockerData/NetSentry-restore-test`, compares key file hashes, loads the
images, runs the restored pipeline on the sample capture, starts the restored
API/dashboard/Kali service on alternate ports, checks `/health`, `/api/stats`,
the dashboard, and the Kali endpoint, then stops the restored stack. It never
touches the live stack, but `docker load` re-tags the local `netsentry-*`
images, so run it only when that is acceptable. If the tags matter, run
`docker compose build` before restarting the live stack so it uses images built
from the current source rather than the restored ones. Set
`NETSENTRY_RESTORE_SMOKE=skip` to verify only the archive, `auto` (default) to
skip the live checks when runtime data is absent, or `full` to require them.

### WSL distro export (manual, before VHDX maintenance)

The full Ubuntu filesystem was exported to D: before compaction:

`D:\DockerData\NetSentry\backups\wsl\ubuntu-20261207T005828Z.tar.gz`

Verify it before relying on it:

```powershell
Get-FileHash 'D:\DockerData\NetSentry\backups\wsl\ubuntu-20261207T005828Z.tar.gz' -Algorithm SHA256
tar.exe -tzf 'D:\DockerData\NetSentry\backups\wsl\ubuntu-20261207T005828Z.tar.gz' > $null
```

The expected SHA-256 and size are in
`backups\wsl\ubuntu-export-SHA256.txt`. To restore, import it under a **new**
distro name into a separate directory; do not unregister or overwrite the
existing Ubuntu:

```powershell
wsl --import Ubuntu-restored D:\DockerData\wsl-restored `
  D:\DockerData\NetSentry\backups\wsl\ubuntu-20261207T005828Z.tar.gz --version 2
```

Removing such a restored distro requires `wsl --unregister Ubuntu-restored`; only
do that after confirming the name, and never run it against `Ubuntu`.

Compact Ubuntu only when it is stopped, using the supported command:

```powershell
wsl --shutdown
wsl --manage Ubuntu --compact
```

## 7. Independence from the retired project

All live bind mounts are under `D:\DockerData\NetSentry`. Verify:

```bash
cd /mnt/d/DockerData/NetSentry
docker inspect -f '{{range .Mounts}}{{.Source}} -> {{.Destination}}{{"\n"}}{{end}}' netsentry-api
grep -rnE '/home/<user>|soc-migration|network-traffic-project' . \
  --exclude-dir=.git --exclude-dir=.dart_tool --exclude-dir=__pycache__ \
  --exclude='*.pyc' --exclude='*.tar*'
```

The only expected matches are historical documentation or the optional legacy
`wsl.exe` fallback in `kali_static.py` (deployment path
`app/api/kali_static.py`). The Docker stack sets `KALI_STATIC_SERVICE_URL`, so
the fallback is not used.

## 8. Troubleshooting

- **Mongo restarts with `Operation not permitted` on `/data/db`** – the data
  directory is on a Windows bind mount. Use the named volume in
  `compose.rita.yaml`; do not bind-mount `/data/db` from `/mnt/d`.
- **RITA says `no reachable servers`** – check that MongoDB is 4.4 and healthy,
  and that the container config uses `mongodb://mongo:27017` on the
  `netsentry-rita` network. Run `bash ops/rita.sh up` first.
- **`kali_service_unavailable`** – check `docker compose ps` and
  `docker inspect -f '{{.State.Health.Status}}' netsentry-kali-static`. The API
  and Kali service must both be on the `analysis` network.
- **`kali_service_invalid_response`** – the service returned a malformed or
  oversized body; check `docker logs netsentry-kali-static`.
- **Kali endpoint returns `static_root_unconfigured`** – the API is missing
  `KALI_STATIC_ANALYSIS_ROOT`; it must be `/data/samples` in the container.
- **`pipeline publish` says `alerts payload not found`** – pass the container
  path `/analysis/runs/<dir>`, not `data/analysis/runs/<dir>`.
- **API still shows the old dataset** – publishing rewrites
  `data/runtime/alerts.json`; the container mounts it read-only but reads it per
  request. Verify the file hash first.
- **Port already in use** – the default stack binds only to `127.0.0.1`
  (`8000`, `8080`, `27017`). Stop the conflicting process or change the port
  mapping.

## 9. Host dependencies that remain

- Docker Desktop on Windows with the WSL integration used by the `Ubuntu`
  distribution (Docker Engine runs through WSL 2).
- The Docker Desktop disk image on D: (for named volumes and images).
- Windows/WSL filesystem access to `/mnt/d`.

Kali WSL is **not** required for the containerised Kali static-analysis
endpoint, and no host-side RITA binary is required. The legacy `wsl.exe`
fallback is optional and disabled in Docker.
