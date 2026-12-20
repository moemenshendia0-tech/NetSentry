# NetSentry

[![NetSentry CI](https://github.com/moemenshendia0-tech/NetSentry/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/moemenshendia0-tech/NetSentry/actions/workflows/ci.yml)

**Full title:** Network Threat Detection & Malware Intelligence Platform

**Subtitle:** C2 Communication Analysis, Data Exfiltration Investigation & Malware Intelligence

NetSentry is a defensive cybersecurity threat detection, investigation, and malware intelligence platform for authorized, offline network-traffic review and local file-analysis workflows. It processes historical packet captures with Zeek and Suricata, preserves the provenance of candidate findings, and provides local API and dashboard tools for analyst review. Its separate Malware Intelligence workflow supports bounded static file analysis and optional hash-metadata lookups.

The project helps organize evidence for investigation. Alerts, indicators, and provider results are leads to assess—not proof of compromise, command-and-control (C2), data exfiltration, or malware execution.

## Final delivery documents

- [Final technical report](reports/FINAL_TECHNICAL_REPORT_2026-12-03.md) — implementation, live verification, Kali/static-analysis results, tests, and limitations.
- [Professor demonstration guide](docs/FINAL_DEMO_GUIDE.md) — the short, six-step walkthrough.
- [155-alert restore and verification record](reports/RESTORE_155_2026-12-02.md) — runtime restore, provenance, and checks.
- [Docker runbook](RUNBOOK.md) — deployment, health checks, backup/restore, and optional RITA.
- [Start the verified local demo](#start-the-verified-local-demo) — one-command launcher.
- [LinkedIn post and demo video](https://www.linkedin.com/posts/moemen-shendia_depi-cybersecurity-soc-ugcPost-7540450064960241664-g0mD/) — project announcement.

## Project Overview

Network investigations involve multiple tools and output formats. Analysts need to review observations from different sources while preserving where each record came from and what evidence supports it. Malware-file metadata and network telemetry may also be available through separate workflows; a relationship between them must not be assumed without supporting evidence.

NetSentry addresses this by providing an offline network-analysis pipeline, a local FastAPI service, a Flutter dashboard, and a distinct local Malware Intelligence workflow. The network pipeline processes one authorized PCAP per run. It runs Zeek and Suricata independently, adapts supported outputs, optionally derives project-specific findings, and writes a local alert bundle and run manifest.

The project is intended for defensive triage and academic demonstration. It does not replace packet-analysis expertise, endpoint telemetry, incident-response procedures, or independent validation.

## Problem Statement

Combining network observations into a usable investigation view can obscure their sources, limitations, and evidentiary context. A signature match or heuristic finding may be suspicious, but can also be benign or incomplete. Likewise, a static file indicator or threat-intelligence lookup does not by itself establish that a file ran or affected a host.

NetSentry aims to make these distinctions visible by retaining source provenance, separating network and file-analysis workflows, and documenting where evidence is missing. Its outputs support analyst review; they do not establish causality or provide an automated incident verdict.

## Objectives

- Provide a repeatable, offline workflow for processing one authorized PCAP with Zeek and Suricata.
- Preserve source records and evidence references in generated candidate findings.
- Make configured alert data available through a local API and dashboard.
- Support bounded, non-executing PE/ELF metadata and printable-string analysis.
- Keep static candidates, telemetry associations, provider metadata, and network alerts distinguishable.
- Document technical boundaries and validation gaps without presenting assumptions as confirmed facts.

## Dataset

### Current dataset: 274 alerts (2026-12-17)

The current NetSentry dataset contains **274 alerts across 5 captures**:
199 Suricata, 39 Zeek, and 36 ProjectDetector. Severity counts are High 22,
Medium 105, and Low 147. Its SHA-256 is
`48a9740bcfe6fada2bc450a8e4914be3521939a94aa3cc9ab485324c5f03601a`. The row,
source, severity, and per-capture counts were rechecked against that file on
2026-12-20. The data file is operator-generated and is not included in Git.

| Capture | Alerts |
|---|---:|
| `cap-baseline-a38267943a7bf3b0e` | 136 |
| `cap-0ea6b597732a9ce6` | 84 |
| `cap-84e66539101bcf14` | 31 |
| `cap-287d6dee90cfef71` | 22 |
| `cap-cf31ec09cf2ece5d` | 1 |

Field-level provenance gaps (for example missing `uid` and `related_*` links)
are listed in
[`reports/MISSING_INFORMATION_INVESTIGATION.md`](reports/MISSING_INFORMATION_INVESTIGATION.md).
Before presenting counts, confirm them from the running API (`/api/stats`).

### Historical datasets

These earlier outputs are kept as verification records.

- **129 alerts** (baseline): 127 Suricata and 2 Zeek. SHA-256
  `926cdfa54109e3c6e3e6f1858690f77aff1630cc4d9b197806e85dd74a096187`.
- **155 alerts** (multi-capture, 2026-11-29): 149 Suricata and 6 Zeek, with
  129 baseline rows and 26 rows from a second capture. SHA-256
  `00b207d41bb3a28b86e93df4b0497860e7ed8f9ea9accb02d40cf8e488080e6f`. The
  one-command demo launcher (`scripts/start_demo.sh`) still checks this hash.

The 155-row output hash and row count were reverified, and its baseline subset
matches the 129-alert dataset. Its historical combine manifest has only one
input-hash entry because both source files were named `alerts.json`, and the
26-row source bundle was not found, so that output's source provenance is
incomplete. The combiner now keys input hashes by validated `capture_id`; this
does not repair the old manifest.

## Key Features

### Implemented

- Offline Zeek and Suricata processing of one PCAP per pipeline run.
- JSON/CSV adapters and a merged candidate-alert bundle with source provenance and a run manifest.
- Optional project findings derived from supported Zeek logs and an operator-supplied local IOC JSON document. The pipeline does not perform an external IOC lookup.
- FastAPI endpoints for health, alerts, alert statistics, capture inventory, alert-derived network analysis, and Malware Intelligence records.
- Evidence-backed triage per alert (`GET /api/alerts/{alert_id}/triage`): a deterministic, read-only note listing observed facts from the source row, missing context, recommended review steps, and limitations. No model is called and no verdict is assigned.
- Optional AI Investigation per alert (`POST /api/alerts/{alert_id}/explain`): a structured explanation generated by a **local** Ollama model (default `qwen2.5:1.5b-instruct`). Only selected alert fields are sent to the model; the backend rejects answers that swap source and destination, separates observed facts that cite indicators not present in the alert, and marks every MITRE ATT&CK mapping as unverified. The output is labelled `ai_generated` and is a lead for review, not a verdict.
- Flutter dashboard for capture selection, capture-scoped statistics and network analysis, alert search and filters, sorting, pagination, alert details, and CSV export.
- Local static-analysis CLI for bounded PE/ELF metadata and printable strings, with schema-validated JSON case storage.
- Optional MalwareBazaar hash-metadata lookup. The integration does not upload or download sample files.
- An optional Kali static-inspection API action backed by a containerised service (with a local WSL fallback) and a fixed tool allowlist and input/output limits. It was verified locally on 2026-12-03 with a synthetic benign ELF; availability remains environment-dependent and is not a sandbox.

### Not implemented or not available as an integrated capability

- Live packet monitoring, automatic PCAP ingestion, or a web-based PCAP/file-upload workflow.
- Starting an offline pipeline run from the browser; PCAP processing is an operator-run local workflow.
- Cross-sensor deduplication, causal correlation, or endpoint/process attribution.
- Dynamic malware execution, a malware sandbox, automated remediation, or an automated malware verdict.
- Automatic SSH connectivity to the separate Kali VM or Kali workspace.

## System Architecture

The network pipeline processes the same local PCAP independently with Zeek and Suricata. Adapters convert supported Zeek logs and Suricata EVE records into candidate records. Optional project rules can use Zeek logs and a local IOC document. The merge retains source records and provenance; it does not deduplicate similar cross-sensor records or infer that they describe one causal event.

```mermaid
flowchart LR
  pcap["Authorized local PCAP"] --> zeek["Zeek"]
  pcap --> suricata["Suricata"]
  zeek --> logs["Zeek logs"]
  logs --> zeekAdapter["Zeek adapter"]
  logs --> projectRules["Optional project findings"]
  iocs["Optional local IOC JSON"] --> projectRules
  suricata --> eve["Suricata EVE"]
  eve --> suricataAdapter["Suricata adapter"]
  zeekAdapter --> merge["Provenance-preserving merge"]
  projectRules --> merge
  suricataAdapter --> merge
  merge --> bundle["Local JSON / CSV / run manifest"]
  bundle --> api["FastAPI"]
  api --> dashboard["Flutter dashboard"]
  api -. "optional, per-alert" .-> ollama["Local Ollama model (AI Investigation)"]
  logs -. "separate offline workflow" .-> rita["RITA"]
```

RITA is a separate offline analysis path over Zeek logs; it is not invoked by the unified pipeline or served by the API/dashboard. Separately, the Malware Intelligence workflow stores local file-analysis cases and related records as JSON. MalwareBazaar is an optional hash-metadata provider. AI Investigation is an optional on-demand call from the API to a local Ollama server for one alert at a time; it is not part of the pipeline and does not change the dataset. The optional Kali action normally invokes tools in the containerised `kali-static` service, with a local WSL fallback; it is not a connection to the separate Kali workspace.

## Detection and Analysis Workflow

1. Select an authorized historical PCAP and record its identity and hash.
2. Run the offline pipeline with the available Zeek and Suricata binaries, configuration, and rules.
3. Review the run manifest, tool versions, input hashes, source counts, errors, and generated candidate alerts.
4. Configure the local API to read the generated `unified/alerts.json`.
5. Review the records in the dashboard and compare candidate findings with the original tool evidence.
6. Document observations, interpretation, and missing evidence separately.

The output is a derived analysis artifact. A completed run does not prove that alerts are correct, complete, malicious, or independently validated. A zero-alert run does not establish that the traffic is benign.

## Malware Intelligence

The local CLI, `scripts/analyze_local_malware_file.py`, reads an explicitly selected file as data, computes its hash and size, performs bounded metadata and printable-string parsing, validates a case record, and writes to an operator-selected JSON store. The parser rejects files larger than 64 MiB, does not execute or extract the input, and is limited to supported PE/ELF metadata and bounded strings. It is not a malware verdict.

The API and Flutter view support local cases, events, findings, and sample-hash associations. Telemetry may be supplied through the API by a separate producer; the Flutter client does not submit telemetry events. Static strings are unverified candidates unless corroborated, and heuristic associations do not establish attribution or causality.

Keep these capabilities distinct:

- **Local static analysis:** bounded metadata and string inspection of a local file; no execution, extraction, or sample upload.
- **MalwareBazaar:** optional hash-based provider metadata only; no sample upload or download. A provider result is not a verdict.
- **Kali static inspection:** an optional API action using an allowlisted tool set in the containerised `kali-static` service, with a local `wsl.exe -d kali-linux` fallback. It is environment-dependent and not a sandbox. The separate Kali VM/workspace and its connectivity have not been verified. YARA runs only if `KALI_YARA_RULES_DIR` points to reviewed rules; none are bundled.

The repository does not include the sample or raw evidence described in the static-analysis report. That report records that the sample was not executed and that no suitable local YARA ruleset was identified, so a YARA scan was not run at collection time. YARA scanning is available only when an operator configures a reviewed local rule directory with `KALI_YARA_RULES_DIR`; no rules are bundled. The historical evidence remains a source-side record; a fresh local Kali static-inspection check against a new synthetic fixture was performed on 2026-12-03, as recorded in the [Final Technical Report](reports/FINAL_TECHNICAL_REPORT_2026-12-03.md).

## Technology Stack

- **Network analysis:** Zeek, Suricata, and Python adapters and project-rule scripts.
- **API:** FastAPI, Pydantic, Uvicorn, and local JSON-based data stores.
- **Dashboard:** Flutter and Dart, including the `http` and `material_ui` packages.
- **AI Investigation (optional):** local Ollama server with `qwen2.5:1.5b-instruct`, called from the API through the Python standard library (no extra dependency).
- **Static file analysis:** project Python parser; optional containerised Kali utilities (with a local WSL fallback) as listed in the implementation.
- **Testing:** pytest for Python and Flutter's test framework for Dart/Flutter.
- **Supporting investigations:** TShark and RITA are used in separate documented workflows, not as components of the unified pipeline.

## Project Structure

```text
api/                 FastAPI routes, local analysis, telemetry, and helpers
config/suricata/     Suricata configuration used by the containerised pipeline
docs/                Architecture, workflows, API, demo, and analysis guidance
frontend/            Flutter Web application and tests
kali-static/         Containerised Kali static-inspection service
ops/                 Docker backup, restore-test, and optional RITA helpers
pipeline/            Offline pipeline container image and entrypoint
reports/             Coverage matrix, incident reports, audit, and evidence reports
rules/               Local Suricata rules mount (bundle not committed)
schemas/             JSON schemas for supported analysis records
scripts/             Offline pipeline, adapters, project rules, and local CLI
tests/               Python API, parser, adapter, and pipeline tests
compose.yaml         Default API, dashboard, pipeline, and Kali services
compose.rita.yaml    Optional RITA + MongoDB stack
```

Raw PCAPs, Zeek/Suricata logs, samples, private analysis stores, credentials, and runtime outputs are local evidence, not source deliverables. Review files individually before publication; do not assume every workspace artifact is safe to publish.

## Installation and Setup

### Prerequisites

- Python 3.12 or later (tested on 3.12 and 3.14; the Docker API image uses 3.12).
- Zeek and Suricata on `PATH` for a full pipeline run.
- A usable Suricata configuration and rules file. The pipeline defaults are `/etc/suricata/suricata.yaml` and `/var/lib/suricata/rules/suricata.rules`; CLI arguments can override them.
- Python dependencies from `requirements-dev.lock.txt` for API and test use. `requirements-dev.txt` declares the inputs; regenerate the lock after a reviewed change.
- Flutter and a compatible Dart SDK for the dashboard. The repository's `frontend/pubspec.yaml` specifies Dart `^3.14.0`.

### Python environment

Run these commands from the repository root:

```bash
python3 -m venv .venv
```

```bash
source .venv/bin/activate
```

```bash
python -m pip install -r requirements-dev.lock.txt
```

### Flutter dependencies and checks

Run these commands from the `frontend/` directory:

```bash
flutter pub get
```

```bash
flutter analyze
```

```bash
flutter test
dart format --output=none --set-exit-if-changed lib test
```

Use a Flutter SDK supported by the environment. A Windows-mounted SDK launcher may not work from Bash because of its support scripts; do not edit SDK files as a workaround.

### Configuration

| Setting | Purpose |
|---|---|
| `UNIFIED_ALERTS_PATH` | API input JSON. If unset, the API uses `unified/alerts.json` relative to its working directory. |
| `MALWARE_ANALYSIS_STORE_PATH` | Local JSON case store used by Malware Intelligence routes. Keep it outside Git. |
| `MALWAREBAZAAR_AUTH_KEY` | Optional backend-only credential for MalwareBazaar hash metadata. |
| `MALWAREBAZAAR_ENV_FILE` | Optional protected file containing the provider key; otherwise the backend checks ignored `config/api.env`. |
| `KALI_STATIC_ANALYSIS_ROOT` | Optional root for the static-inspection action; requests provide a relative path. |
| `KALI_STATIC_WORKDIR` | Optional working directory for the WSL fallback tool invocation. |
| `KALI_STATIC_SERVICE_URL` | Internal URL of the containerised Kali service (for example `http://kali-static:9000`). |
| `KALI_SERVICE_PORT` | Port the containerised Kali service listens on (default `9000`). |
| `OLLAMA_BASE_URL` | Local Ollama server used by AI Investigation (default `http://127.0.0.1:11434`). Read once when the API starts. The model (`qwen2.5:1.5b-instruct`) and the 120-second timeout are fixed in `api/ai_explainer.py`. |

The pipeline also accepts `--zeek-bin`, `--suricata-bin`, `--suricata-config`, `--suricata-rules`, and optional `--iocs` arguments. The IOC input is local JSON; it is not downloaded or queried over a network.

The Kali API action uses the containerised `kali-static` service by default. Set
`KALI_STATIC_SERVICE_URL` to that service's internal URL. If the variable is
unset, the backend falls back to a local `wsl.exe -d kali-linux` invocation; the
fallback is environment-dependent and does not imply SSH connectivity to a
separate Kali workspace. The response keeps the `kali_wsl` key for Flutter
compatibility even when the container backend produced the result.

### Docker deployment

The verified local deployment runs the API, dashboard, pipeline, and Kali
static-inspection service with Docker Compose. It is separate from the Git
checkout: runtime data, builds, and credentials stay outside version control.

Prerequisites: Docker Engine or Docker Desktop with Compose v2, plus ports
`8000` and `8080` free on loopback. Prepare the local runtime paths that
`compose.yaml` mounts; they are local evidence or build output and are not
committed:

| Path | How to populate it |
|---|---|
| `data/runtime/alerts.json` | Run the offline pipeline and publish, or restore a verified backup (see [`RUNBOOK.md`](RUNBOOK.md)). |
| `data/demo/` | Malware Intelligence store and harmless samples (see `RUNBOOK.md`). |
| `data/pcaps/`, `data/analysis/` | Pipeline input captures and run output directories. |
| `config/suricata/` | Shipped in this repository. |
| `rules/suricata.rules` | Suricata rule bundle; not committed. Place an authorized bundle there or change the volume in `compose.yaml`. |
| `dashboard-web/` | Flutter Web release: `cd frontend && flutter build web --release --dart-define=API_BASE_URL=http://127.0.0.1:8000 && cp -a build/web ../dashboard-web`. |

An empty mount directory does not stop the stack from starting, but the API
reports degraded health and the dashboard has no page to serve.

To run an isolated release candidate next to an existing deployment, add
`compose.rc.yaml`, which uses `:rc` image tags, `-rc` container names, ports
`18100`/`18081`, and separate networks:

```bash
docker compose -p netsentry-rc -f compose.yaml -f compose.rc.yaml up -d
```

Base-image pinning and apt reproducibility are documented in
[`docs/docker-reproducibility.md`](docs/docker-reproducibility.md).

Create the ignored environment file and add only the optional provider key:

```bash
cp config/api.env.example config/api.env
chmod 600 config/api.env
stat -c '%a %n' config/api.env
```

On a Windows drive mounted through DrvFs, `chmod` may leave the reported mode
at `777` unless metadata is enabled. In that case the file is protected by the
Windows ACLs, not the POSIX mode: keep it out of shared folders, never commit
it, and keep backups private. On a native Linux filesystem, confirm the mode is
`600`.

Build and start the default stack:

```bash
docker compose build
docker compose up -d
docker compose ps
```

Verify the API and dashboard:

```bash
curl -fsS http://127.0.0.1:8000/health
curl -fsS http://127.0.0.1:8000/api/stats
curl -fsS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/
```

The API is published only on `127.0.0.1:8000`; the dashboard is published only
on `127.0.0.1:8080`. The `kali-static` service has no published ports, runs on
the internal `analysis` network, uses a read-only root filesystem, drops all
capabilities, and sets `no-new-privileges`. Do not broaden those settings
without a separate security review.

The API container runs as UID 10001. On DrvFs mounts this is transparent; on a
Linux host make the analysis-store directory writable by that UID (for example
`chown -R 10001:10001 data/demo`) or the API cannot persist case data.

Follow API logs with `docker compose logs -f api`. Stop the stack with
`docker compose down`. Do not add `-v`; it would remove named volumes. The
`pipeline` service is behind the `tools` profile:

```bash
docker compose --profile tools run --rm --no-deps pipeline help
```

The optional RITA + MongoDB stack is separate and is not started by default:

```bash
bash ops/rita.sh up
bash ops/rita.sh status
bash ops/rita.sh down
```

Back up project files and images with `bash ops/backup.sh`, run from the
deployment root or with `NETSENTRY_ROOT` pointing at it. Verify and restore a
backup into a separate directory with
`bash ops/restore-test.sh backups/netsentry-backup-<UTC>`; the restore test uses
alternate ports and does not replace the running stack. See
[`RUNBOOK.md`](RUNBOOK.md) for the full operations detail.

The source includes `GET /api/alerts/{alert_id}/triage`, an additive
evidence-backed triage view. A deployment built before that commit does not
serve it until the API image is rebuilt; check the running service rather than
assuming it is live:

```bash
curl -fsS http://127.0.0.1:8000/api/alerts/alert-000001/triage
```

## Usage

### Run an offline PCAP analysis

Use only a capture authorized for analysis. Keep the input and generated evidence outside public Git. Check the available pipeline arguments:

```bash
python scripts/run_offline_unified_pipeline.py --help
```

Run one analysis with an output directory that is absent or empty:

```bash
python scripts/run_offline_unified_pipeline.py \
  --pcap /path/to/authorized-capture.pcap \
  --out /path/to/new-local-run
```

If `--out` is omitted, the script creates a unique output directory under the system temporary directory. A successful run writes Zeek and Suricata outputs, adapter results, project findings, `unified/alerts.json`, `unified/alerts.csv`, and `run_manifest.json`.

### Combine existing capture outputs

The combiner accepts existing unified alert JSON files that contain capture
metadata. Supply each capture output separately and choose a new or empty
destination directory:

```bash
python scripts/combine_capture_alerts.py \
  --input /path/to/capture-one/unified/alerts.json \
  --input /path/to/capture-two/unified/alerts.json \
  --out /path/to/new-combined-output
```

The combiner preserves capture IDs and alert provenance, writes JSON, CSV,
and `combine_manifest.json`, and records input hashes by `capture_id` plus
the output JSON hash. It concatenates records; it does not deduplicate
cross-capture or cross-sensor alerts or establish causality. Keep all outputs
outside the repository and verify the manifest before using the combined
dataset.

### Start the verified local demo

The Docker Compose stack described above is the verified deployment. The
launcher below remains an alternative for a clean checkout that runs the API
and dashboard directly without containers.

For the local demonstration, use the launcher from a fresh terminal:

```bash
./scripts/start_demo.sh
```

It verifies the historical 155-alert dataset hash, refuses to replace unrelated
listeners, warms the optional Kali backend, starts the API on
`127.0.0.1:8131`, serves the verified Flutter release on `127.0.0.1:8132`,
and records logs/PIDs under `~/soc-dashboard-run/`. Stop only those services
with `./scripts/stop_demo.sh`.

The launcher defaults to the verified local release paths and a demonstration
Malware Intelligence store containing one clearly labelled synthetic ELF
case. Override paths with the environment variables listed in
[Configuration](#configuration); full details are in the
[Final Technical Report](reports/FINAL_TECHNICAL_REPORT_2026-12-03.md).

The manual commands below remain supported for a clean checkout or a different
dataset.

### Start the API

The host-process commands in this section use the same loopback ports as the
Docker stack. Stop the containers first, or choose different ports, and never
stop a service you did not start.

From the repository root, point the API at the run output and a private case store:

```bash
export UNIFIED_ALERTS_PATH="/path/to/new-local-run/unified/alerts.json"
```

```bash
export MALWARE_ANALYSIS_STORE_PATH="/path/to/private-store/analyses.json"
```

```bash
python -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```

Check the current service and dataset before presenting results:

```bash
curl -fsS http://127.0.0.1:8000/health
```

```bash
curl -fsS http://127.0.0.1:8000/api/stats
```

These are usage instructions, not claims that a service or dataset is currently running.

### Start the dashboard

In another terminal:

```bash
cd frontend
```

```bash
flutter run -d web-server --web-hostname 127.0.0.1 --web-port 8080 \
  --dart-define=API_BASE_URL=http://127.0.0.1:8000
```

The dashboard uses the capture inventory and capture-scoped alert, statistics,
detail, and network-analysis routes when capture metadata is available. Legacy
single-dataset inputs remain supported and do not show a capture selector.

### Run local static file analysis

Use only a file you are authorized to handle. Keep the JSON store private and outside the repository:

```bash
python scripts/analyze_local_malware_file.py \
  --file /path/to/authorized-file \
  --analysis-id case-001 \
  --store /path/to/private-store/analyses.json \
  --classification observed_fact
```

The CLI reads the file without executing or extracting it. Use `synthetic_fixture` only for harmless generated test fixtures.

## Demo

Use the short [Professor Demonstration Guide](docs/FINAL_DEMO_GUIDE.md) for the
local walkthrough and the
[Final Technical Report](reports/FINAL_TECHNICAL_REPORT_2026-12-03.md) for the
underlying checks. Before presenting, confirm the API's configured dataset and
show values returned by the running service rather than reusing counts from
historical reports. The one-command launcher is described in
[Start the verified local demo](#start-the-verified-local-demo).

The dashboard walkthrough can demonstrate capture selection when multiple
captures are present, alert filtering, sorting, pagination, details,
network-analysis summaries, evidence-backed triage, and CSV export. AI Investigation can be shown when a local Ollama server is running; present its output as an AI-generated lead. If Malware Intelligence is shown,
use cases actually present in the configured local store and label static
results as descriptive evidence. Present provider metadata only if the current
request succeeds. Demonstrate the optional Kali static-inspection action only
after checking its configured root, file hash, backend service or distribution,
and tools; do not imply that it connects to the separate Kali workspace or that
it is an isolated sandbox.

**Demo video and project announcement:** [NetSentry on LinkedIn](https://www.linkedin.com/posts/moemen-shendia_depi-cybersecurity-soc-ugcPost-7540450064960241664-g0mD/) — graduation project for the Digital Egypt Pioneers Initiative (DEPI), Cyber Security Incident Response Analyst track.

The repository does not contain the Kali sample or its raw analysis evidence.
The static-analysis walkthrough therefore depends on evidence retained outside
this repository. For the live demo, the launcher configures a separate
demonstration store containing one clearly labelled synthetic ELF case in the
launcher's `NETSENTRY_DEMO_DATA` directory; that data is outside Git. The
[technical report](reports/FINAL_TECHNICAL_REPORT_2026-12-03.md) records the
exact local path, the fresh Kali static-inspection verification, and the
historical evidence limits.

## Documentation

- [Architecture](docs/architecture.md)
- [Project workflow](docs/project_workflow.md)
- [Backend API reference](docs/backend_api.md)
- [Final demo guide](docs/FINAL_DEMO_GUIDE.md)
- [Final technical report](reports/FINAL_TECHNICAL_REPORT_2026-12-03.md)
- [155-alert restore verification](reports/RESTORE_155_2026-12-02.md)
- [2026-12-02 Dashboard/pipeline integration verification](reports/DASHBOARD_PIPELINE_INTEGRATION_2026-12-02.md)
- [Network evidence inventory](docs/evidence_inventory.md)
- [Static-analysis integration notes](docs/malware_analysis_integration.md)
- [Static-analysis runbook](docs/static_analysis_runbook.md)
- [Static-analysis demo walkthrough](docs/static_analysis_demo_walkthrough.md)
- [Static-analysis report](reports/static_analysis/final_static_analysis_report.md)
- [Static-analysis evidence inventory](reports/static_analysis/evidence_inventory.md)
- [Detection Coverage Matrix](reports/detection_coverage_matrix.md)
- [Runner download incident report](reports/incident_runner_ilove.md)
- [Web investigation incident report](reports/incident_webinvestigation.md)
- [Netmetria incident report](reports/incident_netmetria.md)
- [Integration and release report](reports/autonomous_integration_release_report.md)
- [Kali static integration/access report](reports/KALI_STATIC_INTEGRATION_REPORT.md)

The static-analysis report and inventory describe a synthetic ELF and evidence retained in the separate Kali workspace. Their file and hash details are documented records; the sample and raw evidence are not in Git.

## Security Considerations

- Analyze only data and files you are authorized to handle.
- The API has no authentication. Bind it to loopback (`127.0.0.1`) and do not expose it to a LAN or public network. CORS is not an access-control mechanism.
- Keep private stores, provider credentials, PCAPs, raw logs, samples, and generated results outside the repository.
- Never execute suspicious files. The project's static parsers and optional inspection path do not provide a sandbox.
- The containerised Kali service is a bounded static-inspection worker, not an isolated malware-detonation sandbox. The legacy Kali WSL fallback has network access; do not treat either backend as proof of safe sample handling.
- The Kali-static endpoint constrains paths and checks input size/hash. Do not broaden its tool allowlist or accept arbitrary paths/commands without a separate security review.
- AI Investigation sends selected alert fields (IPs, ports, rule, timestamps, host/URL) to the server at `OLLAMA_BASE_URL`. Keep it pointed at a local Ollama instance; do not point it at a remote or third-party service.
- Treat alerts, static indicators, heuristic associations, provider results, and AI-generated explanations as evidence to assess—not as confirmed compromise or attribution.

## Limitations and Future Work

### Current limitations

- Processing is offline and PCAP-oriented; the pipeline handles one capture per run and does not provide live monitoring or automatic ingestion.
- The merge preserves source records but does not deduplicate cross-sensor alerts or establish causal correlation.
- The historical 155-alert output has incomplete source-file hash provenance, as described above.
- Project rules are heuristics and require validation against representative benign and suspicious data.
- The local static parser is limited in scope and is not a comprehensive malware-analysis engine.
- There is no dynamic analysis, sandbox execution, automated response, or automated malware verdict.
- The containerised Kali static-inspection service was validated locally on 2026-12-03 with a synthetic benign ELF; `capa`, YARA rules, and refreshed ClamAV signatures remain unavailable by design. The optional `kali-linux` WSL fallback is environment-dependent and has not been validated against the separate Kali workspace or over SSH.
- The unauthenticated API is suitable only for controlled local use.
- AI Investigation uses a small local model (`qwen2.5:1.5b-instruct`). It was verified live on 2026-12-20, but the model sometimes labels internal and external IP addresses incorrectly even though the prompt forbids that judgement. Read its output against the alert fields. Only one explanation runs at a time (a second request returns `429 ai_busy`), and a slow model can take up to the 120-second timeout.
- In Docker, AI Investigation needs `OLLAMA_BASE_URL=http://host.docker.internal:11434` in `config/api.env` (included in `config/api.env.example`); `compose.yaml` maps `host.docker.internal` to the Docker host. Without that line the API uses the container's own `127.0.0.1:11434` and the route returns `503 ai_provider_unavailable`. On Docker Desktop this reaches an Ollama listening on the host's localhost, including an Ollama started inside WSL on `127.0.0.1:11434` (verified on 2026-12-20). On Linux Docker Engine, Ollama must also listen on the Docker bridge address (for example `OLLAMA_HOST=172.17.0.1:11434`); do not bind it to `0.0.0.0`, which exposes the model to the network.

### Potential future work

Possible improvements include stronger evaluation against representative
benign and suspicious datasets, authenticated deployment controls, richer
evidence-linked analysis, and integration with a properly isolated analysis
environment. These are potential future directions, not current capabilities.
