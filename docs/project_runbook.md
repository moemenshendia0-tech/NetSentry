# Project Runbook

## Scope and safety

The application supports offline analysis of authorized PCAPs. It is a historical evidence workflow, not live monitoring. Preserve original captures; record their SHA-256 and source/licensing context. Never execute a transferred file or infer compromise/C2/exfiltration from a single tool alert.

Do not download malware or datasets as part of this workflow. Do not use the beacon lab utilities as part of routine release testing. Keep inputs, raw logs, generated alert datasets, local databases, caches, and build output outside Git and outside the source tree.

## Prerequisites

- Python 3.12 or newer (tested on 3.12 and 3.14); API and test dependencies pinned by `requirements-dev.lock.txt`. The Docker API image installs `requirements-api.lock.txt` with `--no-deps`.
- Zeek and Suricata installed separately. Provide their executable paths.
- An authorized Suricata configuration and rules file; verify `file-store` is explicitly disabled before running.
- Flutter 3.50.1 / Dart 3.14.0 or a compatible SDK for the Web UI.
- Optional: TShark and capinfos for independent capture inspection. They are not required by the pipeline.

The verified environment recorded Python 3.14.4, Zeek 8.0.10, Suricata 8.0.3, and TShark/capinfos 4.6.4. These are the tested environment versions, not a promise that every other version is compatible.

## Python setup and tests

From the repository root:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.lock.txt
python -m pytest -q
```

## Containerised deployment (verified)

The verified local deployment uses Docker Compose rather than a host Python
process. It runs the API as `netsentry-api` on `127.0.0.1:8000` and the Flutter
Web build as `netsentry-dashboard` on `127.0.0.1:8080`. The `kali-static`
service is reachable only on the internal `analysis` network; it publishes no
ports and runs with a read-only root filesystem, dropped capabilities, and
`no-new-privileges`. The `pipeline` service is behind the `tools` profile.

Prepare the ignored environment file and the local runtime paths that
`compose.yaml` mounts (`data/runtime`, `data/demo`, `data/pcaps`,
`data/analysis`, `rules/`, `dashboard-web/`). These are local evidence and build
output, not source:

```bash
cp config/api.env.example config/api.env
chmod 600 config/api.env
docker compose build
docker compose up -d
docker compose ps
```

Verify the running stack before presenting it:

```bash
curl -fsS http://127.0.0.1:8000/health
curl -fsS http://127.0.0.1:8000/api/stats
curl -fsS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/
docker compose logs -f api
```

Stop with `docker compose down`. Do not add `-v`; it removes named volumes.
Run the offline pipeline through the tools profile, for example:

```bash
docker compose --profile tools run --rm --no-deps pipeline help
```

Back up project files and images with `bash ops/backup.sh`, run from the
deployment root or with `NETSENTRY_ROOT` pointing at it. Verify a backup and
restore it into a separate directory on alternate ports with
`bash ops/restore-test.sh backups/netsentry-backup-<UTC>`; the restore test does
not replace the running stack. The optional RITA + MongoDB stack is separate:
`bash ops/rita.sh up`, `bash ops/rita.sh status`, and `bash ops/rita.sh down`.
See [`RUNBOOK.md`](../RUNBOOK.md) for full operational detail.

The source implements `GET /api/alerts/{alert_id}/triage`, but a deployment
built before that commit does not serve it until the API image is rebuilt.
Check `curl -fsS http://127.0.0.1:8000/api/alerts/alert-000001/triage` and do
not describe the route as live unless it returns `200`.

## Run the offline detection pipeline

First verify the input capture and choose a new, empty output directory outside the repository. Replace every example path below with paths from your own installation; do not assume a particular Linux/Windows mount or tool configuration:

```bash
sha256sum /path/to/authorized-capture.pcap
capinfos /path/to/authorized-capture.pcap
python scripts/run_offline_unified_pipeline.py \
  --pcap /path/to/authorized-capture.pcap \
  --out /path/to/new-output \
  --zeek-bin /path/to/zeek \
  --suricata-bin /path/to/suricata \
  --suricata-config /path/to/suricata.yaml \
  --suricata-rules /path/to/suricata.rules \
  --command-timeout-seconds 900
```

The runner refuses an unsafe/non-empty target, runs Zeek and Suricata offline, then invokes the existing adapters and merger. It does not install tools or rules. Keep Suricata file-store disabled; do not ask Suricata to extract transferred files. The output contains raw tool logs, adapter outputs, unified alerts, and a run manifest; treat the full directory as local evidence.

To build the normalized PCAP intelligence record instead, use `scripts/build_pcap_intelligence_dataset.py --help` and the workflow in `docs/phase2_pcap_workflow.md`. The builder reuses the pipeline and MalwareBazaar enrichment is explicit opt-in; do not enable it without authorization and a protected key.

## Start the API

Use the `unified/alerts.json` from the run you intend to inspect. The API reads the configured alert file and local analysis JSON store; it does not repair or mutate the alert source. Store files outside the source checkout.

```bash
python3 scripts/run_offline_unified_pipeline.py \
  --pcap pcaps/baseline.pcap \
  --out analysis/baseline-unified-run \
  --zeek-bin /opt/zeek/bin/zeek \
  --suricata-bin suricata \
  --suricata-config /etc/suricata/suricata.yaml \
  --suricata-rules /var/lib/suricata/rules/suricata.rules
```

The runner requires Zeek, Suricata, a readable PCAP, and readable Suricata configuration and rules files. It records the PCAP SHA-256 and size, tool and Python versions, hashes of the Suricata configuration and rules, UTC start/finish times, exact engine arguments, Zeek input counts, Suricata EVE validation counts, alert counts, and unified artifact paths in run_manifest.json. It stops on missing prerequisites or any failed command and does not install dependencies.

Expected output structure (root path is printed by the runner):

```text
<run>/
  run_manifest.json
  zeek/                    # Raw Zeek logs from this PCAP
  suricata/                # Raw Suricata eve.json and logs
  zeek_adapter/alerts.json
  zeek_adapter/alerts.csv
  project_findings/findings.json
  suricata_adapter/alerts.json
  suricata_adapter/alerts.csv
  unified/alerts.json
  unified/alerts.csv
```

unified/alerts.json contains source_metadata and per-source counts for the Zeek-log adapter, Suricata adapter, and project findings, plus the merged candidate records and a disclaimer. `alert_origin` distinguishes engine alerts from project-generated findings. The CSV serializes evidence references and related events as JSON strings. Zero alerts are a valid output and do not establish that a capture is benign. Candidate alerts alone do not prove execution, compromise, C2, or exfiltration. Keep generated raw logs local and preserve the input capture unchanged.

Automated orchestration tests mock external commands; an actual offline run is required separately to validate installed tool/configuration compatibility. The 2026-11-21 run recorded in `reports/FINALIZATION_REPORT.md` is the
historical 129-alert baseline. Later project-generated findings were saved in
a separate historical bundle outside Git; do not treat that artifact as the
current demo dataset. The verified baseline and multi-capture demo outputs,
with their provenance limitations, are summarized in the
[README](../README.md). Combining outputs does not deduplicate cross-sensor
alerts or assert causal correlation.

### Combine completed capture outputs

The combiner accepts existing `unified/alerts.json` files with capture
metadata. Use a new or empty output directory and keep it outside the
repository:

```bash
python3 scripts/combine_capture_alerts.py \
  --input /path/to/capture-one/unified/alerts.json \
  --input /path/to/capture-two/unified/alerts.json \
  --out /path/to/new-combined-output
```

It writes `alerts.json`, `alerts.csv`, and `combine_manifest.json`. Input
hashes are keyed by `capture_id` so same-basename inputs do not collide; the
manifest also records the combined JSON hash and counts. The tool concatenates
alerts with capture provenance, but performs no deduplication or causal
correlation. Review the manifest and verify the source files before using the
combined result.

### API and dashboard demonstration

The Docker Compose stack above is the verified deployment. The host-process
commands in this subsection remain available for source review and environments
without containers.

**Current-source review: 2026-12-02.** Use a completed local pipeline output and verify the configured source rather than relying on a previously used machine-specific bundle:

```bash
export UNIFIED_ALERTS_PATH="/path/to/local-run/unified/alerts.json"
export MALWARE_ANALYSIS_STORE_PATH="/path/to/private-local-store/analyses.json"
python -m uvicorn api.main:app --host 127.0.0.1 --port 8001
```

Check `/health`, `/api/stats`, and `/api/alerts`. Port 8001 is the documented local integration port; if it is occupied, choose an unused loopback port and pass the same port to Flutter. Never stop a service you did not start. If the store has not been initialized, use the static-analysis CLI against an explicitly harmless fixture and a separate QA store, or follow the store schema; never point test data at a real store.

### Current local data snapshot (machine-specific)

The historical 129-alert bundle verified on 2026-11-29 contains 127 Suricata and 2 Zeek alerts (SHA-256 `926cdfa54109e3c6e3e6f1858690f77aff1630cc4d9b197806e85dd74a096187`). It is an operator-selected file outside Git, not a portable default or bundled project data. Configure `UNIFIED_ALERTS_PATH` to an authorized bundle you intend to inspect. Configure `MALWARE_ANALYSIS_STORE_PATH` to a private store outside the repository and do not assume it is empty. The verified bundle has no explicit row-level `evidence_ref`/`evidence_refs` fields. Do not infer additional findings or create source-row references from summaries.

### Separate 137-alert integration artifact (verified 2026-11-28)

The separate 137-alert integration artifact verified on 2026-11-28 has SHA-256 `9f21296629cd687b7ae94900a451aafa4665a777436ef2555fab30d6afcdfdab` (146,435 bytes): Suricata 127, Zeek 2, and ProjectDetector 8 (NET-007 ×7 and NET-009 ×1). NET-005 ×2 are Zeek adapter alerts, not ProjectDetector findings. Its engine-alert subset matches the 129-alert historical bundle above. These are different artifacts; the verified demo API and browser used the 129-alert file, not the 137-alert artifact. The 137-alert data was not wired into that API/dashboard. Do not substitute one file for the other or claim the browser showed ProjectDetector findings.

### Verified multi-capture bundle (2026-11-29)

A separate additive demo combines two already analyzed alert bundles under
distinct capture IDs. It does not re-run PCAP tools, does not create a database,
and does not correlate rows across captures. The inputs were the 129-alert
historical bundle above (tied to baseline PCAP SHA-256
`a38267943a7bf3b0e445d7e51cb0a68b3dee797d67081bc9a033f73d079c0f50`) and the
26-alert Netmetria pipeline bundle (tied to PCAP SHA-256
`84e66539101bcf14d28ca97c26674096f4afc53e9370a5dd0ef77069cdf850e6`). The
combined output contains 155 rows (149 Suricata + 6 Zeek; HIGH 1, MEDIUM 60,
LOW 94) and has SHA-256
`00b207d41bb3a28b86e93df4b0497860e7ed8f9ea9accb02d40cf8e488080e6f` at
`<release-root>/multi-capture-alerts-20261129-opencode/alerts.json`.
The output hash and 155-row count were reverified during the 2026-12-02 audit.
The historical `combine_manifest.json` records the output hash but only one
`inputs` entry: `alerts.json` with SHA-256
`b31f51c43686d41eb59d6871f5a1cab1a91de5230e88616284df1654f84ff815`. Both
source files had that basename, so the earlier combiner overwrote the first
input hash. The baseline 129-row subset was independently matched to the
verified 129-alert dataset (SHA-256
`926cdfa54109e3c6e3e6f1858690f77aff1630cc4d9b197806e85dd74a096187`), but
the 26-row Netmetria source bundle was not found in the workspaces searched, so
its input-file hash cannot be independently rechecked. The original combined
release remains unchanged; do not treat its source-hash provenance as complete.

To reproduce the combination, write a local manifest with a `captures` list of
input paths and metadata, then choose a new or empty output directory:

```bash
python scripts/combine_capture_alerts.py \
  --manifest /path/to/multi-capture-manifest.json \
  --out /path/to/new-combined-output
```

The capture-aware Flutter dashboard calls `/health`, `/api/captures`,
`/api/alerts`, `/api/alerts/{alert_id}`, `/api/stats`, and
`/api/network-analysis`. When capture metadata is available, the selector
scopes alert pages, statistics, details, and network-analysis summaries.
Legacy single-dataset files remain supported and do not show a selector.
Search, source/severity/rule filtering, sorting, pagination, details, and CSV
export are performed in the client. Confirm the configured file and actual
API totals before presenting; historical datasets and browser checks are not
the current service configuration.

For the local-launcher demonstration (an alternative to the Docker stack), start
the API against the combined file on loopback port 8131 and build the Flutter
Web release with the public compile-time define
`API_BASE_URL=http://127.0.0.1:8131`:

Keep both services bound to loopback. The API has no authentication. Do not claim a provider result, static candidate, alert, or heuristic association proves compromise, C2, or exfiltration. See [`docs/FINAL_DEMO_GUIDE.md`](FINAL_DEMO_GUIDE.md) for the current walkthrough and [`reports/autonomous_integration_release_report.md`](../reports/autonomous_integration_release_report.md) for the latest integration status.

Check `GET /api/captures` for two captures with counts 129 and 26. The dashboard
shows a capture selector only when the inventory contains more than one capture;
the legacy single-dataset view is unchanged. Stop only a service you started.

## Correlation interpretation and limits

- A direct UID/flow match is emitted only when both values are non-empty, both records identify the same `source_tool`, and explicit source-log paths overlap. An absent or different path suppresses the match. Equal IDs without that context are not a relationship. Combined datasets carry a typed capture ID, and a direct match is also suppressed when both the alert and telemetry record have differing non-empty capture IDs. Legacy rows without capture IDs remain ambiguous; keep source paths unique.
- PID-only matching is disabled. The telemetry schema does not define host identity, PID namespace, or process lifetime; numeric PIDs may be reused or collide across hosts.
- A syntactically valid DNS answer IP equal to a `network_connection` destination IP is returned as a `heuristic_indicator_match`. This is only a heuristic indicator association, not proof that a DNS query caused or preceded that connection. The current data has no required same-host, query-name, or temporal scope for that association; empty, sentinel, and non-IP values are ignored.
- Evidence references identify the rows whose values were compared. They support review of those observations, but do not establish causality or confirmed attribution. Confirmed attribution requires independent endpoint/process evidence.

## Start the Flutter Web dashboard

From `frontend/`, use a loopback port and set the API address at compile/run time. The verified local integration uses API `127.0.0.1:8001` and dashboard `127.0.0.1:8106`; select unused ports if either is occupied.

```bash
flutter pub get
flutter run -d web-server --web-hostname 127.0.0.1 --web-port 8106 \
  --dart-define=API_BASE_URL=http://127.0.0.1:8001
```

For release, choose a new output folder so previous builds remain intact, then serve that folder on loopback:

```bash
flutter build web --release --output=build/release-candidate \
  --dart-define=API_BASE_URL=http://127.0.0.1:8001
python3 -m http.server 8106 --bind 127.0.0.1 --directory build/release-candidate
```

The dashboard URL in this example is `http://127.0.0.1:8106/`. The compile-time API URL is public in web assets; never put credentials there. Stop only services started for this run with Ctrl+C in the corresponding terminal. Do not stop a listener you did not start. Separate final QA used API port 8001 and a fresh release served on port 8114; those QA artifacts are outside the repository and are not part of the runtime setup.

### Runtime checks and common failures

```bash
curl -fsS http://127.0.0.1:8001/health
curl -fsS http://127.0.0.1:8001/api/stats
curl -fsS 'http://127.0.0.1:8001/api/alerts?page=1&page_size=500'
```

If health is degraded, inspect the spelling/readability of `UNIFIED_ALERTS_PATH`; do not generate substitute alerts. If the browser reports a fetch/CORS error, first verify that the chosen API port responds from the same host, then build with that exact `API_BASE_URL`. If a port is already occupied, choose another unused loopback port and keep the API port, Flutter define, and CORS origin consistent.

## Static local analysis (no execution)

The analyzer is a bounded offline parser. It reads bytes, computes a hash, stores a schema-validated JSON record, and does not execute, extract, or upload the input. It does not create a PCAP upload job.

```bash
python scripts/analyze_local_malware_file.py --help
python scripts/analyze_local_malware_file.py \
  --file /path/to/explicitly-authorized-file \
  --analysis-id local-case-001 \
  --store /path/to/private-local-store/analyses.json \
   --classification observed_fact
```

Use `synthetic_fixture` only for harmless generated test data. Do not label ordinary observations as synthetic or real without support.

The analyzer saves bounded static string candidates and parser metadata. The Malware Intelligence case view displays those candidates and any imported telemetry. `GET /api/malware/analyses/{analysis_id}/findings` reports exact normalized candidate-to-telemetry equality separately in `indicator_matches`; treat each as a heuristic association only. No candidate match means no relationship was established under this allowlist, not that no related activity occurred.

## MalwareBazaar and trust limits

The optional hash lookup is metadata-only and uses a backend-only key. The Flutter screen supports single lookup and batches of up to 10 MD5/SHA-1/SHA-256 hashes by sequentially calling the existing `GET /api/malware/intel/{file_hash}` route; there is no batch backend endpoint. It removes duplicate valid hashes locally and reports validation/provider errors per result. The API checks its process environment, then the protected local `config/api.env` (or `MALWAREBAZAAR_ENV_FILE`) on each lookup. File permissions should be `600` on POSIX. A MalwareBazaar match response was verified from the local API on 2026-11-29; the key is never part of the frontend or repository. Provider match is external metadata, not a verdict. See `docs/malwarebazaar_integration.md` for setup details.

The Malware Intelligence case view can invoke bounded static inspection through
the containerised `kali-static` service using `KALI_STATIC_ANALYSIS_ROOT` (the
path is mounted into the container as `/samples`). When
`KALI_STATIC_SERVICE_URL` is unset, the API falls back to the existing
`kali-linux` WSL distribution, and the root must then be visible to both the
Ubuntu API process and Kali WSL. Set that root only to an approved local
directory. The UI accepts a relative path under that root; the backend enforces
the recorded SHA-256, 64 MiB maximum, fixed tool allowlist, 12-second per-tool
timeout, 24 KiB output limit, and before/after hash checks. The response keeps
the `kali_wsl` key for Flutter compatibility. Neither backend is an isolated
malware sandbox; the WSL fallback is network-connected. Do not use the feature
for samples that require isolation; no execution, extraction, upload, or
download occurs.

The API has no request authentication. Keep it loopback-only. Local/provider metadata, publisher labels, engine alerts, and analyst hypotheses remain separate evidence classes. No UI PCAP upload, asynchronous sandbox job, curated YARA integration, ssdeep integration, or signature-verification capability is claimed.

### Existing Kali VM static-analysis readiness (host-specific review)

The existing Kali VM was inspected on 2026-11-27. Clipboard and drag-and-drop were disabled with owner approval, and the guest desktop was reached. Its guest tool inventory and no-egress behavior remain unverified; do not introduce samples into that VM until both are verified.

The containerised service and the WSL fallback are not substitute isolation
boundaries. The integration reports `capa` unavailable in the configured
package environment. YARA is not run without a reviewed local ruleset, and ClamAV signatures are not refreshed by the workflow. No sample was acquired or analyzed for this runbook update.
