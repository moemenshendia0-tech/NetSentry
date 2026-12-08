# Local Unified Alerts API

FastAPI serves alerts from a configured JSON file and provides Malware Intelligence metadata/case routes. The service is unauthenticated and intended for a local loopback demonstration. It does not mutate the unified alert source.

## Install and run

From the repository root, install `requirements-api.txt`, then set the path to a pipeline result. Keep alert files and analysis stores outside Git.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-api.txt
export UNIFIED_ALERTS_PATH="/absolute/path/to/run/unified/alerts.json"
export MALWARE_ANALYSIS_STORE_PATH="/absolute/path/to/private-store/analyses.json"
python -m uvicorn api.main:app --host 127.0.0.1 --port 8001
```

Port 8001 is the documented example port, not an application default. If it is occupied, select another unused loopback port and configure the Flutter `API_BASE_URL` to match. Do not stop a service you did not start; historical QA logs mention ports 8000, 8106, 8111, and 8114 as machine-specific examples, not portable configuration. Keep every API and dashboard instance bound to loopback.

`UNIFIED_ALERTS_PATH` has no portable absolute default; if unset, the API falls back to `unified/alerts.json` relative to the process working directory. Configure it to the intended run. If the alert file is unavailable or invalid, health reports degraded and data endpoints return a sanitized service error. `MALWARE_ANALYSIS_STORE_PATH` must point to the operator-selected JSON store; API requests cannot choose arbitrary filesystem paths.

### Docker Compose

The verified deployment runs the API in the `netsentry-api` container on
`127.0.0.1:8000`, with runtime alerts mounted read-only from
`./data/runtime` and the local analysis store from `./data/demo`. The Kali
static-inspection service is reached over the internal `analysis` network; only
the API and dashboard publish loopback ports.

```bash
cp config/api.env.example config/api.env
chmod 600 config/api.env
docker compose build
docker compose up -d
docker compose ps
curl -fsS http://127.0.0.1:8000/health
curl -fsS http://127.0.0.1:8000/api/stats
```

Stop with `docker compose down`; do not add `-v`, because it removes named
volumes. Back up with `bash ops/backup.sh` and restore-test into a separate
directory with `bash ops/restore-test.sh backups/netsentry-backup-<UTC>`. The
running deployment is independent of the Git checkout: runtime data, builds,
and credentials are not committed. See `RUNBOOK.md` for ports, health checks,
pipeline runs, optional RITA, and recovery detail.

## Routes

- `GET /health`: API state and alert-file availability.
- `GET /api/alerts`: paginated alert list. Query parameters: `page` (default 1), `page_size` (default 50, maximum 500), `severity`, `source_tool`, `rule_id`, `src_ip`, `dst_ip`, free-text `q`, and `capture_id`.
- `GET /api/alerts/{alert_id}`: one alert by response ID. IDs are positional response identifiers and are not written to the source file. An optional `capture_id` query parameter scopes the lookup; an alert from another capture returns a sanitized 404.
- `GET /api/alerts/{alert_id}/triage`: read-only deterministic triage for one alert. Returns observed facts from the source row, missing context, recommended review steps, and limitations; it does not mutate the dataset, assign a verdict, or call an external model. An optional `capture_id` query parameter scopes the lookup. The current source implements this route; a deployment built before that commit must be rebuilt before it responds. Verify the running service with `curl -fsS http://127.0.0.1:8000/api/alerts/alert-000001/triage` rather than assuming it is live.
- `GET /api/captures`: capture inventory with safe provenance fields and per-capture alert counts. Source filesystem paths are never returned.
- `GET /api/captures/{capture_id}`: one capture summary.
- `GET /api/captures/{capture_id}/stats`: source, severity, and rule counts for one capture.
- `GET /api/stats`: total and grouped source, severity, and rule counts. Optional `capture_id` restricts all counts to that capture.
- `GET /api/network-analysis`: read-only IP, protocol, hostname, pair, and rule aggregates computed from the same loaded alert rows. Optional `capture_id` restricts the aggregates to that capture. It does not re-read PCAPs or modify evidence.
- `GET /api/malware/intel/{hash}`: validated MD5/SHA1/SHA256 metadata lookup. Requires backend-only `MALWAREBAZAAR_AUTH_KEY` for upstream access; no sample download is offered.
- `GET /api/malware/analyses`: list local analysis records.
- `GET /api/malware/analyses/{analysis_id}`: record detail.
- `GET /api/malware/samples/{sha256}`: records associated with a SHA-256.
- `GET /api/malware/analyses/{analysis_id}/events`: stored telemetry events.
- `GET /api/malware/analyses/{analysis_id}/findings`: direct UID/flow findings, DNS-answer/IP heuristic event relationships, and exact static-candidate-to-telemetry `indicator_matches`. Findings with an alert source carry the same positional `alert_id` as `/api/alerts`. Static candidate matches are heuristic associations and do not establish causality, attribution, or compromise.
- `POST /api/malware/analyses/{analysis_id}/events`: validate and store telemetry for an existing case. A serialized batch larger than 1 MiB is rejected with a sanitized 413 error before any store write.
- `POST /api/malware/analyses/{analysis_id}/kali-static`: run a fixed allowlist of bounded static inspection tools against a file below `KALI_STATIC_ANALYSIS_ROOT`. The request accepts only `relative_path`; it cannot supply a command or an absolute filesystem path. The record SHA-256 must match before inspection and remain unchanged afterward. This does not execute, extract, upload, or classify a sample.

## Multi-capture datasets

A dataset may include a root `captures` list whose entries carry `capture_id`,
`capture_name`, `capture_sha256`, `analysis_run_id`, `source_kind`,
`source_reference`, `license_status`, `generated_at_utc`, and `tool_versions`.
Only these safe fields are exposed; no input path or absolute source location is
returned by an endpoint. Each alert carries its own `capture_id`,
`capture_sha256`, and `analysis_run_id` when present. Alert IDs remain positional
over the full loaded list, so `alert-000130` keeps the same ID whether the
dashboard shows all captures or only that alert's capture. This avoids reusing
IDs across captures while keeping legacy 129-alert URLs stable.

A legacy dataset with no `captures` metadata and no row-level capture IDs is
reported as one synthetic capture `default`; the existing UI remains unchanged.
A malformed `captures` list, duplicate `capture_id`, or unknown requested
`capture_id` yields a sanitized 503 or 404 error. A selected capture never
changes the source file: it only filters the in-memory rows used by list,
detail, stats, and network-analysis responses. Cross-capture correlation is not
performed, and `unassigned_alert_count` reports rows with no capture provenance.

The verified local two-capture bundle contains 155 rows: 129 from
`cap-baseline-a38267943a7bf3b0e` (127 Suricata + 2 Zeek) and 26 from
`cap-netmetria-84e66539101bcf14` (22 Suricata + 4 Zeek). Combined counts are 149
Suricata + 6 Zeek and severity HIGH 1, MEDIUM 60, LOW 94. It is an
operator-combined dataset of already analyzed historical alert bundles, not a
new PCAP analysis and not two rows with the same source. These rows are alerts
for triage, not confirmed attacks. FormBook, Runner, and WebInvestigation are
historical investigations and are not loaded into this release dataset.

MalwareBazaar credentials are read from the backend process environment or from the ignored local `config/api.env` file (owner-only permissions, `chmod 600`; on DrvFs the mode may remain `777` and Windows ACLs govern access). The file is parsed as data, not sourced as shell code. `MALWAREBAZAAR_ENV_FILE` may point to another protected local file. Do not place the key in Flutter or commit it.

Kali static inspection is for bounded static triage only. The default backend is the containerised `kali-static` service on the internal `analysis` network; the API reaches it through `KALI_STATIC_SERVICE_URL`, and the local `wsl.exe -d kali-linux` path is a fallback when that variable is unset. Neither backend is an isolated malware sandbox; keep API and UI loopback-bound, and do not use this endpoint to analyze samples whose handling requires isolation. YARA is not run unless `KALI_YARA_RULES_DIR` names a reviewed local rule directory; no rules are bundled. `capa` is unavailable unless separately installed. ClamAV signature databases are not refreshed by the workflow. The response keeps the `kali_wsl` key for Flutter compatibility. Tool output is not a verdict.

The service permits loopback browser origins for local UI development. CORS is not authentication. Keep both services bound to `127.0.0.1`; do not expose this MVP to a network.

## Response shape

`GET /api/stats` returns the counts nested under `stats`:

```json
{"stats": {"total_alerts": 129,
  "severity_counts": {"high": 1, "low": 70, "medium": 58},
  "source_counts": {"Suricata": 127, "Zeek": 2},
  "rule_counts": {"...": 1}}}
```

`GET /api/network-analysis` returns aggregates nested under `network_analysis`. Every count is an alert-row count (`scope.counting_basis` is `alert_rows`), not a connection or packet count. Empty fields are omitted from lists rather than defaulted, and no cross-source deduplication is applied because the unified rows have no reliable shared event key. From the historical 129-row bundle:

```json
{"network_analysis": {
  "scope": {"total_alerts": 129, "source_counts": {"Suricata": 127, "Zeek": 2},
    "timestamp_first": "2024-11-26T04:49:38.458138+00:00",
    "timestamp_last": "2024-11-26T05:43:29.682016+00:00",
    "source_ip_mapped_alerts": 129, "destination_ip_mapped_alerts": 127,
    "protocol_mapped_alerts": 127, "named_hostname_alert_count": 4,
    "ip_literal_host_alert_count": 120, "missing_hostname_alert_count": 5,
    "tls_sni_alert_count": 0, "counting_basis": "alert_rows"},
  "source_ips": [{"value": "10.11.26.183", "alert_count": 125, "percent_of_total": 96.9}],
  "destination_ips": [{"value": "194.180.191.64", "alert_count": 116, "percent_of_total": 89.92}],
  "protocols": [{"value": "TCP", "alert_count": 127,
    "percent_of_mapped": 100.0, "percent_of_total": 98.45}],
  "hostnames": [{"value": "geo.netsupportsoftware.com",
    "source": "Suricata HTTP host field", "alert_count": 1}],
  "pairs": [{"source_ip": "10.11.26.183",
    "destination_ip": "194.180.191.64", "alert_count": 116}],
  "top_rules": [{"rule_id": "SURICATA-2013926",
    "rule_name": "ET INFO HTTP traffic on port 443 (POST)",
    "severity": "medium", "alert_count": 58}]}}
```

`percent_of_mapped` uses rows that carry an explicit value for that dimension; `percent_of_total` uses all loaded rows. IPs in a host field are counted in `ip_literal_host_alert_count` and are not listed as hostnames. Structured `query` / `dns.query` evidence and raw Zeek-style DNS query strings are both accepted; a hostname source label states which field produced the name. DNS query, HTTP Host, and TLS SNI names do not establish device identity or a successful connection.

`GET /api/alerts` returns `alerts` plus `pagination` (`page`, `page_size`, `total`, `total_pages`). Each alert is the source record copied unchanged with one added key, `alert_id` (`alert-000001`, positional over the full source list). `GET /api/alerts/{alert_id}` wraps the same object in `{"alert": {...}}`; unknown or malformed IDs return a 404 `alert_not_found` error. Missing or invalid alert files return a 503 with a sanitized `{"error": {"code", "message"}}` body, which the dashboard renders as an error state.

Alert records are source-dependent and are not normalized beyond the pass-through. The dashboard maps the fields it recognizes without cross-source relabeling: Suricata `flow_id` is shown as **Suricata Flow ID** (never as a Zeek connection UID), `signature_id` as **Signature ID**, and Zeek `uid` as **Zeek Connection UID** when present. Fields genuinely absent from a source are shown as **Not present in source** or omitted; the UI does not invent values. Suricata records carry `evidence` as JSON text with `flow`, `http`, `signature_id`, `suricata_priority`, and similar fields; the dashboard parses that object and exposes it as "Source event fields". Zeek records carry `evidence` as plain text and have no such structured block. `uid`, `correlation`, `related_rule_id`, `related_fuid`, and `related_uid` are empty in the 129-alert baseline bundle.

## Tests

```bash
python -m pytest -q tests/test_alerts_api.py tests/test_network_analysis.py tests/test_malware_analysis_api.py tests/test_malwarebazaar.py tests/test_offline_unified_pipeline.py tests/test_multi_capture.py
```

Provider calls in unit tests are mocked; no API key or external request is needed.
