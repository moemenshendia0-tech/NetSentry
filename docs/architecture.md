# Project Architecture

## Implemented offline path

```text
Authorized PCAP (read-only)
       ├── Zeek ──> Zeek adapter ─────┐
       ├── Suricata ─> EVE adapter ────┼─> unified alert JSON ─> FastAPI ─> Flutter Web
       └── capture metadata builder    │
                                       └─> ProjectDetector evidence-linked findings

Local file ─> bounded static-analysis CLI ─> schema-validated local JSON store ─> API/UI
MalwareBazaar hash metadata lookup ─────────────────────────────────────────────> API/UI
One alert (on demand) ─> FastAPI ─> local Ollama (qwen2.5:1.5b-instruct) ─> checked AI explanation ─> UI
```

The pipeline reuses the project's Zeek/Suricata adapters and merge code. The PCAP intelligence builder wraps that pipeline to capture provenance, metadata, and normalized observations; it does not create a second alert engine. ProjectDetector findings are distinct from native engine alerts.

## Multi-capture serving path

The dashboard calls `/health`, `/api/captures`, `/api/alerts`,
`/api/alerts/{alert_id}`, `/api/alerts/{alert_id}/triage`, `/api/stats`, and
`/api/network-analysis`, and calls `POST /api/alerts/{alert_id}/explain` only
when the analyst asks for an AI Investigation. When
capture metadata is present, selection scopes alert pages, statistics, detail
lookups, and network-analysis summaries. Legacy datasets without capture
metadata remain supported and do not show a capture selector. Search,
source/severity/rule filtering, sorting, pagination, and CSV export are
performed in the client.

RITA is not part of this path. A RITA 4.8.2 offline result is preserved separately for the NetSupport baseline (0.968 beacon-SNI score, 58 connections, 0 generic beacons); there is no RITA API route or dashboard data source, and the 129-alert bundle was not processed by RITA. The dashboard's `RITA` pipeline label is informational only and denotes offline analysis; it is not live monitoring and is not connected to the selected-capture API pipeline. See [`docs/evidence_inventory.md`](evidence_inventory.md).

## Evidence and trust boundaries

- Captures are read-only inputs. The pipeline runs offline and the builder does not extract payloads or transferred files.
- Each record retains its source and evidence reference when available. Capture provenance and publisher labels are recorded separately from observed facts and analyst assessments.
- Engine alerts are rule/tool observations. A publisher scenario label or provider hash match does not prove compromise, execution, C2, or exfiltration.
- The FastAPI MVP serves operator-configured JSON paths and has no authentication. Bind only to loopback.
- The Flutter app uses compile-time `API_BASE_URL`; it does not receive provider credentials.
- **AI Investigation:** the API sends selected fields of one alert to the Ollama server at `OLLAMA_BASE_URL` (local by default). The answer is checked before it is returned: swapped source/destination roles are rejected, facts citing indicators absent from the alert are marked unverified, and MITRE ATT&CK mappings are marked unsupported. The result is labelled AI-generated and is not stored or used as a verdict. The deterministic `/triage` note is the non-AI alternative.
- Local static metadata parsing is CLI-based. No API upload/job route, live sandbox, bundled/curated YARA rules, similarity matching, or signature verification is implemented. YARA runs only against an operator-supplied, reviewed rule directory; ssdeep output is metadata only.
- **Direct identifier match:** A non-empty UID or flow ID may link an alert and telemetry event only when `source_tool` and an explicit source-log path also match. The path is taken from the existing source/evidence-reference fields; if it is missing or differs, no direct link is returned. The schema has no typed capture ID, so reusing an identical relative path across captures can still be ambiguous; use unique source paths. This is a record-level identifier match, not proof of causality or attribution.
- **PID limitation:** PID/`process_id` equality is not used to create a relationship. The current telemetry model has generic event data but no typed host, PID namespace, or process-lifetime fields. A PID match alone cannot identify the same process across hosts or time.
- **Heuristic association:** A syntactically valid DNS answer IP equal to an observed `network_connection` destination IP is returned as `heuristic_indicator_match`; empty, sentinel, and non-IP values are ignored. It does not establish a shared host, query-to-connection link, time relationship, causality, or process attribution.
- **Static candidate association:** Exact normalized equality between an `unverified_static_candidate` and an allowlisted DNS, connection, HTTP, or TLS field is returned separately as `indicator_matches`. Both evidence references are retained. It is a heuristic indicator association; it does not prove the file generated the traffic or establish same-host, temporal, process, causality, or compromise relationships.
- **Evidence and attribution:** Returned references identify the source records that were compared. This supports review of the observed values; it does not by itself confirm a relationship between the events. Confirmed process attribution requires independent host/process evidence, which is not represented in the current correlation schema. Timestamp proximity alone is not used.

The Kali static-inspection endpoint uses an operator-configured root and a
fixed tool allowlist. The default backend is the containerised `kali-static`
service reached over the internal `analysis` Docker network through
`KALI_STATIC_SERVICE_URL`; the service has no published ports, a read-only root
filesystem, no Linux capabilities, and `no-new-privileges`. When that variable
is unset, the API falls back to a local `wsl.exe -d kali-linux` invocation. It
does not use SSH or automatically connect a separate Kali workspace. The
integration was verified locally on 2026-12-03 with a synthetic benign ELF:
allowlisted tools such as readelf, file, strings, and objdump completed, while
YARA reported `not_run` (no reviewed rule set), ClamAV was unavailable (no
signature database), and capa was unavailable (not installed). The WSL fallback
has network access and is not isolated; the separate Kali workspace and SSH
connectivity were not verified. An API route is not evidence of a malware
sandbox, and a partial tool result is reported as partial rather than a
completed analysis. The response retains the `kali_wsl` key for Flutter
compatibility regardless of which backend produced it.

## Malware lab readiness boundary

The local static-analysis CLI is an offline metadata parser and is not controlled by the API. Any operator-managed VirtualBox guest is separate from the integrated containerised/WSL Kali static-inspection route and is not represented as an analysis worker or sandbox. Guest tool inventory and no-egress isolation have not been verified; do not introduce samples into such a guest until both are verified.
