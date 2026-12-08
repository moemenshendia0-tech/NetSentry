# Phase 11 — Baseline PCAP Integration Report

- **Date:** 2026-12-08
- **Workspace:** `/home/<user>/projects/netsentry-phase2`
- **Data:** `/tmp/netsentry-p11/` (`baseline/baseline-alerts.json`, `unified/alerts.json`, `web/`, `runtime/`, `store/`)
- The live deployment, original repository, canonical dataset, and original PCAP directory were not modified.

## 1. Baseline availability

| Check | Result |
|---|---|
| `pcaps/baseline.pcap` in the repository | **Not present** (`pcaps/` contains only `README.md`) |
| Baseline PCAP in the deployment | **Not present** (`data/pcaps/` contains only Netmetria) |
| Baseline PCAP in `D:\DEPI - graduation\PCAPs files` | **Not present** (4 captures, none is the baseline) |
| Previous run `/tmp/offline-unified-pipeline-kvyp8ud7/unified/alerts.json` | **Not present** |

A fresh pipeline analysis of the Baseline is therefore **impossible in this
environment**; the PCAP is missing. No result was invented.

## 2. What was integrated

The canonical dataset preserves the Baseline capture with its metadata:

- `capture_id`: `cap-baseline-a38267943a7bf3b0e`
- `capture_name`: `Baseline HTTP capture`
- `capture_sha256`: `a38267943a7bf3b0e445d7e51cb0a68b3dee797d67081bc9a033f73d079c0f50`
- `source_reference`: `DEPI baseline lab capture` (`historical_offline`)

Its 129 rows were extracted **read-only** into a standalone capture input and
merged as a distinct capture. Verified counts: **129 = 127 Suricata + 2 Zeek**,
matching the recorded reference. This is preserved historical data, **not** a
new pipeline run, and is labelled as such in this report.

## 3. Merged dataset (5 captures)

`/tmp/netsentry-p11/unified/alerts.json`:

| Capture | Alerts | Suricata | Zeek | ProjectDetector |
|---|---:|---:|---:|---:|
| Baseline HTTP capture (`a38267943a7bf3b0e`) | 129 | 127 | 2 | 0 |
| netmetria-focused-scenario (`84e66539101bcf14`) | 31 | 22 | 4 | 5 |
| 2026-08-09-traffic-analysis-exercise (`0ea6b597732a9ce6`) | 84 | 41 | 30 | 13 |
| 2026-10-01-traffic-analysis-exercise (`287d6dee90cfef71`) | 22 | 9 | 2 | 11 |
| WebInvestigation (`cf31ec09cf2ece5d`) | 1 | 0 | 1 | 0 |
| **Total** | **267** | **199** | **39** | **29** |

- Captures: **5**. Raw alerts: **267**. Distinct on
  `(capture, rule, src, dst, timestamp)`: **261**.
- The 6 repeated rows already exist inside the 2026-08-09 run and `flow_id` was
  not part of the comparison, so they are not proven duplicates; the combiner is
  additive by design and does not deduplicate.
- Severity in the served dataset: high 22, medium 104, low 141.

## 4. Duplicate prevention

- Ingestion is keyed by capture SHA-256. The Netmetria PCAP is byte-identical to
  the deployment copy and was analyzed once.
- The Baseline hash `a3826794…f50` is recorded; if the file appears later it can
  be matched instead of re-ingested.
- Re-running the merge with the same inputs produced the same 267 rows (the
  combiner is deterministic); no capture was added twice.

## 5. Defect found during merging

Feeding the already-combined 4-capture file into `combine_capture_alerts.py`
**collapsed all four captures into one identity** (138 rows reassigned to
`cap-0ea6b597732a9ce6`). The correct contract is one capture per input, and the
merge was redone with five single-capture inputs.

- **Severity:** Medium (silent provenance corruption on misuse).
- **Smallest fix (not applied):** reject inputs whose `captures` list has more
  than one entry, with a clear error, or preserve each row's own `capture_id`
  instead of the input's first capture.
- This is recorded, not hidden: the first merge output was discarded and is not
  used in any count above.

## 6. Dashboard and API

- API `netsentry-api-p11` on `127.0.0.1:18206`: `total_alerts 267`,
  `source_counts {Suricata 199, Zeek 39, ProjectDetector 29}`,
  `/api/captures` returns **5** captures with their names.
- Dashboard `netsentry-dashboard-p11` on `127.0.0.1:18207`.
- Browser verification: `TOTAL ALERTS 267`, `SOURCES SURI 199 ZEEK 39 PROJECT 29`,
  `267 matching of 267`, capture selector present, no console errors, all API
  requests 200.
- **Single-capture label fix:** when the capture selector is rendered with one
  capture, the first item now shows the capture's name instead of
  "All captures" (`frontend/lib/screens/dashboard_screen.dart:542`). The
  existing widget-test harness hides that block for mocked single-capture data,
  so the branch has no new widget test; the full Flutter suite (65 tests)
  passes and analyze/format are clean.
- **Capture analysis status** is not displayed: the API's capture summary does
  not expose pipeline status, and adding it would change the API contract. The
  per-capture status is recorded in the run manifests and the Phase 10 reports.

## 7. Tests

| Test | Result |
|---|---|
| Python suite | **224 passed, 1 skipped** |
| Kali tests | **18 passed** |
| Ops/restore tests | **7 passed, 1 skipped** |
| Flutter analyze | No issues |
| Dart format | 26 files, 0 changed |
| Flutter tests | **65 passed** |
| Compose validation | Exit 0 |
| 5-capture API/dashboard | Verified in browser |

## 8. Remaining gaps

1. The Baseline PCAP is missing, so no fresh Baseline analysis exists; its rows are preserved historical results.
2. No capture-level analysis-status field in the API/dashboard.
3. The multi-capture input defect in the combiner is reported but unfixed.
4. The single-capture label change has no dedicated widget test.
5. RITA/MongoDB still not exercised.

## 9. Answers

- **Did the Baseline enter?** Yes, as a distinct capture from preserved canonical rows (129 = 127 S + 2 Z) — **not** as a new pipeline run, because the PCAP is unavailable.
- **Capture count?** **5**.
- **Total alerts?** **267** raw (199 Suricata + 39 Zeek + 29 ProjectDetector); 261 distinct on the compared tuple fields.
- **What is actually missing?** The Baseline PCAP file (for a fresh analysis), capture analysis status in the API/UI, and the combiner input validation.
