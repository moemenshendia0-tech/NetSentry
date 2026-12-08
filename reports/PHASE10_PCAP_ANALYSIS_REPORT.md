# Phase 10 — PCAP Analysis Report

- **Date:** 2026-12-08
- **Isolated workspace:** `/tmp/netsentry-p10/pcap-analysis/`
- **Evidence:** `inventory.tsv`, `manifests-summary.txt`, `logs/*.log`,
  `analysis/runs/*` (per-PCAP pipeline output), `unified/alerts.json`
- The original PCAP directory was read-only; the canonical dataset and live
  deployment were not used as writable space.

## Method

1. Each original PCAP was copied into the temporary workspace.
2. The copy's SHA-256 was compared with the original before analysis.
3. The NetSentry pipeline image ran offline (`--network none`) per capture with
   the repository Suricata configuration and the read-only rule bundle.
4. Suricata, Zeek, and ProjectDetector outputs were collected into each run's
   `unified/alerts.json` with a `run_manifest.json`.
5. The four distinct captures were combined with `scripts/combine_capture_alerts.py`.
6. The combined dataset was served by a separate isolated API and dashboard and
   checked in the browser.

No extracted file, payload, or sample was executed.

## Per-PCAP results

| Capture | SHA-256 (short) | Status | Suricata | Zeek | ProjectDetector | Unified | Duration |
|---|---|---|---:|---:|---:|---:|---:|
| 2026-08-09-traffic-analysis-exercise | `0ea6b597732a9ce6` | complete | 41 | 30 | 13 | 84 | 56 s |
| 2026-10-01-traffic-analysis-exercise | `287d6dee90cfef71` | complete | 9 | 2 | 11 | 22 | 45 s |
| WebInvestigation | `cf31ec09cf2ece5d` | complete | 0 | 1 | 0 | 1 | 63 s |
| netmetria-focused-scenario | `84e66539101bcf14` | complete (reused run) | 22 | 4 | 5 | 31 | 70 s |

No file failed or was skipped except the deliberate duplicate reuse above.

## Unified results

`/tmp/netsentry-p10/pcap-analysis/unified/alerts.json`:

- **138 alerts** across **4 captures** (`alert_count` = length = 138).
- Suricata **72**, Zeek **37**, ProjectDetector **29**.
- Severity: high 21, medium 46, low 71.
- Per-capture totals equal the per-run manifests (84 + 22 + 1 + 31 = 138).
- Every capture keeps its `capture_id`, `capture_name`, and `capture_sha256`.

## Duplicate handling

The combiner is additive and does not deduplicate (documented project behavior).
Six rows share `(capture, rule, src, dst, timestamp)`; they already exist inside
the single 2026-08-09 run and `flow_id` was not part of that comparison, so they
are not proven duplicates. The identical Netmetria PCAP was not analyzed twice.

## Dashboard integration

- Isolated API: `netsentry-api-p10-combined` on `127.0.0.1:18204`.
- Isolated dashboard: `netsentry-dashboard-p10-combined` on `127.0.0.1:18205`.
- Browser check: capture selector present with 4 captures, header
  `All captures · 138 alerts`, `TOTAL ALERTS 138`, `SOURCES SURI 72 ZEEK 37
  PROJECT 29`, alert queue `138 matching of 138`, page 1/7, no console errors,
  and every API request returned 200.
- Existing contracts were not changed; the 31-alert dataset stayed untouched at
  `/tmp/netsentry-p10/runtime/alerts.json`.

## Validation

- Original hashes re-checked after analysis: unchanged.
- Working-copy hashes: matched their originals.
- Per-PCAP counts: match the unified totals.
- Canonical dataset: unchanged
  (`00b207d41bb3a28b86e93df4b0497860e7ed8f9ea9accb02d40cf8e488080e6f`).
- Python suite: 224 passed, 1 skipped. Flutter: 65 passed, analyze/format clean.

## Implementation changes

- Added the Triage UI (Flutter): `models/alert_triage.dart`,
  `ApiClient.getAlertTriage`, a triage section in the alert details dialog
  (risk priority, facts, missing context, review steps, limitations, 404 and
  error states, duplicate-request guard), and widget tests.
- No API contract change, no pipeline change, no library of alerts changed.

## Remaining limitations

- No interactive browser test of the Triage dialog was completed; the desktop
  Flutter canvas table only exposes selection, and automation refs expire on
  each rebuild. The Triage UI is covered by widget tests, and the page loads
  with no console errors.
- RITA/MongoDB were not exercised.
- The single-capture header still reads "All captures · N alerts" (the capture
  selector is hidden for one capture by existing design).
