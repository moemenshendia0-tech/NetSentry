# Phase 10 — PCAP Alert Breakdown

Source: `/tmp/netsentry-p10/pcap-analysis/unified/alerts.json`
(138 alerts, 4 captures). Counts are computed from the stored records, not
hardcoded.

## Totals by detection source

| Source | Alerts |
|---|---:|
| Suricata | 72 |
| Zeek | 37 |
| ProjectDetector | 29 |
| **Total** | **138** |

Severity overall: **high 21 · medium 46 · low 71**.

## Per capture

### 2026-08-09-traffic-analysis-exercise (`cap-0ea6b597732a9ce6`) — 84

- Sources: Suricata 41 · Zeek 30 · ProjectDetector 13
- Severity: high 19 · medium 33 · low 32
- ProjectDetector rules: `NET-007` ×10, `NET-009` ×2, `NET-012` ×1
- Top engine rules: `SURICATA-2050745` ×18, `SURICATA-2221036` ×15,
  `NET-002` ×14, `NET-003` ×14

### 2026-10-01-traffic-analysis-exercise (`cap-287d6dee90cfef71`) — 22

- Sources: Suricata 9 · Zeek 2 · ProjectDetector 11
- Severity: high 2 · medium 5 · low 15
- ProjectDetector rules: `NET-007` ×9, `NET-009` ×1, `NET-012` ×1
- Top engine rules: `NET-001` ×1, `NET-005` ×1, `SURICATA-2014819` ×1,
  `SURICATA-2016141` ×1

### WebInvestigation (`cap-cf31ec09cf2ece5d`) — 1

- Sources: Zeek 1 · Suricata 0 · ProjectDetector 0
- Severity: medium 1
- Top engine rule: `NET-003` ×1

### netmetria-focused-scenario (`cap-84e66539101bcf14`) — 31

- Sources: Suricata 22 · Zeek 4 · ProjectDetector 5
- Severity: medium 7 · low 24
- ProjectDetector rules: `NET-009` ×5
- Top engine rules: `SURICATA-2031071` ×22, `NET-003` ×2, `NET-005` ×2

## ProjectDetector rules overall

| Rule | Alerts |
|---|---:|
| `NET-007` | 19 |
| `NET-009` | 8 |
| `NET-012` | 2 |
| **Total** | **29** |

The per-capture project counts (13 + 11 + 0 + 5) sum to the same 29 rows.

## Interpretation notes

- Engine alerts are native Suricata/Zeek rule observations; ProjectDetector
  rows are project heuristics (`alert_origin=project_generated`) and are kept
  as a separate source in the API statistics and dashboard.
- These are candidate findings for review, not confirmed compromise.
- Severity is the detector's own value, not an independent confidence score.
