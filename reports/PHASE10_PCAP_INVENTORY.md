# Phase 10 — PCAP Inventory

- **Date:** 2026-12-08
- **Source (read-only):** `/mnt/d/DEPI - graduation/PCAPs files`
  (`D:\DEPI - graduation\PCAPs files`)
- **Evidence:** `/tmp/netsentry-p10/pcap-analysis/` (`inventory.tsv`, per-file `capinfos-*.txt`)
- No original file was modified, renamed, moved, or deleted.

## Discovered files

| # | Relative file | Size (bytes) | SHA-256 | Packets | Duration | Format | Parseable |
|---|---|---:|---|---:|---:|---|---|
| 1 | `2026-08-09-traffic-analysis-exercise.pcap` | 16,007,378 | `0ea6b597732a9ce6af9a7e3adff4512c9a91b4bce27184c8fdeb746f05cce170` | 22k | 840.125054 s | pcap (Wireshark/tcpdump) | Yes |
| 2 | `2026-10-01-traffic-analysis-exercise.pcap` | 36,838,132 | `287d6dee90cfef71f98a97c42e30444608de2cf59d2f7392a0a6df8dbbc8274b` | 42k | 2431.623149 s | pcap | Yes |
| 3 | `WebInvestigation.pcap` | 30,050,855 | `cf31ec09cf2ece5d0a55c750a0fee19af3ab34d4b7125c4781a56025e2721647` | 88k | 2832.029232 s | pcap | Yes |
| 4 | `netmetria-focused-scenario.pcap` | 235,730 | `84e66539101bcf14d28ca97c26674096f4afc53e9370a5dd0ef77069cdf850e6` | 1,592 | 718.951618 s | pcap | Yes |

Total: 4 files, 83,132,095 bytes.

## Validity and duplicates

- All four files are readable PCAPs (`capinfos` reports the classic pcap format and a packet count); none is invalid or truncated.
- **No duplicate hashes among the four.**
- `netmetria-focused-scenario.pcap` is byte-identical to the deployment copy
  (`/mnt/d/DockerData/NetSentry/data/pcaps/netmetria-focused-scenario.pcap`,
  same SHA-256), so it was analyzed only once (the existing run was reused) to
  prevent duplicate ingestion.

## Tools used

`capinfos`, `tshark`, `tcpdump`, `editcap`, `mergecap` (host), plus the NetSentry
pipeline image. No sample was extracted or executed.

## Notes

- Start/end wall-clock timestamps were not extracted; `capinfos` reported
  capture durations, which are recorded above. Durations are exact tool output.
- Detailed per-file `capinfos` output is preserved under
  `/tmp/netsentry-p10/pcap-analysis/`.
