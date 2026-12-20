# Missing Information Investigation

Alerts: 274 | Captures: 5

## Captures
| Capture | Alerts | Evidence rows | PCAP SHA | EVE | Zeek |
|---|---:|---:|---|---|---|
| cap-baseline-a38267943a7bf3b0e | 136 | 136 | SHA MATCH | yes | yes |
| cap-0ea6b597732a9ce6 | 84 | 84 | SHA MATCH | no | no |
| cap-287d6dee90cfef71 | 22 | 22 | SHA MATCH | no | no |
| cap-cf31ec09cf2ece5d | 1 | 1 | SHA MATCH | no | no |
| cap-84e66539101bcf14 | 31 | 31 | SHA MATCH | yes | yes |

## Fields
| Field | Missing | Classification | Checked | Recovered with evidence |
|---|---:|---|---:|---:|
| flow_id | 274 | Verified and recoverable | 1 | 1 |
| uid | 236 | Source available, value not yet linked | 0 | 0 |
| related_fuid | 199 | Source available, value not yet linked | 0 | 0 |
| related_uid | 199 | Source available, value not yet linked | 0 | 0 |
| related_rule_id | 199 | Source available, value not yet linked | 0 | 0 |
| correlation | 199 | Source available, value not yet linked | 0 | 0 |
| detection_engine | 129 | Not derivable from available evidence | 0 | 0 |
| alert_origin | 129 | Inferred only | 0 | 0 |
| related_events | 34 | Source available, value not yet linked | 0 | 0 |
| protocol | 11 | Verified and recoverable | 1 | 1 |
| dst_ip | 6 | Source available, value not yet linked | 0 | 0 |
| dst_port | 6 | Verified and recoverable | 1 | 1 |

## Evidence
- EVE link: {"capture": "cap-baseline-a38267943a7bf3b0e", "alert_rule": "SURICATA-2013926", "alert_ts": "2024-11-26T04:49:38.458138+00:00", "eve_ts": "2024-11-26T04:50:46.046139+0000", "flow_id": 1633113921083228, "src_port": 53362, "dest_port": 443, "proto": "TCP"}
- `Not present in source` is preserved; no value was replaced or hidden.
- No dataset, PCAP, log or evidence file was modified.
