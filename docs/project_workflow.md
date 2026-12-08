# Individual Project Workflow

This document describes the workflow used to develop and present this project
as an individual effort. It does not assign fictional team roles or claim that
every proposed scenario or tool has been completed.

## Analysis workflow

```text
Authorized historical PCAP
          |
          +--> Wireshark / TShark review
          |
          +--> Zeek logs --> Zeek adapter --> optional project rules
          |
          +--> Suricata EVE --> Suricata adapter
                                  |
                                  v
                         Unified alert bundle
                                  |
                         FastAPI / Flutter
                                  |
                         Analyst interpretation
                                  |
                         Evidence-backed report
```

The Zeek and Suricata branches process the same input independently. Their
results are merged with source labels; the merge does not remove duplicates or
infer that separate records describe one causal event. RITA analysis is a
separate workflow over Zeek logs and is not wired into the API or dashboard.

## Repeatable review steps

1. **Define scope.** Use only data that is authorized for analysis. Record the
   capture identity and SHA-256 without copying raw evidence into public Git.
2. **Preserve inputs.** Keep original captures unchanged. Store generated logs
   and reports in a separate local output directory.
3. **Run tools independently.** Record versions, configurations, rulesets,
   commands, and any failures. A tool being installed is not evidence that a
   dataset was successfully processed.
4. **Inspect outputs.** Review malformed records, source counts, alert
   provenance, timestamps, and evidence references. A zero-alert result is
   not proof that the traffic is benign.
5. **Correlate cautiously.** Distinguish direct shared identifiers from
   heuristic similarity. State what host, time, capture, or process context is
   absent.
6. **Write findings.** Separate observations from interpretation and
   hypotheses. Do not claim execution, compromise, C2, or exfiltration without
   supporting evidence.
7. **Validate changes.** Run the relevant tests and syntax checks. Record
   blocked checks as blocked rather than implying success.
8. **Review publication scope.** Publish reviewed source, documentation, and
   safe evidence metadata only. Exclude PCAP/PCAPNG files, raw logs, samples,
   credentials, environment files, caches, and local runtime output.

## Malware Intelligence boundary

The local static-analysis CLI reads an explicitly selected file without
executing or extracting it and writes metadata to an operator-selected local
store. Imported telemetry may be normalized and submitted to the API by a
separate producer. The Flutter view does not upload files or submit telemetry.
MalwareBazaar provides optional hash metadata only. Kali static inspection is
environment-dependent and not a sandbox. The backend normally calls the
containerised `kali-static` service over an internal Docker network and falls
back to the local `kali-linux` WSL distro through `wsl.exe` when
`KALI_STATIC_SERVICE_URL` is unset; it does not connect over SSH to a separate
Kali workspace. Configure and verify the analysis root, file hash, backend or
distro, and tool availability before using the optional action.

## Supporting documentation

- [Project architecture](architecture.md)
- [Project runbook](project_runbook.md)
- [Final demo guide](FINAL_DEMO_GUIDE.md)
- [Evidence inventory](evidence_inventory.md)

`team-workflow.md` is retained as a historical document and is not evidence
of current team membership or role assignments.
