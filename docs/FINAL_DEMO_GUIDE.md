# Professor Demonstration Guide

> This guide records the 2026-12-02 walkthrough on the historical 155-alert dataset. The current dataset has 274 alerts across 5 captures; see the README's [Dataset](../README.md#dataset) section. The steps are the same; the counts on screen will differ.

**Project:** NetSentry — Network Threat Detection & Malware Intelligence
**Demonstration:** Local, offline analysis of historical network traffic plus
separate static file inspection
**Suggested duration:** 6–8 minutes
**Technical detail:** [Final Technical Report](../reports/FINAL_TECHNICAL_REPORT_2026-12-03.md)

> This is a defensive-analysis demonstration, not live monitoring. Alerts and
> static indicators are investigation leads, not proof of compromise,
> command-and-control, or malware execution.

> **Deployment note.** The verified Docker deployment serves the API on
> `http://127.0.0.1:8000` and the dashboard on `http://127.0.0.1:8080`. The
> `scripts/start_demo.sh` launcher below is an alternative for a clean local
> checkout and uses ports `8131`/`8132`. Confirm which environment you are
> presenting. The evidence-backed `GET /api/alerts/{alert_id}/triage` route is
> present in the source, but a deployment built before that change does not
> serve it until the API image is rebuilt; do not present it as live without
> checking the response.

---

## 1. Before the demonstration (local launcher alternative)

The Docker deployment is the primary environment; see the note above. The
launcher below runs the API and dashboard directly without containers:

Open a fresh terminal:

```bash
cd /path/to/NetSentry
./scripts/start_demo.sh
```

The launcher verifies the dataset hash, refuses to replace unrelated
listeners, starts the API on `127.0.0.1:8131`, and serves the verified Flutter
release on `127.0.0.1:8132`. It prints the runtime directory and the stop
command.

Open **http://127.0.0.1:8132/** in a browser.

Expected values:

| Item | Value |
|---|---|
| Total alerts | 155 |
| Sources | Suricata 149, Zeek 6 |
| Severity | High 1, Medium 60, Low 94 |
| Captures | Baseline 129, Netmetria 26 |

To stop only the demo services afterwards:

```bash
./scripts/stop_demo.sh
```

Do not stop or replace the older services on ports 8001/18080; they are a
different, legacy 129-alert demonstration.

---

## 2. Six-step walkthrough

### Step 1 — State the scope (30 seconds)

Say:

> This dashboard reviews historical packet captures processed offline with
> Zeek and Suricata. It does not capture live traffic. Every alert is a
> candidate finding that an analyst must assess.

Point to `API connected` and `All captures · 155 alerts`.

### Step 2 — Show the capture selector (1 minute)

Open the capture selector and show:

- `All captures · 155 alerts`
- `Baseline HTTP capture · 129 alerts`
- `Netmetria focused scenario · 26 alerts`

Select Netmetria, then Baseline, then return to **All captures**.

Say:

> The selector scopes alerts, statistics, network analysis, and detail
> lookups. Alert IDs remain positional over the combined 155 rows. Combining
> captures does not deduplicate or correlate them.

### Step 3 — Demonstrate alert review (1–2 minutes)

This step demonstrates the analyst review workflow in the dashboard, not the
separate evidence-backed `/triage` API route.

In the alert queue:

1. Search for a rule or IP from a visible row.
2. Filter by severity `High` (1 result).
3. Filter by source `Zeek` (6 results).
4. Change the sort order.
5. Move to page 2.
6. Open an alert detail.

In the detail dialog, point out the timestamp, rule, severity, source and
destination, ports, producing engine, capture ID, capture SHA-256, and the
Suricata source-event fields. Source-native identifiers are labeled explicitly:
Suricata `flow_id` as **Suricata Flow ID**, `signature_id` as **Signature ID**,
and a Zeek `uid` as **Zeek Connection UID** only when supplied. If a field is
absent, the UI says `Not present in source` or omits the row; it does not
invent it.

### Step 4 — Network analysis (1 minute)

Open **Network analysis**.

Say:

> These aggregates are derived from the alert rows, not from a second
> packet-level analysis. The counting basis is alert rows. A frequent pair is
> an observation, not proof of a channel or compromise.

Show that the totals change when a capture is selected.

### Step 5 — Malware Intelligence (2 minutes)

Open **Threat intelligence → Analysis records**.

Select `netsentry_benign_fixture.elf`.

Point out:

- label `synthetic_fixture`
- SHA-256 `d909f8d1…2ce913`
- 16,080 bytes, `ELF executable candidate`
- ELF header, sections, dependencies, printable strings, and byte-offset
  evidence references
- static-intelligence candidates such as `example.test` — explicitly
  **unverified strings**, not confirmed IOCs
- the limitation panel

Scroll to **Kali static inspection** and show the recorded tool statuses. In the
Docker deployment these come from the containerised `kali-static` service; a
host-process deployment may use the WSL fallback:

- complete: `file`, `strings`, `readelf`, `objdump`, `exiftool`, `ssdeep`,
  `binwalk`
- not run: `yara` (no reviewed local rule set is configured; the integration
  accepts one through `KALI_YARA_RULES_DIR`)
- unavailable: `clamscan` (no signature database), `capa` (not installed)

Say:

> The overall status is partial for honest reasons. This is descriptive tool
> output, not a malware verdict. The file was never executed.

Optional: type `netsentry_benign_fixture.elf` into the relative-path field and
press **Run static inspection**. The action takes about 20 seconds and returns
the same tool panel. Do not run it if time is short.

Optional live provider check: a metadata-only MalwareBazaar lookup was verified
during hardening with the documented Runner ILove hash
`b789adce70c028a6d17be45ec34667aa95586350ee0c4057e75b138b1ad35061` and
returned provider metadata. It needs network access and the configured key.
It is optional for the demo; never download or execute the referenced sample.

### Step 6 — Close with limits (1 minute)

State clearly:

- The demonstrated file is a harmless synthetic fixture, not real malware.
- No dynamic execution, sandbox detonation, or behavioural verdict was
  performed.
- Only a metadata-only MalwareBazaar lookup was verified separately; no sample
  was downloaded or executed. A provider match is context, not proof of
  compromise.
- The Kali action normally uses the containerised `kali-static` service, with
  the local `kali-linux` WSL distribution as a fallback. It is not SSH to a
  separate Kali VM. Neither backend is an isolated malware sandbox.
- The 155-alert output's 26-row Netmetria input hash cannot be independently
  rechecked because its source bundle was not found.
- There is no authentication; the service is for local use only.

---

## 3. What is real versus not claimed

| Capability | Demonstration status |
|---|---|
| 155-alert API and dashboard | Implemented and verified |
| Capture selector and scoped views | Implemented and verified |
| Filters, pagination, details, network analysis | Implemented and verified |
| Local static parser and store | Implemented and verified |
| Kali static inspection (container; WSL fallback) | Implemented and verified locally |
| MalwareBazaar live lookup | Implemented; live metadata-only lookup verified locally on 2026-12-03 (no download/execution) |
| SSH to a separate Kali VM | Not used / not claimed |
| Dynamic analysis or sandbox | Not implemented |
| Live packet capture or PCAP upload | Not implemented |
| Cross-sensor deduplication or causality | Not implemented |
| Automated malware verdict | Not implemented |

---

## 4. If something fails

- **Port already in use:** the launcher refuses to replace an unknown
  listener. Run `./scripts/stop_demo.sh` if it is a recorded demo, or check the
  port with `ss -ltnp`.
- **Dashboard shows no data:** confirm `curl -fsS http://127.0.0.1:8131/api/stats`
  returns 155, then reload the page.
- **Kali tool shows unavailable:** check `docker compose ps` for the
  `netsentry-kali-static` health state; the first WSL fallback call can also hit
  a cold start.
  Re-run the inspection once. The launcher warms the distribution at startup.
- **Malware case missing:** confirm the launcher's `NETSENTRY_DEMO_DATA` and
  `MALWARE_ANALYSIS_STORE_PATH` are set to the demo store; the launcher
  defaults are recorded in the technical report.

---

## 5. One-paragraph provenance statement

The combined dataset is the verified 155-alert output with SHA-256
`00b207d41bb3a28b86e93df4b0497860e7ed8f9ea9accb02d40cf8e488080e6f`,
containing 129 baseline rows and 26 Netmetria rows. The combined output hash,
counts, capture IDs, and per-capture hashes are verified. The 26-row source
bundle was not found, so that input's hash remains unverified. The active
Flutter release is `flutter-web-20261204T014424Z-alert-identifiers` with the
embedded API base URL `http://127.0.0.1:8131`; its external SHA-256 seal
verifies 40/40 OK. The earlier `flutter-web-20261203T023314Z-rita` release
(internal `SHA256SUMS` 41/41 OK) and the 2026-11-29 release remain in place.
The [Final Technical Report](../reports/FINAL_TECHNICAL_REPORT_2026-12-03.md)
documents the 2026-12-03 build and its checks; the
[155-alert restore report](../reports/RESTORE_155_2026-12-02.md) documents the
dataset restore.
