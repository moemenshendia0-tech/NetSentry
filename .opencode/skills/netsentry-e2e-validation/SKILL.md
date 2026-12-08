---
name: NetSentry E2E Validation
description: Run and report NetSentry end-to-end checks in isolation (API to Kali, Flutter to API, browser smoke), marking every test PASS, FAIL, or NOT RUN with evidence.
---

# NetSentry E2E Validation

## Purpose

Validate NetSentry end-to-end in an isolated RC environment, with honest
reporting: a test is PASS only if it actually ran and succeeded.

## When to use

- After a change that crosses layers (API ↔ Kali, Flutter ↔ API).
- Before a release review.
- When a previous report claims an E2E result that needs re-verification.

## Required context

- RC image tags (`netsentry-api:rc`, `netsentry-kali-static:rc`).
- Isolated ports and container names; a temporary data directory.
- Browser automation availability (OpenCode's browser tools), if a UI check is
  requested.
- Explicit approval before starting any container.

## Workflow

1. Prepare isolated data (never live data as writable):
   - `mkdir -p /tmp/<tag>/{samples,runtime,store}`
   - Copy a harmless fixture and the alert dataset into the temp tree; record
     their SHA-256.
   - Create an analysis case in the temp store with
     `python scripts/analyze_local_malware_file.py --file <fixture> --analysis-id <id> --store /tmp/<tag>/store/analyses.json --classification synthetic_fixture`
2. Start RC API + Kali only (new names, new ports, internal network for Kali):
   - Kali: mount the temp samples `:ro`, set `KALI_STATIC_ANALYSIS_ROOT=/samples`.
   - API: temp store `:rw`, runtime `:ro`, samples `:ro`, `KALI_STATIC_SERVICE_URL=http://kali-static:9000`.
3. API → Kali:
   - `curl -s -o /tmp/<tag>/resp.json -w '%{http_code}' -X POST http://127.0.0.1:<api>/api/malware/analyses/<id>/kali-static -H 'Content-Type: application/json' -d '{"relative_path":"<fixture>"}'`
   - Verify HTTP 200, `static_analysis.results.kali_wsl`, `sample_sha256_before == sample_sha256_after == recorded hash`, tool statuses, versions, limitations.
   - Failure test: a nonexistent relative path must return an error and leave the store hash unchanged.
4. Flutter → API:
   - Serve the isolated build on an alternate port.
   - Open it in the browser; verify API requests (health, captures, stats, alerts), visible alert total, alert details, and the Malware Intelligence screen.
   - Check console errors and failed requests.
5. Browser E2E: use the browser tools only when available; otherwise mark NOT RUN with the reason.
6. Record evidence: API/nginx logs, response JSON, store stat, dataset hash.

## Verified commands

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:<api>/health
curl -s http://127.0.0.1:<api>/api/stats
curl -s -o resp.json -w '%{http_code}\n' -X POST http://127.0.0.1:<api>/api/malware/analyses/<id>/kali-static -H 'Content-Type: application/json' -d '{"relative_path":"<fixture>"}'
docker logs <api-rc>
docker exec -u 10001 <api-rc> python3 -c "import json; print(json.load(open('/data/analyses.json'))['analyses'][0]['static_analysis']['results']['kali_wsl']['status'])"
```

## Safety constraints

- Never POST sample analysis against live-mounted data.
- Never execute, extract, or upload the sample; use harmless fixtures only.
- Never modify the live store, dataset, PCAPs, or containers.
- Do not use `docker compose down -v` or prune.
- Do not claim a test passed unless it ran in this session; use NOT RUN with a
  reason otherwise.

## Expected evidence and final report

- A table: test, command/environment, PASS/FAIL/NOT RUN, evidence path.
- Hash before/after for every sample used.
- Store before/after hashes for failure tests.
- Browser console/network findings, or why the browser check was not run.
