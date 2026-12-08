---
name: NetSentry Codebase Audit
description: Audit the NetSentry repository structure, trace API/Flutter/Docker/pipeline contracts, and report conflicts or dependency drift without changing files.
---

# NetSentry Codebase Audit

## Purpose

Build an accurate map of the NetSentry codebase and detect architectural
conflicts, duplicated logic, contract drift, and dependency inconsistencies
before making changes.

## When to use

- Starting work in an unfamiliar area of NetSentry.
- A change spans more than one layer (API, Flutter, Docker, pipeline).
- Behavior differs between the Git source and the Docker deployment.
- Before a refactor or a release review.

## Required context

- Worktree path and branch (`git status --short --branch`).
- Whether a Docker deployment is involved (never touch the live one).
- The question to answer (a bug, a missing feature, a release check).

## Workflow

1. Establish the baseline without changing anything:
   - `git status --short --branch`
   - `git log --oneline -5`
   - `git diff --stat origin/main` when a comparison is requested.
2. Map the top-level layout and read `README.md` and `RUNBOOK.md`:
   - `find . -maxdepth 2 -type d -not -path './.git*' | sort`
3. Trace each layer and note the entry points:
   - **API:** `api/main.py` (routes and error handlers), `api/kali_static.py`,
     `api/malware_*.py`, `api/network_analysis.py`, `schemas/`.
     `grep -n "@app\." api/main.py`
   - **Flutter:** `frontend/lib` (screens, widgets, services, models),
     `frontend/test`. `find frontend/lib -name "*.dart" | sort`
   - **Docker:** `compose.yaml`, `compose.rita.yaml`, `api/Dockerfile`,
     `pipeline/Dockerfile`, `kali-static/Dockerfile`, `ops/`.
   - **Pipeline:** `pipeline/entrypoint.sh` →
     `scripts/run_offline_unified_pipeline.py` → adapters/mergers.
4. Cross-check contracts instead of assuming them:
   - API routes vs Flutter calls:
     `grep -rn "api/" frontend/lib/services`
   - Flutter compatibility keys, especially `kali_wsl`:
     `grep -rn "kali_wsl" api frontend/lib frontend/test`
   - Compose services, ports, and mounts vs `README.md`/`RUNBOOK.md`:
     `docker compose config` (only when `config/api.env` exists; never overwrite it).
5. Inventory dependencies: `requirements-api.txt`, `requirements-dev.txt`,
   `requirements-api.lock.txt`, `requirements-dev.lock.txt`,
   `frontend/pubspec.yaml`, `frontend/pubspec.lock`.
6. Report every conflict as `path:line` with the expected vs observed value.

## Verified commands

These were executed in this environment (WSL Ubuntu, NetSentry worktree):

```bash
git status --short --branch
git diff --stat origin/main
grep -n "@app\." api/main.py
grep -rn "kali_wsl" api frontend/lib frontend/test
find frontend/lib -name "*.dart" | sort
docker compose config -q          # requires config/api.env
```

## Safety constraints

- Read-only: do not edit, build, start containers, or delete anything.
- Never read or print `config/api.env` or any secret.
- Never touch `/mnt/d/DockerData/NetSentry` or the original repository.
- Do not run `docker compose up`, `down`, `prune`, or any container change.
- If a check would affect existing Docker resources, skip it and ask.

## Expected evidence and final report

- A layer-by-layer map with entry points and file paths.
- A conflict table: `path:line`, expected, observed, impact.
- Dependency inventory with any drift between declared and locked files.
- Final short report stating what was verified, what was assumed, and what
  could not be checked.
