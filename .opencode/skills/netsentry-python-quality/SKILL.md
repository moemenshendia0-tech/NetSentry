---
name: NetSentry Python Quality
description: Keep NetSentry's Python API and pipeline correct, tested, and reproducible on Python 3.12+, using the pinned dependency locks and preserving Kali/API compatibility.
---

# NetSentry Python Quality

## Purpose

Protect the Python side of NetSentry (FastAPI in `api/`, pipeline and adapters in
`scripts/`, tests in `tests/`) while keeping dependency resolution reproducible.

## When to use

- Editing `api/`, `scripts/`, `tests/`, `schemas/`, or Python requirement files.
- Reviewing a Python change or a failing Python test.
- Checking that an environment matches the project's locked dependencies.

## Required context

- Python 3.12 or later (the Docker API image is 3.12; CI covers 3.12 and 3.14).
- An activated project virtualenv (`.venv`) or an interpreter where
  `requirements-dev.lock.txt` is installed.
- The worktree path; never the live deployment.

## Workflow

1. Check the interpreter and environment:
   - `python --version`
   - `python -m pip check`
2. Ensure dependencies come from the lock, never an ad-hoc upgrade:
   - `python -m pip install -r requirements-dev.lock.txt`
   - Regenerate locks only after a reviewed change and explicit approval:
     install `requirements-dev.txt`, then
     `python -m pip freeze > requirements-dev.lock.txt`.
   - The API image installs `requirements-api.lock.txt` with `--no-deps`
     (`api/Dockerfile`).
3. Run the full suite, then the focused modules:
   - `python -m pytest -q`
   - `python -m pytest -q tests/test_kali_static.py tests/test_alerts_api.py`
4. For review-only runs that must not write caches:
   - `PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider`
5. Guard the API/Kali contract:
   - `grep -n "kali_wsl" api/main.py`
   - `grep -n "sample_sha256_before\|sample_sha256_after" api/kali_static.py`
   - The WSL fallback must remain when `KALI_STATIC_SERVICE_URL` is unset.
6. If schemas changed, verify `schemas/` is still consistent with
   `api/malware_analysis.py` validation and the API tests.
7. Never point the API store at live runtime data:
   - `MALWARE_ANALYSIS_STORE_PATH=/tmp/<temp>/analyses.json`
   - `UNIFIED_ALERTS_PATH=/tmp/<temp>/alerts.json`

## Verified commands

```bash
python --version
python -m pip check
python -m pytest -q
python -m pytest -q tests/test_kali_static.py
PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider
grep -n "kali_wsl" api/main.py
```

## Safety constraints

- Work in the isolated worktree only.
- Never read `config/api.env`; never overwrite it.
- Never write tests or analysis output into the live deployment's `data/`.
- Do not upgrade dependencies without explicit approval.
- Do not weaken the Kali path checks, hash checks, timeouts, or output caps.

## Expected evidence and final report

- Interpreter version and `pip check` result.
- Full-suite and focused-test results (counts, not claims).
- The lock files used and whether they changed.
- Confirmation that `kali_wsl` and the WSL fallback remain intact.
