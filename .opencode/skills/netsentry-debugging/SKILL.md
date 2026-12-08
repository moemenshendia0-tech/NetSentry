---
name: NetSentry Debugging
description: Find the root cause of a NetSentry failure with the smallest reproduction, fix it, re-run the related tests, and remove all debug artifacts before finishing.
---

# NetSentry Debugging

## Purpose

Diagnose a real NetSentry failure from its root cause, with a minimal and
evidence-backed fix, and leave the tree free of debugging leftovers.

## When to use

- A pytest test, Flutter test, API request, pipeline command, or Compose
  startup fails.
- A bug appears only in the Docker deployment or only on one platform.
- A failure's cause is unclear or is being guessed.

## Required context

- The exact failing command and its full output (not a summary).
- The affected layer: API (`api/`), Flutter (`frontend/`), Docker (`compose*.yaml`,
  Dockerfiles), or pipeline (`scripts/`, `pipeline/`).
- Whether the reproduction needs Docker resources (ask before starting any).

## Workflow

1. Capture the symptom verbatim: command, exit code, traceback, timestamp.
2. Reproduce at the smallest scope:
   - `python -m pytest -q tests/test_kali_static.py::test_name -x --tb=long`
   - `flutter test test/malware_intelligence_screen_test.dart`
   - `docker compose config -q` (configuration errors first; never restart a
     live stack to reproduce)
3. Read the failing test and the source it covers before changing anything.
4. Instrument temporarily (print/logging/pdb) only to locate the divergence;
   prefer `--tb=long` and `-s` over adding code.
5. State the root cause in one sentence and check competing explanations
   (version drift, stale lockfile, DrvFs permissions, stale container image,
   missing runtime data).
6. Apply the smallest fix that addresses the cause, not the symptom.
7. Re-run in this order: the failing test, the related module, the full suite
   when affordable.
   - `python -m pytest -q`
   - `cd frontend && flutter analyze && flutter test`
8. Remove every debug artifact and verify:
   - `git diff` contains no prints, `pdb`, `breakpoint()`, TODO, or temporary
     variables.
   - `git diff --check`

## Verified commands

```bash
python -m pytest -q tests/test_kali_static.py -x --tb=long
python -m pytest -q
cd frontend && flutter analyze && flutter test
docker compose config -q
git diff --check
```

## Safety constraints

- Work only in the isolated worktree; never modify the live deployment or the
  original repository.
- Do not stop, restart, rebuild, or remove containers to reproduce a bug
  without explicit approval.
- Never read or print `config/api.env` or any secret.
- Never delete backups, datasets, PCAPs, volumes, or evidence.
- Do not keep debug logging in the final diff.

## Expected evidence and final report

- Reproduction command and captured output.
- Root cause statement with `path:line`.
- The minimal diff of the fix.
- Before/after test results.
- Confirmation that no debug artifacts remain.
