---
name: NetSentry Flutter Quality
description: Keep the NetSentry Flutter dashboard analyzable, formatted, tested, and compatible with the API, especially the kali_wsl response key.
---

# NetSentry Flutter Quality

## Purpose

Protect the Flutter Web dashboard in `frontend/` from lint, formatting, test,
and API-compatibility regressions.

## When to use

- Editing anything under `frontend/lib` or `frontend/test`.
- Reviewing a Dart/Flutter change or a failing widget test.
- Checking the dashboard against a changed API response.

## Required context

- `frontend/` directory.
- Flutter 3.50.1 / Dart 3.14.0 (the verified environment) or a compatible SDK.
- The API base URL relevant to the task:
  - default `http://127.0.0.1:8000` (`frontend/lib/services/api_client.dart`),
  - override with `--dart-define=API_BASE_URL=...`.

## Workflow

1. Resolve dependencies from the committed lock:
   - `cd frontend`
   - `flutter pub get --enforce-lockfile`
2. Analyze before testing:
   - `flutter analyze`
3. Check formatting, and only then apply it if intended:
   - `dart format --output=none --set-exit-if-changed lib test`
   - `dart format lib test` (only for files that are meant to change)
4. Run tests:
   - `flutter test`
   - `flutter test test/malware_intelligence_screen_test.dart` for one file.
5. Verify API compatibility, especially the Kali result key:
   - `grep -rn "kali_wsl" lib test`
   - The screen must keep reading `results['kali_wsl']`.
   - Check the client against the real route shape in `api/main.py`.
6. Optional isolated web build (never into `dashboard-web/`):
   - `flutter build web --release --output=/tmp/<unique-dir>/web \`
     `  --dart-define=API_BASE_URL=http://127.0.0.1:8000`
7. Serve only from the temporary directory if needed; never replace the live
   dashboard.

## Verified commands

```bash
cd frontend
flutter pub get --enforce-lockfile
flutter analyze
dart format --output=none --set-exit-if-changed lib test
flutter test
flutter build web --release --output=/tmp/<unique-dir>/web --dart-define=API_BASE_URL=http://127.0.0.1:18100
```

## Safety constraints

- Never overwrite `dashboard-web/` or the live dashboard.
- Never start or stop the live dashboard container.
- Do not edit `pubspec.lock` by hand or upgrade packages without approval.
- Do not remove or rename `kali_wsl`; the API and tests depend on it.
- Keep generated build and `.dart_tool` output out of Git.

## Expected evidence and final report

- `flutter analyze`, format, and test results with counts.
- Confirmation that `kali_wsl` is still read by the UI.
- Build output path (temporary only) if a build was run.
- Any skipped check with the exact reason.
