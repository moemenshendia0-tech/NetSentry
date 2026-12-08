# NetSentry Kali static-analysis service

This container replaces the legacy `wsl.exe -d kali-linux` call used by the
API's `kali_static.py` module (`api/kali_static.py` in the repository layout,
`app/api/kali_static.py` in the deployment layout). It exposes one internal
HTTP endpoint and runs only the tools already referenced by the project's fixed
allowlist.

## Tools

| Tool | Package | Used for |
|---|---|---|
| `file` | `file` | file type |
| `strings` | `binutils` | bounded printable strings |
| `readelf` | `binutils` | ELF headers, sections, dynamic entries |
| `objdump` | `binutils` | file/private headers |
| `exiftool` | `libimage-exiftool-perl` | metadata |
| `yara` | `yara` | operator-supplied rules only |
| `ssdeep` | `ssdeep` | fuzzy hash |
| `clamscan` | `clamav` | local signature scan (no DB bundled) |
| `binwalk` | `binwalk` | bounded signature scan, no extraction |
| `capa` | not installed | reported unavailable, matching the previous Kali state |

## API

`GET /health` returns `{"status":"ok","backend":"docker-kali-static"}`.

`POST /inspect` with:

```json
{"relative_path": "netsentry_benign_fixture.elf", "expected_sha256": "..."}
```

The path is resolved under `KALI_STATIC_ANALYSIS_ROOT` (`/samples`). The service
rejects absolute paths, `..`, symlinks, non-regular files, empty files, and
files over 64 MiB. It verifies the SHA-256 before and after the run, executes a
fixed tool list with a 12-second per-tool timeout and a 24 KiB output cap, and
returns the same result shape that the API previously stored under
`static_analysis.results.kali_wsl`.

## Isolation

- Only attached to the `analysis` Docker network, which is `internal: true`
  (no external egress).
- No published ports.
- Runs as UID 10001, not root.
- Read-only root filesystem with a 64 MiB `nosuid` tmpfs at `/tmp`.
- Drops all Linux capabilities and sets `no-new-privileges`.
- Samples are mounted read-only.
- No sample is executed, extracted, uploaded, or downloaded.

## Limitations

- `clamscan` has no signature database in the image, so it reports
  `unavailable`. Refreshing signatures is intentionally out of scope.
- `capa` is not installed.
- YARA rules are operator-supplied through `KALI_YARA_RULES_DIR` and are not
  bundled.
