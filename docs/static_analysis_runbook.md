# Static Analysis Runbook

## Purpose and safety boundary

**Evidence location:** The sample and captured evidence described here remain in the separate Kali workspace, under its `samples/`, `evidence/`, `metadata/`, and `reports/` directories. They are not present in the main Git repository. Run the commands in this document from the Kali workspace root, not from the main repository. This repository contains this runbook and the accompanying reports only.


This runbook documents a read-only static workflow for the synthetic ELF
fixture at `samples/synthetic/safe_elf_demo`. It does not require executing the
sample. **Do not invoke the ELF as a command, pass it to a shell, or otherwise
run it.** Do not modify the source or sample. Do not install packages or
download rules. Keep new output in new files; never redirect over existing
evidence.

## Existing state

The Kali workspace contains captured `readelf`, `objdump`, `strings`, `nm`,
`rabin2`, and `checksec` results under `evidence/static_analysis/`, along with
older metadata under `metadata/`. pyelftools 0.33 and YARA 4.5.8 were present
in the recorded environment inventory. The original workspace manifest is `hashes/workspace_sha256_manifest.txt` inside the Kali workspace; preserve it there.

## Read-only checks

From the workspace root, obtain hashes and identify the file without executing
it:

```sh
sha256sum samples/synthetic/safe_elf_demo samples/synthetic/safe_elf_demo.c
file samples/synthetic/safe_elf_demo
```

Inspect ELF structures using parsers:

```sh
readelf -hW samples/synthetic/safe_elf_demo
readelf -lW samples/synthetic/safe_elf_demo
readelf -SW samples/synthetic/safe_elf_demo
readelf -dW samples/synthetic/safe_elf_demo
readelf -sW samples/synthetic/safe_elf_demo
readelf -rW samples/synthetic/safe_elf_demo
readelf -nW samples/synthetic/safe_elf_demo
strings -a -n 4 samples/synthetic/safe_elf_demo
```

For reproducible evidence, first select a new output filename and confirm it
does not exist. Capture command output only to that new file. Do not use an
existing evidence or metadata path as a redirection target.

## pyelftools summary

The generated structured output is
`evidence/static_analysis/20_pyelftools_summary.json`. It was produced by
parsing the ELF with the installed pyelftools package, not by loading the
sample. Validate JSON syntax and compare its `analysis.sha256` and header
counts with the subject and existing `readelf` evidence before relying on it.
Do not install or upgrade pyelftools if it is unavailable; record the
limitation instead.

The original generator script or exact invocation is not recoverable from the
preserved project files: no matching script or source was found. No matching
command was found in the available shell history either. The exact invocation
therefore cannot be documented without inventing it. The existing JSON was
left unchanged.

## Local YARA rule review

Review only locally available rule files. The recorded search locations were
the user's home directory, `/usr/share`, and `/opt`; the only result was the
Mimikatz/Windows-oriented `/usr/share/windows-resources/mimikatz/kiwi_passwords.yar`.
It was not suitable for this synthetic ELF. The documented scan status is
**not run**. If a future assessment finds an applicable local ruleset, review
its scope first, then scan the sample as data with the local YARA executable;
do not download rules. A no-match result would not prove the file benign.

The API's Kali action supports an optional reviewed rule directory through
`KALI_YARA_RULES_DIR`. No rules are bundled with the repository and no
directory is configured by default, so the tool reports `not_run`. When an
administrator configures a directory:

- it must be an absolute, non-symlinked directory readable by the backend
  (mounted into the Kali container, or visible to Kali WSL when the fallback is
  used);
- it may contain only regular `.yar` and `.yara` files, with a total size of
  at most 1 MiB and no empty files;
- YARA is then invoked as `yara --no-warnings <rule files> <sample>` through
  the same fixed allowlist, timeout, output cap, and hash check as the other
  tools.

Review every rule's provenance and licence before placing it there. Do not
download unreviewed rules and do not present a rule match as a malware verdict.
The repository's `tests/fixtures/yara/integration_test.yar` rule is explicitly
test-only and must not be used as a production detection rule.


## Interpretation and reporting

Separate directly observed values (hashes, ELF fields, strings, imports, and
tool outputs) from interpretations. State the method and limitations. A
missing indicator is not evidence that malicious behavior is absent. Do not
claim infection, C2, or compromise without corroborating evidence.

## Current evidence locations

The following paths are relative to the Kali workspace root. They are not
repository-relative paths and the files have not been copied into the main
repository.


- Raw static tool results: `evidence/static_analysis/00_*.txt` through
  `evidence/static_analysis/18_*.txt`.
- YARA rule review and status: `evidence/static_analysis/19_yara_scan.txt`.
- Structured ELF metadata: `evidence/static_analysis/20_pyelftools_summary.json`.
- Final assessment: `reports/final_static_analysis_report.md`.
- Evidence catalog: `reports/evidence_inventory.md`.
