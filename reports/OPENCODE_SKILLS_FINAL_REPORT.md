# OpenCode Skills System for NetSentry — Final Report

- **Date:** 2026-12-08
- **Workspace:** `/home/<user>/projects/netsentry-phase2` (isolated worktree)
- **Source pack:** `C:\Users\<user>\Downloads\Codex_Skills_26_Pack.zip` (26 skills)
- **Target format:** OpenCode V2 project skills, `.opencode/skills/<skill-id>/SKILL.md`
- **Installed globally:** no. Nothing was written outside the worktree.

## 1. Original skills selected and why

All 26 `SKILL.md` files were read before reuse. Seven were used as general
sources, and one contributed a single general principle:

| Original skill | What was kept | What was dropped |
|---|---|---|
| `debug-failing-test` | Root-cause loop, minimal reproduction, fix, retest, remove debug artifacts | `console.log` TypeScript examples, VS Code project scope, "learnings" file conventions |
| `precommit-checks` | Mandatory final gate, review before commit, no skipping | `npm run lint/compile-tests/unittest`, ESLint/TypeScript tables, `git add -A && git commit` |
| `codebase-health-snapshot` | Structural mapping, hotspots, dependency/coupling review | The non-existent `analysis/` module and its `python -m analysis.snapshot` command |
| `cross-platform-paths` | Path normalization/comparison rules, platform differences, quoting paths | VS Code `Uri`, TypeScript examples, Python Environments extension specifics |
| `run-integration-tests` | Integration = component boundaries, prerequisites, interpret failures | `npm run compile/integration-test`, Mocha, `.vscode-test` |
| `run-e2e-tests` | Real end-to-end workflows, run smoke first, verify with evidence | npm scripts, VS Code extension launch, `.vscode-test` |
| `run-smoke-tests` | Fast first check in a real environment, clear pass/fail | npm/webpack/Mocha workflow |
| `python-environment-discovery` | Only the general idea of resolving the active Python environment | Poetry/Pipenv/conda/pyenv/VS Code registry tables (not part of NetSentry) |

## 2. Original skills excluded and why

| Group | Skills | Reason |
|---|---|---|
| Codex/Antigravity product guides | `customization-guide`, `platform-reference`, `conversation-management`, `task-progress-monitor`, `task-status-summary`, `work-overview`, `workflow-migration`, `workflow-orchestration`, `parallel-work-coordination`, `scheduled-automation`, `interactive-visuals`, `mcp-app-development`, `plugin-management`, `settings-migration`, `app-panel-navigation` | They describe Codex/Antigravity UI, threads, plugins, and MCP apps that do not exist in NetSentry; their tool names (`mcp__codex_*`) are unavailable here. |
| VS Code Python Environments extension | `settings-precedence`, `python-environment-discovery` (manager tables), `run-*` (npm/Mocha parts) | NetSentry is not a VS Code extension; no VS Code APIs, settings scopes, or npm scripts exist in it. |
| Not applicable language | `java-code-navigation` | NetSentry is Python + Flutter; there is no Java code or Maven/Gradle build. |
| Git/GitHub operations | `github-operations` | The requested skills must never perform Git operations automatically; remote/PR work is outside this phase. |

## 3. New skills created (8)

All are in `.opencode/skills/`, project-local:

| ID | Purpose |
|---|---|
| `netsentry-codebase-audit` | Map the repo, trace API/Flutter/Docker/pipeline contracts, report conflicts with `path:line` |
| `netsentry-debugging` | Smallest reproduction → root cause → minimal fix → related tests → remove debug artifacts |
| `netsentry-python-quality` | Python 3.12+, pinned locks, pytest, `pip check`, preserve `kali_wsl` and the WSL fallback |
| `netsentry-flutter-quality` | `flutter analyze`, `dart format`, `flutter test`, API compatibility and `kali_wsl` |
| `netsentry-docker-safety` | RC/Live separation, tag/name/port collision proof, UID 10001, mounts, destructive-command bans |
| `netsentry-e2e-validation` | API→Kali, Flutter→API, browser E2E, PASS/FAIL/NOT RUN honesty |
| `netsentry-precommit-review` | Diff and untracked-file review, secret/PCAP/dataset/build scan, never commits |
| `netsentry-cross-platform` | Windows/WSL/Linux/DrvFs, `wslpath`, UID/GID, ACL vs POSIX modes |

Each file contains: Purpose, When to use, Required context, Workflow,
Verified commands, Safety constraints, and Expected evidence and final report.
Every command was checked against this environment (for example `rg`, `tree`,
`shellcheck`, and `yq` are absent here, so the skills use `grep`, `find`, `stat`,
`jq`, `bash -n`, `sha256sum`, and the project's real test commands).

## 4. Install location and discovery

- Location: `/home/<user>/projects/netsentry-phase2/.opencode/skills/<id>/SKILL.md`
- OpenCode V2 discovers project skills in `.opencode/skills` (also compatibility
  paths `.claude/skills` and `.agents/skills`), searching from the current
  directory toward the root. Each directory containing `SKILL.md` is one skill;
  the ID is the directory name.
- Frontmatter uses `name` (display label) and `description` (used for routing).
  No Codex-specific metadata was copied as OpenCode configuration.

## 5. Compatibility verification results

| Check | Result |
|---|---|
| Frontmatter parses as YAML with `name` + `description` | PASS (8/8) |
| Skill IDs match `^[a-z0-9]+(-[a-z0-9]+)*$` and directory name | PASS (8/8) |
| Foreign-project references (`VS Code`, `npm`, `TypeScript`, `Antigravity`, `Codex`) | 0 matches |
| Destructive command strings | Only explicit prohibitions (`Never run ...`) |
| Secret-like patterns | None (the only matches are the secret-scan regex itself in `netsentry-precommit-review`) |
| Commands verified to exist in this environment | `grep`, `find`, `git`, `docker`, `flutter`, `dart`, `python3`, `pytest` (project venv), `curl`, `jq`, `stat`, `sha256sum`, `wslpath`, `bash`, `unzip` |
| Live load through the `skill` tool in this session | NOT VERIFIED — the running session's skill catalog predates these files and exposes no reload tool; `skill({id:"netsentry-codebase-audit"})` returned "Unable to load skill". Discovery format/location match the V2 documentation; a `/reload` or a new session is required. |

## 6. Actual usage commands

From the worktree (or any directory under it):

```
@netsentry-codebase-audit      # mention in a prompt to load a skill
@netsentry-docker-safety
```

Or have the agent load it by ID with the `skill` tool:

```json
{"id": "netsentry-debugging"}
```

Typical pairing:

- Bug: `netsentry-debugging` → `netsentry-python-quality` or `netsentry-flutter-quality`.
- Cross-layer change: `netsentry-codebase-audit` → `netsentry-e2e-validation`.
- Docker change: `netsentry-docker-safety` → `netsentry-cross-platform`.
- Release: `netsentry-precommit-review`.

## 7. Remaining limitations

1. The running session cannot load newly created skills until a `/reload` or a
   new session; this is a session-catalog limitation, not a format error.
2. The `opencode` CLI is not installed on PATH in WSL, so the skills could not
   be validated through a CLI command.
3. The skills are generic procedures; they do not bundle scripts. This is
   intentional: NetSentry commands already live in the repository.
4. Browser E2E guidance depends on the OpenCode browser tools being available
   in the session.
5. The pack's `INSTALL.md`, `Install-Skills.ps1`, and `skills-index.json` were
   not used: they are Codex-specific installers and were not executed.

## 8. Files created or modified

Created (8 skills):

```
.opencode/skills/netsentry-codebase-audit/SKILL.md
.opencode/skills/netsentry-cross-platform/SKILL.md
.opencode/skills/netsentry-debugging/SKILL.md
.opencode/skills/netsentry-docker-safety/SKILL.md
.opencode/skills/netsentry-e2e-validation/SKILL.md
.opencode/skills/netsentry-flutter-quality/SKILL.md
.opencode/skills/netsentry-precommit-review/SKILL.md
.opencode/skills/netsentry-python-quality/SKILL.md
```

Created (this report): `reports/OPENCODE_SKILLS_FINAL_REPORT.md`

Modified: none. No project source file, lock file, Dockerfile, Compose file, or
documentation was changed. The live deployment and the original repository were
not touched.

---

*Stopped after validation. No commit, push, merge, deploy, or cleanup was performed.*
