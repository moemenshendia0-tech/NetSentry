---
name: NetSentry Precommit Review
description: Review the NetSentry Git diff and untracked files before a human commit, blocking secrets, PCAPs, datasets, runtime files, and build artifacts; never commits.
---

# NetSentry Precommit Review

## Purpose

Be the last gate before a human commit: verify exactly what would enter the
repository and refuse anything sensitive, generated, or unintended.

## When to use

- Before any commit or release.
- After finishing a change and before handing it to the user.
- When reviewing a staged diff.

## Required context

- Worktree path and branch.
- Whether changes are staged (`git diff --cached`) or only unstaged.

## Workflow

1. Show the state:
   - `git status --short --branch`
2. Check whitespace and mode errors:
   - `git diff --check`
   - `git diff --summary`
3. Review every tracked change, not just filenames:
   - `git diff` (unstaged) and `git diff --cached` (staged)
4. Inventory every untracked file with size and mode:
   - `git ls-files --others --exclude-standard | sort`
   - `git ls-files --others --exclude-standard | xargs -d '\n' stat -c '%a %s %n'`
5. Block sensitive or generated content by name:
   - `git ls-files | grep -E '(^|/)(api\.env$|.*\.pem$|.*\.key$|.*\.pcap(ng)?$|suricata\.rules$|.*\.pyc$)'`
   - same check over untracked files.
6. Scan for secret-like patterns (never print matched values):
   - `git diff origin/main | grep -cEi "AUTH_KEY=|PASSWORD=|SECRET=|TOKEN=|BEGIN .*PRIVATE KEY"`
   - repeat over each untracked file.
7. Confirm ignored runtime/build output is not force-added:
   - `git status --ignored --short | head`
8. Verify test evidence exists for the change; do not accept "tests pass" without
   recorded output.
9. Hand over a checklist. Never run `git add`, `git commit`, or `git push`.

## Verified commands

```bash
git status --short --branch
git diff --check
git diff --summary
git ls-files --others --exclude-standard | sort
git ls-files | grep -E "(^|/)(api\.env$|.*\.pem$|.*\.key$|.*\.pcap(ng)?$|suricata\.rules$|.*\.pyc$)"
git diff origin/main | grep -cEi "AUTH_KEY=|PASSWORD=|SECRET=|TOKEN=|BEGIN .*PRIVATE KEY"
```

## Safety constraints

- Never commit, stage, push, merge, or deploy.
- Never read or print `config/api.env` or a secret value.
- Never delete or "clean" untracked files; report them.
- Never touch the original repository's uncommitted work.

## Expected evidence and final report

- Diff statistics and the full file inventory.
- The sensitive-content scan results (counts only).
- Any concern with `path:line`.
- A clear checklist: ready to commit / blocked with reasons.
