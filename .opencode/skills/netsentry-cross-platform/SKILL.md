---
name: NetSentry Cross-Platform
description: Handle Windows, WSL, Linux, DrvFs, and Docker path/permission differences correctly in NetSentry, including UID/GID and file modes.
---

# NetSentry Cross-Platform

## Purpose

Prevent path and permission bugs when NetSentry spans the Windows host, WSL
Ubuntu, DrvFs mounts, and Linux containers.

## When to use

- A path is passed between Windows, WSL, and Docker.
- A file works in one location but not another.
- Permissions, ownership, or `chmod` behave unexpectedly.
- A bind mount is read-only or unwritable inside a container.

## Required context

- Where each path lives: Windows drive, WSL ext4 (`/home/...`), DrvFs
  (`/mnt/c`, `/mnt/d`), or inside a container.
- The process UID/GID on each side (`id`; container `docker inspect -f '{{.Config.User}}'`).

## Workflow

1. Identify the filesystem for every path:
   - `mount | grep -i drvfs`
   - `/mnt/d` is DrvFs; `/home/<user>` is the WSL ext4 filesystem.
2. Convert paths explicitly instead of concatenating:
   - `wslpath -w /mnt/d/DockerData/NetSentry` → `D:\DockerData\NetSentry`
   - `wslpath -u 'D:\DockerData\NetSentry'` → `/mnt/d/DockerData/NetSentry`
3. Inspect permissions rather than assuming:
   - `stat -c '%a %u %g %n' <path>`
   - DrvFs commonly reports `777` with synthetic ownership (`uid=1000`) unless
     metadata is enabled. Do not treat `chmod 600` as effective there; access is
     governed by Windows ACLs.
4. Check UID/GID across the boundary:
   - host: `id`
   - container: `docker inspect -f '{{.Config.User}}' <container>`
   - NetSentry's API image runs as UID 10001. On a native Linux host the store
     directory must be writable by 10001; on DrvFs it is permissive.
5. For bind mounts, verify the effective mode from inside the container:
   - `docker inspect -f '{{range .Mounts}}{{.Source}} RW={{.RW}}{{"\n"}}{{end}}' <container>`
6. In code, validate paths with `pathlib`/`PurePosixPath`: reject absolute paths,
   `..`, backslashes, NUL, symlinked components, non-regular files, and enforce
   size limits (see `api/kali_static.py` and `kali-static/server.py`).
7. Never assume Linux filesystem semantics apply to DrvFs, or vice versa.

## Verified commands

```bash
mount | grep -i drvfs
wslpath -w /mnt/d/DockerData/NetSentry
wslpath -u 'D:\DockerData\NetSentry'
stat -c '%a %u %g %n' <path>
id
docker inspect -f '{{.Config.User}}' <container>
docker inspect -f '{{range .Mounts}}{{.Source}} RW={{.RW}}{{"\n"}}{{end}}' <container>
```

## Safety constraints

- Never change live permissions or ownership; test corrections on a temporary
  copy only.
- Never `chmod -R` or `chown -R` the live deployment.
- Never read `config/api.env`; only `stat` it if permissions are in question.
- Do not modify WSL configuration or distributions.

## Expected evidence and final report

- The filesystem type and observed mode/owner for each relevant path.
- Path conversions used.
- Whether `chmod`/`chown` is effective there, with evidence.
- The code-level validation reviewed, with `path:line`.
