---
name: NetSentry Docker Safety
description: Review or operate NetSentry Docker assets without colliding with the live deployment, respecting RC/Live separation, UID 10001, mount permissions, and destructive-command bans.
---

# NetSentry Docker Safety

## Purpose

Make Docker-related work on NetSentry safe: never reuse the live deployment's
identities, never run destructive commands, and always prove isolation before
building or starting anything.

## When to use

- Editing `compose.yaml`, `compose.rita.yaml`, `ops/restore.compose.yaml`, or a
  Dockerfile.
- Building or smoke-testing an RC image.
- Reviewing ports, mounts, users, capabilities, or volumes.

## Required context

- Worktree path.
- Live deployment state: `docker ps` and the image IDs of the `netsentry-*` tags.
- Whether an RC override exists (`-p <project>`, alternate ports, `:rc` tags).

## Workflow

1. Record the live baseline (read-only):
   - `docker ps --format '{{.Names}}|{{.ID}}|{{.Image}}|{{.Status}}'`
   - `docker image inspect -f '{{.Id}}' netsentry-api:latest`
2. Read the compose files and Dockerfiles; list every
   `image:`, `container_name:`, and published port.
3. Prove there is no collision before building:
   - RC images must use new tags (`netsentry-api:rc`, ...).
   - RC containers must use new names.
   - Ports must be remapped and the base `ports:`/`volumes:` lists replaced
     with Compose `!override` (plain lists are appended, not replaced).
   - Project must be separate: `docker compose -p netsentry-rc ...`.
4. Validate configuration without starting anything:
   - `docker compose -p netsentry-rc -f compose.yaml -f <override> config -q`
5. Inspect the effective result before building:
   - `docker compose ... config | grep -E "published:|image:|container_name:"`
6. If a build/test is approved, use RC tags only, then verify live tags did not
   change:
   - `docker image inspect -f '{{.Id}}' netsentry-api:latest`
7. For any started RC container, verify user and mounts:
   - `docker inspect -f '{{.Config.User}}' <rc-container>`
   - `docker inspect -f '{{range .Mounts}}{{.Source}} RW={{.RW}}{{"\n"}}{{end}}' <rc-container>`
   - NetSentry's API image runs as UID 10001; live data must be mounted `ro`.
8. Stop only RC containers with the exact project and files. Never remove
   images, volumes, or networks.

## Verified commands

```bash
docker ps --format '{{.Names}}|{{.ID}}|{{.Image}}|{{.Status}}'
docker image inspect -f '{{.Id}}' netsentry-api:latest
docker compose -p netsentry-rc -f compose.yaml -f <override> config -q
docker compose -p netsentry-rc -f compose.yaml -f <override> config | grep -E "published:|image:|container_name:"
docker inspect -f '{{.Config.User}}' <rc-container>
docker inspect -f '{{range .Mounts}}{{.Source}} RW={{.RW}}{{"\n"}}{{end}}' <rc-container>
```

## Safety constraints

- Never run `docker compose down -v`, `docker system prune`, `docker volume rm`,
  or any image/container/network deletion.
- Never stop, restart, rebuild, or re-tag the live deployment's containers or
  images.
- Never mount live data read-write.
- Never start a build or container without explicit approval.
- Never read `config/api.env`.
- Do not delete RC resources after testing; leave them for review.

## Expected evidence and final report

- Live IDs and image tags before/after.
- Effective RC configuration (tags, names, ports, mounts).
- Build/test output.
- Confirmation that live state is unchanged, or the exact failure.
