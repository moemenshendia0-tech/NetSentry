# Docker Build Reproducibility

This document records which Docker inputs are pinned, where each pin came from,
and what is deliberately not pinned yet. Python packages are handled separately
by `requirements-api.lock.txt` and `requirements-dev.lock.txt`; they are not
changed here.

## Pinned base and runtime images

Each digest below is the exact manifest referenced by the image used in the
verified NetSentry build. It was read from `docker image inspect` (`RepoDigests`)
and confirmed to be a real registry manifest with
`docker buildx imagetools inspect <ref>@<digest>` on 2026-12-08 (read-only; no
build, pull, or container).

| File | Reference | Digest | Why this value |
|---|---|---|---|
| `pipeline/Dockerfile:2` | `ubuntu:24.04` | `sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391` | The OS image the verified pipeline image was built from; same Ubuntu release as the WSL host |
| `kali-static/Dockerfile:2` | `kalilinux/kali-rolling` | `sha256:007d88a0c53beea522372fcb259cf07e2134e1fbeb10ac5dcfdaf2b56a3ee8cd` | Rolling tag is otherwise unpredictable; this is the verified Kali tool image |
| `compose.yaml` dashboard | `nginx:alpine` | `sha256:7fc0fb4af7bf006aeb31aea88069976060f8f0a0a86b667126742cc17f4e31ae` | Verified dashboard image; `wget`, `curl`, `nc`, and busybox confirmed present in its layers |
| `compose.rita.yaml` mongo | `mongo:4.4` | `sha256:4be76f674fc4b27859816811b8baa3c51830eb1dbf4ca81a51e26b79edd662ef` | The preserved RITA dump's compatible version; end-of-life but unchanged |

### Known exception: `python:3.12-slim`

`api/Dockerfile:1` keeps the tag because the local image has **no `RepoDigests`**
entry, so the manifest digest of the tested base cannot be proven. The registry
currently resolves the tag to
`sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`
(index; checked 2026-12-08). Pin it at the next approved build after confirming
the API tests pass with that exact base.

All four pinned references are index/manifest-list digests, verified to
include `linux/amd64` (the build host) plus the Arm variants and other
platforms each publisher provides, so they are valid for every architecture in
the index rather than for one platform only.

## Apt packages

The base-image digest freezes the starting filesystem, but `apt-get` still
resolves packages from live repositories, so apt versions are not yet fully
reproducible.

What is in place:

- Every install uses `--no-install-recommends` and cleans `/var/lib/apt/lists`.
- Each pipeline and Kali image now records the exact installed package set at
  build time:

  ```
  /usr/share/netsentry-apt-versions.txt
  ```

  generated with `dpkg-query -W -f='${Package}=${Version}\n'`.

This is **recording, not pinning**: apt still installs whatever the repositories
resolve at build time. The file makes the resolved versions auditable and lets a
future approved build pin exactly what was tested.

Kali rolling remains a moving target even with the base digest pinned, because
`apt-get update` inside the build reads the rolling repositories. The digest
freezes the starting filesystem, not the apt resolution.

Why exact apt pins are not hard-coded yet:

- Ubuntu/Kali repositories rotate old versions out; a hard pin can break the
  build weeks later, and a wrong guess is worse than no pin.
- This phase did not permit a Docker build, so any pin would be unverified.

Recommended next step (requires an approved build): read
`/usr/share/netsentry-apt-versions.txt` from the new images, pin the security-
relevant packages (`suricata`, `zeek`, `yara`, `clamav`, `binutils`, `binwalk`,
`file`, `ssdeep`) to those exact versions, rebuild, and re-run the tests. For
full reproducibility use a dated snapshot archive
(`snapshot.ubuntu.com`/Kali snapshot) as the apt source instead of pinning
individual versions.

## Update procedure

1. Choose the new image version deliberately and record its digest from the
   registry (`docker buildx imagetools inspect`).
2. Update the reference in the Dockerfile or Compose file and this table.
3. Rebuild the RC images in an isolated project and run the Python, Kali,
   Flutter, Compose, and E2E checks.
4. Keep the old digest in Git history; never move a pin silently.

## What this does not cover

- Flutter SDK and Dart packages (handled by `frontend/pubspec.lock` and the
  pinned CI Flutter version).
- Python packages (handled by the two lock files).
- apt packages (see above).
- The Windows host, WSL distribution, and Docker Desktop versions.
