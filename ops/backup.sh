#!/usr/bin/env bash
# Create a timestamped backup of project files and Docker images.
set -euo pipefail

# The archive contains config/api.env. Restrict everything this script creates
# to its owner. On Windows/DrvFs the POSIX mode may not be enforced: access is
# governed by Windows ACLs, so keep the backup directory out of shared folders.
umask 077

R="${NETSENTRY_ROOT:-/mnt/d/DockerData/NetSentry}"
TS=$(date -u +%Y%m%dT%H%M%SZ)
DEST="$R/backups/netsentry-backup-$TS"

mkdir -p "$R/backups"
mkdir -m 700 "$DEST"

cat > "$DEST/README-BACKUP.txt" <<'EOF'
NetSentry Docker backup.

project.tar.gz contains config/api.env, which is sensitive. Do not share this
backup. When present, images.tar contains the locally available API, pipeline,
Kali static-analysis, dashboard, MongoDB, and RITA one-shot base images.

The backup directory and files are created with owner-only permissions
(umask 077). On Windows/DrvFs the POSIX mode may not be enforced; protect the
folder with Windows ACLs and keep it out of shared or synced directories.

Restore-test with:
  cd <project-root>
  bash ops/restore-test.sh <this-directory>
EOF

echo "===== PROJECT ARCHIVE ====="
# Support both the historical deployment layout (app/, frontend-src/) and the
# repository layout (api/, scripts/, schemas/, frontend/).
FILES=(
  ./compose.yaml ./compose.rita.yaml ./RUNBOOK.md ./FINAL_MIGRATION_REPORT.md
  ./config ./ops ./kali-static ./pipeline
)
for item in api app scripts schemas requirements-api.txt \
            requirements-dev.txt requirements-dev.lock.txt \
            frontend frontend-src dashboard-web data rules; do
  if [ -e "$R/$item" ]; then
    FILES+=("./$item")
  fi
done

tar -czf "$DEST/project.tar.gz" \
  --exclude='./backups' \
  --exclude='./data/rita/mongo' \
  --exclude='*/__pycache__' \
  --exclude='./.git' \
  --exclude='./frontend/.dart_tool' \
  --exclude='./frontend/build' \
  --exclude='./frontend/.pub-cache' \
  --exclude='./frontend/.metadata' \
  --exclude='./frontend-src/.dart_tool' \
  --exclude='./frontend-src/build' \
  --exclude='./frontend-src/.idea' \
  --exclude='*.iml' \
  -C "$R" "${FILES[@]}"

echo "===== IMAGES ====="
IMAGES=()
for image in \
  netsentry-api:latest \
  netsentry-pipeline:latest \
  netsentry-kali-static:latest \
  nginx:alpine \
  mongo:4.4 \
  ubuntu:24.04; do
  if docker image inspect "$image" >/dev/null 2>&1; then
    IMAGES+=("$image")
  else
    echo "WARNING: image not present locally, skipping: $image" >&2
  fi
done
if [ "${#IMAGES[@]}" -gt 0 ]; then
  docker save -o "$DEST/images.tar" "${IMAGES[@]}"
else
  echo "WARNING: no images found; images.tar was not created" >&2
fi

echo "===== CHECKSUMS ====="
CHECK_FILES=(project.tar.gz README-BACKUP.txt)
if [ -f "$DEST/images.tar" ]; then
  CHECK_FILES=(project.tar.gz images.tar README-BACKUP.txt)
fi
( cd "$DEST" && sha256sum "${CHECK_FILES[@]}" > SHA256SUMS )

echo "===== PERMISSIONS ====="
# umask already applies on creation; set it explicitly for archives written by
# tools that may choose their own mode. A failure is a warning on DrvFs.
for f in "${CHECK_FILES[@]}" SHA256SUMS; do
  if ! chmod 600 "$DEST/$f" 2>/dev/null; then
    echo "WARNING: could not set mode 600 on $DEST/$f (DrvFs uses Windows ACLs)" >&2
  fi
done

ls -lh "$DEST"
echo
cat "$DEST/SHA256SUMS"
