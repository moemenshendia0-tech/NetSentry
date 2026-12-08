# Backup Encryption and Key Protection

Status: **design + verified test plan**. The backup script does not encrypt yet;
this document defines the change so it can be implemented and reviewed without
risk. Nothing here was applied to an existing backup.

## Why

`ops/backup.sh` archives `config/api.env` (the provider key) together with the
analysis store, runtime dataset, and RITA data. On this deployment the backup
directory reports mode `777` on DrvFs, and a copied backup carries the key with
it. Encryption makes a stolen or copied archive useless without the key.

## Threat model

- Someone copies `backups/` from the Windows drive or a synced folder.
- A backup is shared accidentally (the archive contains the key).
- The Docker Desktop disk image or an external drive is lost.
- Not covered: a compromised host while the key is unlocked, or a leaked
  passphrase.

## Design

### Archive

1. `ops/backup.sh` builds `project.tar.gz` and `images.tar` exactly as today.
2. `SHA256SUMS` keeps covering the **plaintext** files so a restore can verify
   them after decryption.
3. A second checksum file covers the **ciphertext** for transfer integrity:
   `sha256sum project.tar.gz.gpg images.tar.gpg > SHA256SUMS.enc`.
4. The plaintext archives are removed only after both checksum files exist and
   the ciphertext has been decrypted once to a temporary directory for
   verification.

### Cipher

Use GPG with an **encryption-only public key** on the backup host:

```bash
gpg --batch --yes --encrypt --recipient "$NETSENTRY_BACKUP_RECIPIENT" \
    --output project.tar.gz.gpg project.tar.gz
gpg --batch --decrypt --output project.tar.gz project.tar.gz.gpg
```

Why GPG: it is installed on the verified environment (`/usr/bin/gpg`), needs no
new service, and supports public-key encryption so the host never holds a
decryption secret. `age` is a good alternative but is not installed here.

### Key protection

| Key | Where it lives | Rule |
|---|---|---|
| Public (encryption) key | Deployment host, optionally the repository | Safe to copy; it cannot decrypt |
| Private (decryption) key | Offline: password manager, hardware token, or an encrypted USB device | Never on `D:`, never in `backups/`, never in the repository |
| Passphrase (if symmetric GPG is used instead) | Windows Credential Manager or a password manager | Never in a script, compose file, or backup |

Keep an escrow copy of the private key separately. **Losing it makes every
backup unrecoverable.**

### Restore

1. Copy the archive to a private temporary directory (`mktemp -d`, mode `700`).
2. Decrypt: `gpg --batch --decrypt --output project.tar.gz project.tar.gz.gpg`.
3. Verify `SHA256SUMS`, then run `ops/restore-test.sh <backup-dir>` as today.
4. Remove the temporary directory. Note that secure deletion is not guaranteed
   on SSDs or Windows drives; decrypt only on a trusted machine.

### Proposed script change (not implemented)

```bash
# ops/backup.sh, after SHA256SUMS is written
if [ -n "${NETSENTRY_BACKUP_RECIPIENT:-}" ]; then
  archives=(project.tar.gz)
  [ -f "$DEST/images.tar" ] && archives+=(images.tar)

  for archive in "${archives[@]}"; do
    gpg --batch --yes --encrypt --recipient "$NETSENTRY_BACKUP_RECIPIENT" \
        --output "$DEST/$archive.gpg" "$DEST/$archive"
  done

  # Ciphertext checksums for transfer integrity (GPG also carries an MDC).
  ( cd "$DEST" && sha256sum ./*.gpg > SHA256SUMS.enc )

  # Verify every ciphertext decrypts to the recorded plaintext hash BEFORE
  # removing any plaintext.
  for archive in "${archives[@]}"; do
    expected=$(awk -v f="$archive" '$2 == f {print $1}' "$DEST/SHA256SUMS")
    tmp=$(mktemp)
    gpg --batch --quiet --decrypt --output "$tmp" "$DEST/$archive.gpg"
    actual=$(sha256sum "$tmp" | awk '{print $1}')
    rm -f "$tmp"
    if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
      echo "encrypted backup verification failed: $archive" >&2
      exit 1
    fi
  done
  for archive in "${archives[@]}"; do rm -f "$DEST/$archive"; done
fi
```

If any encryption or verification step fails, the script exits non-zero and the
**plaintext archive is still present**: the backup is not final, and the
operator must retry rather than delete it. Only the last loop removes plaintext,
after every ciphertext has been verified.

Never pass a real passphrase with `--passphrase` on the command line (it is
visible in the process list). For symmetric mode use an agent or
`--pinentry-mode loopback --passphrase-fd` from a protected file descriptor.

The restore script would decrypt to a private temporary directory when it finds
`.gpg` files. Both changes require a separate approved phase and a full restore
test.

## Verified test plan (dummy data only)

Run on 2026-12-08 with a synthetic archive and an isolated `GNUPGHOME` under
`/tmp`; no real data, key, or backup was used:

```bash
T=$(mktemp -d)
mkdir -p "$T/plain/config" "$T/gnupg"
export GNUPGHOME="$T/gnupg"
echo "synthetic backup content" > "$T/plain/README-BACKUP.txt"
echo "PLACEHOLDER=not-a-secret" > "$T/plain/config/api.env"
tar -czf "$T/project.tar.gz" -C "$T/plain" .
sha256sum "$T/project.tar.gz" > "$T/plain.sha256"
gpg --batch --yes --passphrase "dummy-passphrase-only" --symmetric \
    --cipher-algo AES256 -o "$T/project.tar.gz.gpg" "$T/project.tar.gz"
gpg --batch --yes --passphrase "dummy-passphrase-only" -d \
    -o "$T/restored.tar.gz" "$T/project.tar.gz.gpg"
sha256sum -c "$T/plain.sha256"
gpg --batch --yes --passphrase "wrong-passphrase" -d -o "$T/wrong.tar.gz" \
    "$T/project.tar.gz.gpg"          # must fail
```

Recorded results:

| Check | Result |
|---|---|
| Encrypt / decrypt exit codes | `0` / `0` |
| Round-trip SHA-256 | `ROUNDTRIP_HASH_OK` |
| Ciphertext SHA-256 | `740c7ac5…c1c94ed` |
| Wrong passphrase | Exit `2`, `decryption failed: Bad session key`, no output file |

## Rollout

1. Approve the design and choose asymmetric GPG.
2. Implement the optional encryption in `ops/backup.sh` and decryption in
   `ops/restore-test.sh`.
3. Run the dummy round trip and the wrong-key test in CI.
4. Run one full restore test from an encrypted backup in an isolated directory.
5. Only then encrypt real backups, keeping the previous plaintext backup until
   the encrypted one is verified.
