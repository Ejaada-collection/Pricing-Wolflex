#!/bin/sh
# Run from the extracted project directory using an authorized backup job.
set -eu
umask 077
DEST="${1:?Usage: deploy/backup.sh /secure/backup/directory}"
mkdir -p "$DEST"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
NAME="wolflex-$STAMP.sqlite3.enc"
# Encrypted in app memory before writing to disk.
docker compose exec -T app python app.py backup "/app/data/$NAME"
trap 'docker compose exec -T app rm -f "/app/data/$NAME" >/dev/null 2>&1 || true' EXIT
docker compose cp "app:/app/data/$NAME" "$DEST/$NAME"
chmod 600 "$DEST/$NAME"
(cd "$DEST" && sha256sum "$NAME" > "$NAME.sha256")
# Retain key separately from backup; copy to protected independent storage and test restore.
