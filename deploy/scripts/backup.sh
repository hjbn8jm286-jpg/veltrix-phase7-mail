#!/usr/bin/env bash
# Backup mail SQLite database and mail-secure material. Does not stop Caddy.
set -euo pipefail

DATA_DIR="${VF_DATA_DIR:-/var/lib/cartaiv}"
DEST_ROOT="${1:-/var/backups/cartaiv}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DEST="${DEST_ROOT}/${STAMP}"

install -d -m 0750 "$DEST"

if [[ -f "${DATA_DIR}/mail.sqlite3" ]]; then
  if command -v sqlite3 >/dev/null 2>&1; then
    sqlite3 "${DATA_DIR}/mail.sqlite3" ".backup '${DEST}/mail.sqlite3'"
  else
    cp -a "${DATA_DIR}/mail.sqlite3" "${DEST}/mail.sqlite3"
  fi
fi

if [[ -d "${DATA_DIR}/mail-secure" ]]; then
  tar -C "$DATA_DIR" -czf "${DEST}/mail-secure.tar.gz" mail-secure
fi

echo "backup written to ${DEST}"
