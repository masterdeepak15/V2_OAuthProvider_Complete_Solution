#!/usr/bin/env sh
# Consistent snapshot of the provider data into ./backups (safe while the app is running).
# Restore: stop the stack, then extract a .tgz into the volume (see CONNECT.md).
set -e
VOL="${DATA_VOLUME:-oauth_provider_data}"
OUT="${1:-$(pwd)/backups}"
TS="$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"
MSYS_NO_PATHCONV=1 docker run --rm -v "$VOL":/data:ro -v "$OUT":/backup alpine:3 sh -ec "
  apk add --no-cache sqlite >/dev/null
  mkdir -p /tmp/snap/keys
  sqlite3 /data/oauth_provider_v2.db \".backup /tmp/snap/oauth_provider_v2.db\"
  cp -r /data/keys/. /tmp/snap/keys/
  tar czf /backup/oauth-data-$TS.tgz -C /tmp/snap ." || { rm -f "$OUT/oauth-data-$TS.tgz"; echo "BACKUP FAILED" >&2; exit 1; }
echo "Backup written: $OUT/oauth-data-$TS.tgz  (keep it together with your .env: CONNECT_DATA_KEY and JWT_SIGNING_KEY)"
# Published retention (privacy policy): backups are kept for 30 days.
find "$OUT" -name 'oauth-data-*.tgz' -mtime +30 -delete
