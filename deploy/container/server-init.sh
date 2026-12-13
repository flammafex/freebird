#!/bin/sh
# One-shot setup for the server Compose stack. The `init` service runs this as root before the
# other services start. It initializes the roles that config/freebird.conf names, once, and takes
# the first backup when backup_dir is set. It never resets existing or partial state.
set -eu

CONF=/etc/freebird/freebird.conf
BIN=/usr/local/bin/freebird-privacy-pass-service
ISSUER_STATE=/var/lib/freebird-issuer/state
ORIGIN_STATE=/var/lib/freebird-origin/state

if [ ! -f "$CONF" ]; then
  echo "error: config/freebird.conf is missing on the host." >&2
  echo "error: copy deploy/compose/freebird.conf.example to config/freebird.conf and set your names." >&2
  exit 1
fi

# An Origin-only host has no Issuer state.
if grep -Eq '^[[:space:]]*roles[[:space:]]*=[[:space:]]*"origin"' "$CONF"; then
  if [ -e "$ORIGIN_STATE" ]; then
    echo "state: the Origin is already initialized; kept it"
    exit 0
  fi
  summary=$("$BIN" setup "$CONF")
  printf '%s\n' "$summary" | sed '/^Next steps:/,$d'
  exit 0
fi

have_issuer=no
have_origin=no
[ -e "$ISSUER_STATE" ] && have_issuer=yes
[ -e "$ORIGIN_STATE" ] && have_origin=yes

if [ "$have_issuer" = no ] && [ "$have_origin" = no ]; then
  # A failed setup makes this assignment fail, which stops the script under `set -e`.
  summary=$("$BIN" setup "$CONF")
  printf '%s\n' "$summary" | sed '/^Next steps:/,$d'
  cat <<'EOF'
Next steps:
  1. Wait for certificates: docker compose logs -f certbot proxy
  2. Check everything:      ./freebird doctor --public
  3. Start serving:         touch config/serving-enabled
EOF
elif [ "$have_issuer" = yes ] && [ "$have_origin" = yes ]; then
  echo "state: both roles are already initialized; kept them"
else
  echo "error: only one role's state exists (issuer: $have_issuer, origin: $have_origin)." >&2
  echo "error: inspect the volumes, or restore both roles as docs/recovery.md describes." >&2
  exit 1
fi
