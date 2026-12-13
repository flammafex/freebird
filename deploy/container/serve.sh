#!/bin/sh
# Starts one Freebird role in the server Compose stack once serving is enabled.
# The operator creates config/serving-enabled on the host after checking the deployment, and
# removes it before a restore, so that nothing starts a half-restored role. This is the
# container counterpart of the systemd units' ConditionPathExists=/etc/freebird/serving-enabled.
set -eu

role=${1:?usage: freebird-serve issuer|origin}
case "$role" in
  issuer | origin) ;;
  *) echo "freebird-serve: unknown role $role" >&2; exit 2 ;;
esac

marker=/etc/freebird/serving-enabled
if [ ! -e "$marker" ]; then
  echo "freebird-serve: $role waits for serving-enabled in the config directory." >&2
  echo "freebird-serve: run './freebird doctor', then 'touch config/serving-enabled' on the host." >&2
  while [ ! -e "$marker" ]; do
    sleep 5
  done
  echo "freebird-serve: serving-enabled exists; starting the $role." >&2
fi
exec /usr/local/bin/freebird-privacy-pass-service "serve-$role" --config /etc/freebird/freebird.conf
