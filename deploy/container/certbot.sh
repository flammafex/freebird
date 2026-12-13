#!/bin/sh
# Obtains and renews the server Compose stack's certificates with certbot's webroot method.
# The proxy serves the webroot's ACME challenges over plain HTTP on port 80 and switches to HTTPS
# once every certificate exists. Settings come from the stack's .env file:
#   FREEBIRD_ACME_EMAIL   contact address for the ACME account (recommended)
#   FREEBIRD_ACME_SERVER  ACME directory URL; empty for Let's Encrypt
#   FREEBIRD_ACME=off     do not run certbot; provide certificates yourself
set -eu

CONF=/etc/freebird/freebird.conf
BIN=/usr/local/bin/freebird-privacy-pass-service
WEBROOT=/var/lib/letsencrypt
RETRY=${FREEBIRD_ACME_RETRY_SECONDS:-3600}
RENEW=${FREEBIRD_ACME_RENEW_SECONDS:-43200}

if [ "${FREEBIRD_ACME:-on}" = off ]; then
  echo "freebird-certbot: FREEBIRD_ACME=off; put certificates in /etc/letsencrypt/live/<name>/ yourself."
  exec sleep infinity
fi

names() {
  "$BIN" render-nginx "$CONF" |
    sed -n 's|^ *ssl_certificate /etc/letsencrypt/live/\([^/]*\)/fullchain\.pem;$|\1|p' | sort -u
}

set -- --non-interactive --agree-tos
if [ -n "${FREEBIRD_ACME_EMAIL:-}" ]; then
  set -- "$@" --email "$FREEBIRD_ACME_EMAIL"
else
  set -- "$@" --register-unsafely-without-email
fi
if [ -n "${FREEBIRD_ACME_SERVER:-}" ]; then
  set -- "$@" --server "$FREEBIRD_ACME_SERVER"
fi
# Only for tests against a local ACME server with a throwaway certificate.
insecure=
if [ "${FREEBIRD_ACME_INSECURE:-}" = 1 ]; then
  insecure=--no-verify-ssl
  set -- "$@" "$insecure"
fi

while :; do
  missing=0
  for name in $(names); do
    [ -s "/etc/letsencrypt/live/$name/fullchain.pem" ] && continue
    echo "freebird-certbot: requesting a certificate for $name"
    if ! certbot certonly "$@" --webroot -w "$WEBROOT" --cert-name "$name" -d "$name"; then
      echo "freebird-certbot: no certificate for $name yet; check that its DNS points here and port 80 is open. Retrying in $RETRY seconds." >&2
      missing=1
    fi
  done
  # Renewal reuses each certificate's saved settings and acts only within 30 days of expiry.
  certbot renew --non-interactive $insecure || true
  if [ "$missing" = 1 ]; then
    sleep "$RETRY"
  else
    sleep "$RENEW"
  fi
done
