#!/bin/sh
# Runs nginx for the server Compose stack. Until a certificate exists for every TLS name in the
# rendered site, it serves only the plain-HTTP blocks, which answer ACME challenges. It checks
# again every FREEBIRD_PROXY_CHECK_SECONDS (300 by default) and reloads nginx when the site
# or a certificate changes, so new and renewed certificates take effect without a restart.
set -eu

CONF=/etc/freebird/freebird.conf
BIN=/usr/local/bin/freebird-privacy-pass-service
SITE=/etc/nginx/conf.d/freebird.conf
INTERVAL=${FREEBIRD_PROXY_CHECK_SECONDS:-300}

# The names whose certificates the full site needs, taken from the full rendering itself.
names() {
  "$BIN" render-nginx "$CONF" |
    sed -n 's|^ *ssl_certificate /etc/letsencrypt/live/\([^/]*\)/fullchain\.pem;$|\1|p' | sort -u
}

ready() {
  for name in $(names); do
    [ -s "/etc/letsencrypt/live/$name/fullchain.pem" ] && [ -s "/etc/letsencrypt/live/$name/privkey.pem" ] ||
      return 1
  done
}

render() {
  if ready; then
    "$BIN" render-nginx "$CONF"
  else
    "$BIN" render-nginx "$CONF" --http-only
  fi
}

# The rendered site plus the certificates it uses; any change calls for a reload.
fingerprint() {
  render
  for name in $(names); do
    cat "/etc/letsencrypt/live/$name/fullchain.pem" 2>/dev/null || true
  done
}

describe() {
  # shellcheck disable=SC2046 # Word splitting joins the names with single spaces.
  if ready; then echo "HTTPS for:" $(names); else echo "HTTP only, until certificates exist for:" $(names); fi
}

render > "$SITE"
nginx -t
echo "freebird-proxy: serving $(describe)"
nginx -g 'daemon off;' &
nginx_pid=$!
trap 'kill -TERM "$nginx_pid" 2>/dev/null; wait "$nginx_pid"; exit 0' TERM INT

last=$(fingerprint | sha256sum)
while kill -0 "$nginx_pid" 2>/dev/null; do
  sleep "$INTERVAL" &
  wait $! || true
  now=$(fingerprint | sha256sum) || continue
  [ "$now" = "$last" ] && continue
  cp "$SITE" "$SITE.previous"
  render > "$SITE"
  if nginx -t 2>/dev/null; then
    nginx -s reload
    last=$now
    echo "freebird-proxy: reloaded; serving $(describe)"
  else
    mv "$SITE.previous" "$SITE"
    nginx -t || true
    echo "freebird-proxy: the new site failed nginx -t; kept the previous one" >&2
  fi
done
wait "$nginx_pid"
