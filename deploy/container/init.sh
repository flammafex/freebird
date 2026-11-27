#!/bin/sh
# One-shot setup for the Freebird EVALUATION stack. The compose `init` service runs this as root.
# It makes a throwaway local CA and certificate, and it initializes state once.
# Nothing here is a production procedure. The CA private key is discarded after signing.
set -eu

CONF=/etc/freebird/freebird.conf
BIN=/usr/local/bin/freebird-privacy-pass-service
TLS=/etc/letsencrypt
CA="$TLS/freebird-eval-ca.pem"
ISSUER_STATE=/var/lib/freebird-issuer/state
ORIGIN_STATE=/var/lib/freebird-origin/state

# Create one leaf certificate that covers both names, and copy it into the paths nginx expects.
make_tls() {
  umask 077
  work=$(mktemp -d)
  # Remove the temporary directory, including the CA key, when the function exits.
  trap 'rm -rf "$work"' EXIT
  cd "$work"

  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout ca.key -out ca.pem -days 365 -subj "/CN=Freebird evaluation CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"

  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout leaf.key -out leaf.csr -subj "/CN=issuer.localhost"
  printf '%s\n' \
    "basicConstraints=critical,CA:FALSE" \
    "keyUsage=critical,digitalSignature" \
    "extendedKeyUsage=serverAuth" \
    "subjectAltName=DNS:issuer.localhost,DNS:origin.localhost" > leaf.ext
  openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -set_serial 1 \
    -days 365 -sha256 -extfile leaf.ext -out leaf.pem

  for host in issuer.localhost origin.localhost; do
    dir="$TLS/live/$host"
    mkdir -p "$dir"
    cp leaf.pem "$dir/fullchain.pem"
    cp leaf.key "$dir/privkey.pem"
    chmod 0644 "$dir/fullchain.pem"
    chmod 0600 "$dir/privkey.pem"
  done
  cp ca.pem "$CA"
  chmod 0644 "$CA"
  cd /
  rm -rf "$work"
  trap - EXIT
  echo "TLS: created a new evaluation CA and certificate for issuer.localhost and origin.localhost"
}

# Reuse existing TLS files so that a restart keeps the same CA.
if [ -s "$CA" ] \
  && [ -s "$TLS/live/issuer.localhost/fullchain.pem" ] && [ -s "$TLS/live/issuer.localhost/privkey.pem" ] \
  && [ -s "$TLS/live/origin.localhost/fullchain.pem" ] && [ -s "$TLS/live/origin.localhost/privkey.pem" ]; then
  echo "TLS: kept the existing evaluation CA and certificate"
else
  make_tls
fi

# Initialize both roles once. The state paths are the service defaults, which the config file does not override.
have_issuer=no
have_origin=no
[ -e "$ISSUER_STATE" ] && have_issuer=yes
[ -e "$ORIGIN_STATE" ] && have_origin=yes

if [ "$have_issuer" = no ] && [ "$have_origin" = no ]; then
  # Capture the summary. A failed `setup` makes this assignment fail, which stops the script under `set -e`.
  summary=$("$BIN" setup "$CONF")
  # Keep the summary (including the genesis key ID) but drop the host-only "Next steps:" block.
  printf '%s\n' "$summary" | sed '/^Next steps:/,$d'
elif [ "$have_issuer" = yes ] && [ "$have_origin" = yes ]; then
  echo "state: both roles are already initialized; kept them"
else
  # Do not reset anything. A half-initialized volume needs a person to decide what to do.
  echo "error: only one state directory exists (issuer: $have_issuer, origin: $have_origin)." >&2
  echo "error: remove the freebird-eval volumes with 'docker compose down -v' to start over." >&2
  exit 1
fi

cat <<'EOF'

Next steps (evaluation only):
  1. Fetch the CA into a file on the host:
       docker compose -f deploy/container/compose.yaml exec -T proxy cat /etc/letsencrypt/freebird-eval-ca.pem > freebird-eval-ca.pem
  2. Make one single-use invitation (the Issuer's own user writes it; keep it private):
       (umask 077; docker compose -f deploy/container/compose.yaml exec -T issuer freebird-privacy-pass-service provision-live /var/lib/freebird-issuer/state) > invitation.txt
  3. Run the in-stack client with that invitation (the invitation is consumed):
       docker compose -f deploy/container/compose.yaml exec -T proxy freebird-loopback-client --tls-ca /etc/letsencrypt/freebird-eval-ca.pem --connect 127.0.0.1 https://issuer.localhost:8443/ https://origin.localhost:8443/ < invitation.txt
  4. Open the demo: https://origin.localhost:8443/ (import freebird-eval-ca.pem into your browser first).
EOF
