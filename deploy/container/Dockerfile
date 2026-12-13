# syntax=docker/dockerfile:1
# Freebird images, built from this checkout with the repository root as context. The compose files
# do this for you and pick a target:
#   server: the server stack in deploy/compose/ (docs/compose.md)
#   eval:   the local evaluation stack in deploy/container/compose.yaml (docs/evaluation.md)

# ---- Stage 1: build the Rust service and the loopback test client ----
FROM rust:1.95-bookworm AS rust-build
WORKDIR /src
# Copy only what the Cargo workspace and the embedded nginx template need.
COPY Cargo.toml Cargo.lock ./
COPY common ./common
COPY crypto ./crypto
COPY privacy_pass_service ./privacy_pass_service
COPY deploy/nginx ./deploy/nginx
# `--locked` stops the build if Cargo.lock would change.
RUN cargo build --release --locked \
      -p freebird-privacy-pass-service \
      --bin freebird-privacy-pass-service \
      --example loopback_client

# ---- Stage 2: build the browser demo ----
FROM node:26-bookworm-slim AS web-build
WORKDIR /src
# The demo imports the shared client from ../../../packages/freebird-client, so keep that relative layout.
COPY packages/freebird-client ./packages/freebird-client
WORKDIR /src/demo/web
COPY demo/web/package.json demo/web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY demo/web/build.mjs ./build.mjs
COPY demo/web/public ./public
COPY demo/web/src ./src
RUN npm run build

# ---- Stage 3: shared runtime (Ubuntu 26.04, the supported host OS) ----
# Its OpenSSL 3.5 provides the hybrid post-quantum TLS groups that the nginx template requires.
FROM ubuntu:26.04 AS runtime
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends nginx openssl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 # Remove the distribution's default site so that it does not claim port 80 from the rendered config.
 && rm -f /etc/nginx/sites-enabled/default \
 # Send the freebird nginx logs to the container's stdout and stderr.
 && mkdir -p /var/log/nginx /var/lib/letsencrypt \
 && ln -sf /dev/stdout /var/log/nginx/freebird-access.log \
 && ln -sf /dev/stderr /var/log/nginx/freebird-error.log

# Fixed UIDs and GIDs so that the named volumes and compose `user:` lines stay stable.
# Each role has its own user; the Origin never shares the Issuer's state.
RUN groupadd --system --gid 910 freebird-issuer \
 && useradd --system --uid 910 --gid 910 --home-dir /var/lib/freebird-issuer --no-create-home --shell /usr/sbin/nologin freebird-issuer \
 && groupadd --system --gid 911 freebird-origin \
 && useradd --system --uid 911 --gid 911 --home-dir /var/lib/freebird-origin --no-create-home --shell /usr/sbin/nologin freebird-origin \
 # Mode 0700 and owner: Docker copies this ownership into new named volumes on first mount.
 && install -d -o freebird-issuer -g freebird-issuer -m 0700 /var/lib/freebird-issuer \
 && install -d -o freebird-origin -g freebird-origin -m 0700 /var/lib/freebird-origin

COPY --from=rust-build /src/target/release/freebird-privacy-pass-service /usr/local/bin/freebird-privacy-pass-service
COPY --from=rust-build /src/target/release/examples/loopback_client /usr/local/bin/freebird-loopback-client
COPY --from=web-build /src/demo/web/dist /var/www/freebird-demo

# ---- Target `server`: the server stack, with certbot for certificates ----
FROM runtime AS server
RUN apt-get update \
 && apt-get install -y --no-install-recommends certbot \
 && rm -rf /var/lib/apt/lists/* \
 && install -d -o root -g root -m 0700 /var/backups/freebird \
 # nginx's workers read ACME challenges from here, so it must be traversable, as certbot makes it.
 && install -d -o root -g root -m 0755 /var/lib/letsencrypt
# doctor reads this to give Compose commands in its hints instead of systemd ones.
ENV FREEBIRD_COMPOSE=1
COPY --chmod=0755 deploy/container/server-init.sh /usr/local/bin/freebird-server-init
COPY --chmod=0755 deploy/container/serve.sh /usr/local/bin/freebird-serve
COPY --chmod=0755 deploy/container/proxy.sh /usr/local/bin/freebird-proxy
COPY --chmod=0755 deploy/container/certbot.sh /usr/local/bin/freebird-certbot
CMD ["freebird-privacy-pass-service", "help"]

# ---- Target `eval` (the default): the local evaluation stack ----
FROM runtime AS eval
COPY deploy/container/freebird.conf /etc/freebird/freebird.conf
COPY --chmod=0755 deploy/container/init.sh /usr/local/bin/freebird-init

# No default command: each compose service states its own command. `init` is the one-shot setup step.
CMD ["freebird-privacy-pass-service", "--help"]
