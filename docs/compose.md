# Deploy with Docker Compose

This guide runs an Issuer and an Origin on one server with Docker Compose. The
stack gets its own Let's Encrypt certificates, serves HTTPS through nginx, and
keeps each role in its own container, user, and volume. If you would rather use
systemd directly, the [server guide](deployment.md) sets up the same pieces
without Docker. Both are supported.

Freebird is experimental and has had no independent security review. Do not use
it to protect anything real yet.

```text
internet ── 80, 443 ── proxy (nginx) ── loopback ── issuer   (its own volume)
                         │                      └── origin   (its own volume)
                         └── certbot (certificates)
```

## 1. Prepare the server

You need:

- **Docker Engine with the Compose plugin** (`docker compose version` works).
  Nothing else is installed on the host. The image builds from this checkout,
  because no image is published until an independent review allows releases.
- **Two DNS names that point to the server**, one for the Issuer and one for the
  Origin, such as `issuer.example.org` and `origin.example.org`, without a port.
- **Ports 80 and 443** open to the internet. Let's Encrypt checks port 80.
- **Separate storage for backups**, such as a second volume, that a snapshot of
  the server does not include. [Backup and recovery](recovery.md) explains why.

Anyone who controls the Docker daemon controls every container and volume, so
treat access to the `docker` group like root access. Use a single-tenant server.

## 2. Configure

From a checkout of this repository:

```sh
git clone https://github.com/flammafex/freebird.git
cd freebird/deploy/compose
cp env.example .env
mkdir config && cp freebird.conf.example config/freebird.conf
```

Edit two files:

- **`.env`**: set `FREEBIRD_BACKUP_DIR` to a directory on your backup storage,
  and `FREEBIRD_ACME_EMAIL` to receive certificate expiry warnings.
- **`config/freebird.conf`**: set `issuer_name` and `origin_name`. To protect a
  site that you already run, or to enable the puzzle or app admission, add the
  options from
  [`deploy/freebird.conf.example`](https://github.com/flammafex/freebird/blob/main/deploy/freebird.conf.example).
  Paths in this file are paths inside the containers; keep the defaults.

## 3. Start

```sh
docker compose up -d --build
docker compose logs init
```

The first build takes several minutes. Then the stack:

1. initializes both roles once, as `setup` does, and writes the first backup to
   `FREEBIRD_BACKUP_DIR`;
2. starts nginx on port 80 only, so that certbot can prove that it controls your
   names;
3. obtains a certificate for each name, after which nginx switches to the full
   HTTPS site within five minutes.

Watch the certificates arrive with `docker compose logs -f certbot proxy`. The
proxy prints `serving HTTPS for: ...` when it is done. If certbot cannot get a
certificate, it says why and tries again every hour; the usual cause is a DNS
record that does not point to this server yet.

## 4. Check, then start serving

The Issuer and Origin wait until the file `config/serving-enabled` exists, so
that nothing serves before you have checked it:

```sh
./freebird doctor --public
touch config/serving-enabled
./freebird doctor --public
```

Before the file exists, `doctor` reports that the Issuer and Origin are not
running, and nothing else should fail. Within five seconds of creating it, both
start, and the second `doctor` should end with `0 failures`.
[Troubleshooting](troubleshooting.md) explains any other result.

`./freebird` is a short shell script in this directory. Each of its commands is
one `docker compose` command that you can read in the script, and `./freebird
help` lists them.

## 5. Admit a user and spend a token

```sh
(umask 077; ./freebird provision > invitation)
docker compose exec -T proxy freebird-loopback-client \
  --tls-ca /etc/ssl/certs/ca-certificates.crt --connect 127.0.0.1 \
  https://issuer.example.org/ https://origin.example.org/ < invitation
rm invitation
```

Expect `issuance: 200; redemption: 200; replay: 401; invitation retry: 403`: the
token worked once, its second use was refused, and the spent invitation could not
buy another. The client runs inside the proxy container and prints only status
codes.

Your server now issues and accepts tokens. [Protect a service](protect-a-service.md),
[app admission](app-admission.md), and the [puzzle](demo.md) explain how users
get tokens; run their commands with `./freebird issuer <command>` or
`./freebird run <command>` instead of `runuser`.

## Maintain it

Add three lines to root's crontab (`crontab -e`), with your checkout's path:

```text
10 * * * *   /opt/freebird/deploy/compose/freebird retire
0  6 * * *   out=$(/opt/freebird/deploy/compose/freebird doctor) || echo "$out"
0  4 1 1,4,7,10 *   /opt/freebird/deploy/compose/freebird rotate
```

| Line | Does | Like the systemd unit |
| --- | --- | --- |
| `retire`, hourly | When a key change has happened, stops the Issuer and Origin for a few seconds, removes old private keys, writes a backup, prints what it did, and starts them again. Otherwise it prints nothing. | `freebird-retire.timer` |
| `doctor`, daily | Prints the findings only when something failed, so cron mails you then. | `freebird-doctor.timer` |
| `rotate`, quarterly (optional) | Schedules a new signing key without stopping anything. The Origin installs it from the Issuer's directory. | `freebird-rotate.timer` |

Certificates renew by themselves: certbot checks twice a day, and the proxy
reloads nginx when a certificate changes. [Maintain a deployment](maintenance.md)
explains rotation, monitoring, and what neglect costs; the counters and hourly
summaries are in `docker compose logs issuer origin`.

### Upgrade

```sh
git pull
docker compose build
./freebird doctor
docker compose up -d
```

`./freebird doctor` runs in a container from the new image, so it reads the state
the way the new services will. If it reports `this binary cannot use this state`,
do not run `up`: the running containers keep the old image until you do.

### Change the configuration

Edit `config/freebird.conf`, run `./freebird doctor` to see whether the services
will accept it, then run `docker compose restart`. The proxy renders nginx from
the same file on restart. Names cannot change after the first start.

### Back up and restore

The backups in `FREEBIRD_BACKUP_DIR` are cold copies of both roles' state, taken
while they were stopped, with a catalog of every key. To restore, follow
[Backup and recovery](recovery.md) with these substitutions:

- Disable serving with `rm config/serving-enabled` and stop both roles with
  `docker compose stop issuer origin`.
- Run the guide's commands in a root shell that has both roles' state and the
  backups mounted: `docker compose run --rm --entrypoint bash tools`. There the
  state is in `/var/lib/freebird-issuer/state` and `/var/lib/freebird-origin/state`,
  the backups are in `/var/backups/freebird`, and `freebird-privacy-pass-service`,
  `runuser`, and `python3` are available. Copy `scripts/recovery-catalog.py` into
  your backup directory first to run the guide's catalog checks there.
- Create `config/serving-enabled` again only after the guide's checks pass.

The automated test covers backups, restarts, and recreating the containers, but
not a restore in the stack.

`docker compose down` keeps every volume. `docker compose down -v` deletes the
state, the certificates, and the signing keys; there is no undo.

## How the stack differs from the systemd setup

| | systemd ([server guide](deployment.md)) | Docker Compose (this guide) |
| --- | --- | --- |
| Install | Rust toolchain, nginx, certbot on the host | Docker only |
| Isolation | systemd sandbox per role | A container per role, with its own user, a read-only root file system, and no capabilities |
| Certificates | certbot on the host, with a deploy hook | The `certbot` service, reloaded by the proxy |
| Serving permission | `/etc/freebird/serving-enabled` | `config/serving-enabled` |
| Scheduled tasks | systemd timers | Three cron lines |
| State | `/var/lib/freebird-*` | Docker volumes |

## Bring your own certificates

To manage certificates outside the stack, set `FREEBIRD_ACME=off` and
`FREEBIRD_LETSENCRYPT` in `.env` to a host directory laid out like
`/etc/letsencrypt`, with `live/<name>/fullchain.pem` and `live/<name>/privkey.pem`
for each name. The proxy serves plain HTTP until both exist and picks up new or
renewed files within five minutes.

`scripts/test-compose-server.py` runs this guide against Pebble, a local ACME
server, in place of Let's Encrypt. Pebble validates each name with a real HTTP-01
challenge on port 80, as Let's Encrypt does. The test then covers the serving
gate, a token, rotation, backup, restarts, and recreating the containers.
