# Operator experience audit

This audit measured how hard it was for a self-hoster to deploy, integrate, and
maintain Freebird, fixed what the measurements justified, and records what
remains hard. The target reader is an operator who can run a Linux server and a
reverse proxy but knows nothing about Privacy Pass or its RFCs.

Nothing here is a security review. Every change preserved the protocol, the
cryptography, and the fail-closed state rules, and independent cryptographic
review remains the only release gate.

## Method

The audit started from commit `b1288bd`. It followed each documented path as a
new operator would, from the README onward, and ran every step that can run on a
workstation: the local runner, guided setup, the evaluation stack's commands,
the integration examples against real nginx 1.31 with OpenSSL 4.1, and the
rotation, retirement, and recovery scripts. Linux-only parts (systemd units, root
ownership, Ubuntu's nginx defaults) were read, reproduced where possible, and
verified statically in an Ubuntu 26.04 container with `systemd-analyze verify`.
Each finding below cites what was observed.

## What already worked well

- **One config file** drives both services, `setup`, and nginx. It is strictly
  validated, and errors name the line.
- **Guided setup** initializes both roles in one step and never asks the operator
  to copy a key file. `setup-origin` does the same for an Origin on another host.
- **`render-nginx`** writes a hardened site: route and header allowlists, rate
  limits, hybrid post-quantum TLS, and no request caching or retries.
- **Origins follow the Issuer's directory**, so a rotation needs no action on any
  Origin, and `rotate`, `retire`, and the hourly retire timer automate the rest.
- **The safety posture** is consistent: services refuse inconsistent state at
  startup, nothing is reset silently, and recovery invalidates restored
  credentials.
- **Tests run the real binaries** behind real nginx and TLS, against independent
  TypeScript and Go implementations.
- **The local loopback flow worked on the first try**: two seconds from `setup` to
  a redeemed and refused-on-replay token after the build.

## Friction points, by priority

| # | Priority | Finding | Evidence | Outcome |
| --- | --- | --- | --- | --- |
| F1 | High | No way to ask "is my deployment working?" Verification took seven commands, with key IDs compared by eye. Status commands needed the service stopped, and the Origin had no live status. | Server guide, "Start both services and verify access" | Fixed: `doctor`, with `--public` |
| F2 | High | Token refusals were invisible. Every refusal is the same `401` with a fresh challenge (correct for clients), and the services logged nothing about outcomes, so an operator could not tell replays from a broken rotation. | `origin.rs` request path; service logs | Fixed: outcome counters, hourly summary, loopback metrics |
| F3 | High | Protecting an existing site conflicted with Freebird's own site. The Origin's name must be the protected site's host, because clients check it, yet `render-nginx` always wrote a server block for that name. The example also relied on a server-level `proxy_pass_request_headers off` that an existing site does not have, so cookies would have reached the Origin. | `token.mjs` origin check; nginx template | Fixed: `origin_site = false`, a self-contained auth snippet, a write-only check for forms |
| F4 | High | Freebird's minimal logging was defeated on standard distributions. The rendered file set `access_log` at the `http` level, which does not replace the distribution's own http-level `access_log`, so Freebird's hosts were also logged with client addresses, full request lines, and user agents. | Reproduced with nginx 1.31: a request was written to both logs | Fixed: logs set per server block |
| F5 | High | Errors were buried. Every error, including a refused setup or a locked store, was followed by 115 lines of usage text. `--help` printed "invalid arguments" and exited 1; there was no `--version`. | Running the binary | Fixed: one-line errors with hints, grouped help, version |
| F6 | Medium | The first certificate had no documented path. The rendered site fails `nginx -t` until certificates exist, and the guide said only that "you may need a temporary HTTP-only configuration". | Server guide | Fixed: `render-nginx --http-only` and exact certbot commands with a renewal hook |
| F7 | Medium | `backup_dir` was required in practice but not asked for. Without it, `rotation-due` exits 255, so the hourly retire timer fails every hour; the first backup needed a config edit and a separate `retire`. | `rotation_due` in `main.rs` | Fixed: `setup` asks for it and takes the first backup |
| F8 | Medium | The documentation followed the architecture. The "quick start" mixed a one-step local run with manual offline key procedures; there was no troubleshooting or maintenance guide and no single "protect my site" path. | `docs/` | Fixed: guides reorganized around operator goals |
| F9 | Medium | Routine maintenance was undefined: whether and when to rotate, what runs by itself, and what neglect costs. | Server guide | Fixed: maintenance guide; optional rotation and health-check timers |
| F10 | Medium | Upgrades had no preflight. Startup refuses state in an older format and never migrates, but an operator learned that only by restarting. | Server guide, last paragraph | Fixed: `doctor` from the new build checks the existing state first |
| F18 | Medium | Read-only inspection could block startup. A plain read-only SQLite connection to a stopped store creates and leaves its `-wal` and `-shm` files. The retire timer's `rotation-due` runs as root, so if it ran while the services were stopped, those files were root-owned and the services could not open their stores until `retire` happened to run. | Reproduced with SQLite: a read-only open of a stopped WAL store leaves both files | Fixed: inspection never creates them |
| F11 | Low | `rotate-live` did not print the key it scheduled, so an operator could not confirm it with remote Origins. | Running it | Fixed |
| F12 | Low | Two backups in the same second collided, which `setup` followed by `rotate` triggers. | `test-key-follow.py` failed after F7 | Fixed: backup names always increase |
| F13 | — | No binaries, packages, or images; building needs a Rust toolchain. | Project policy until review | Remains (release gate) |
| F14 | — | nginx is the only supported proxy. | Template | Remains |
| F15 | High | Docker Compose, the most common way to self-host, was for evaluation only: a throwaway CA, loopback-only ports, no certificate handling, no serving permission, and no backups or scheduled maintenance. | `deploy/container/`, `SECURITY.md` | Fixed: a server-grade stack in `deploy/compose/`, now a supported setup |
| F16 | — | Two DNS names and two certificates are required, and there is no Issuer-only role. | `config.rs` | Remains; workaround documented |
| F17 | — | The binary name, `freebird-privacy-pass-service`, is long to type. | — | Remains |

## What changed

| Change | Addresses | Tested by |
| --- | --- | --- |
| `doctor <config> [--public] [--ca] [--connect] [--nginx]`: configuration, state presence, permissions and ownership, disk space, store integrity and format, clock, pinned names, key agreement between roles, scheduled keys, backups, serving permission, nginx drift, both running services, the trust check between Origin challenge and Issuer key, counters, and the public path through DNS, nginx, and TLS. Read-only; never takes the stores' locks; exits 1 on failure; one fix per finding. | F1, F7, F10 | Unit tests in `doctor.rs`; `test-quickstart.py`, `test-operator-lifecycle.py`, `test-existing-site.py`, `test-remote-origin.py` |
| Origin outcome counters (`accepted`, `no_token`, `malformed`, `replayed`, `expired`, `unknown_key`, `bad_signature`, `wrong_scope`), HTTP status counters by route pattern, an hourly summary line, and `GET /freebird/metrics` on loopback. Counted only after the transaction commits; the check order and responses are unchanged. | F2 | Unit tests for every outcome in `origin.rs` and for the exposition in `metrics.rs`; the lifecycle, quickstart, existing-site, and remote-origin tests |
| `origin_site = false`, `render-nginx --auth-snippet` (`/_freebird_auth`, `/_freebird_auth_writes`) | F3 | `config.rs` tests; `test-existing-site.py`, which also proves that only the token reaches the Origin |
| Per-server-block logs in the nginx template | F4 | `config.rs` test; every nginx test |
| Grouped `help`, `--version`, one-line errors with hints | F5 | `test-operator-lifecycle.py` checks a refusal's length and hint |
| `render-nginx --http-only`, certbot steps | F6 | `config.rs` test |
| `setup` question 8 and first backup; increasing backup names | F7, F12 | `test-setup.py`, `test-operator-lifecycle.py`, `rotation.rs` test |
| Quickstart, deploy, protect, topologies, maintain, troubleshoot guides; reorganized index and navigation | F8, F9 | `test-quickstart.py` runs the quickstart verbatim |
| `freebird-doctor.timer`, `freebird-rotate.timer` | F9 | `systemd-analyze verify` in Ubuntu 26.04 |
| `rotate-live` prints `New blind key: <id>` | F11 | `test-operator-lifecycle.py` |
| A server Compose stack (`deploy/compose/`): one locally built image; `init` sets up once and takes the first backup; nginx serves plain HTTP for ACME until certificates exist, then HTTPS, and reloads on renewal; a certbot container; each role in its own container, user, and volume with a read-only root file system and no capabilities; a `config/serving-enabled` gate; a `./freebird` script for doctor, invitations, rotation, and retirement from host cron | F15 | `test-compose-server.py`, against a local ACME server |

No crates, services, databases, or accounts were added. One piece of new code
needed care (F18): `doctor` and the existing catalog checks now read SQLite
stores through a read-only virtual file system that cannot create the stores'
WAL or shared-memory files, and they open a stopped store as immutable. It is
about 100 lines of `unsafe` FFI in `fsutil.rs`, which the independent review
should cover.

## Before and after

| Measure | Before | After |
| --- | --- | --- |
| Local quickstart | 10 commands with 7 positional piped answers; no health check | 6 steps: a 4-line config, `setup`, start, `doctor`, token, counters. Run verbatim in CI. A clean build plus the whole quickstart took 61 seconds on an 8-core Apple M2 with crate sources already downloaded. |
| Server deployment, from build to a verified token | 25 commands and 1 config edit, plus certificate steps that were not documented | systemd: 19 commands and no edits, certificate steps included. Docker Compose: 10 commands and 3 values to edit (two names and the backup directory), with certificates obtained automatically |
| Verification after deploying | 7 commands; key IDs and URIs compared by eye | 1 command (`doctor --public`) plus the token test |
| Configuration decisions | 7 questions, plus `backup_dir` discovered later | 8 questions in one place; the quickstart needs 2 names |
| Mandatory dependencies, server | Rust, nginx with OpenSSL 3.5 or later, systemd, an ACME client, 2 DNS names | systemd: unchanged, with the ACME client named and scripted. Docker Compose: Docker and 2 DNS names |
| Mandatory dependencies, quickstart | Rust | Rust |
| Recurring manual tasks | Rotation (no guidance), health checks (7 commands, services stopped for status), upgrades (no preflight), certificate renewal hook | Upgrades only; rotation and health checks have optional timers; the renewal hook is set when the certificate is issued |
| Failure messages | Every error followed by 115 lines of usage; generic state errors; token refusals indistinguishable | One line and a hint; `doctor` names the cause and the fix; refusals counted by reason |
| Mistakes caught before a restart | None | A typo, a missing feature store, a changed pinned name or token lifetime, a root-owned file, a clock behind the stores, an Origin that trusts another key, stale nginx, a missing serving permission, a stale backup, and state in another format |

## Validation exercises

| Exercise | Automated by |
| --- | --- |
| A completely fresh installation | `test-quickstart.py` (the guide verbatim), `test-setup.py`, `test-operator-lifecycle.py` |
| A Docker Compose deployment | `test-compose-server.py`: ACME certificates, the serving gate, `doctor --public`, a token, rotation, backup, restart, and recreating the containers |
| Issuer and Origin on separate hosts | `test-remote-origin.py`, now with `doctor` on both hosts and `--public` through nginx TLS |
| Integration with an existing web service | `test-existing-site.py`, `test-app-sidecar.py` |
| Issuance and redemption; refusal of invalid and replayed tokens | All of the above; `test-remote-origin.py` sends tokens with an unknown key and a bad signature and checks the counters |
| Recovery from configuration errors | `test-operator-lifecycle.py`: a typo, a changed pinned name, an Origin trusting another key |
| Routine key rotation | `test-operator-lifecycle.py` (live rotation followed by the Origin, seen by `doctor`), `test-rotate.py`, `test-key-follow.py` |
| Restart and state preservation | `test-operator-lifecycle.py`: a spent invitation stays spent after a restart |
| Backup and restoration | `setup` and `retire` backups in `test-operator-lifecycle.py`; restoration in `test-recovery.py` and `test-recovery-catalog.py` |
| Upgrade from an existing deployment | `test-operator-lifecycle.py` checks the preflight against state in a format the binary does not read. Freebird has no earlier release to upgrade from, so no version-to-version upgrade was run. |

## Remaining limitations and tradeoffs

- **No independent cryptographic review.** It remains the only release gate.
  Easier deployment makes it more important, not less.
- **Build from source.** There are no binaries, packages, or images until the
  review allows releases, so every operator needs a Rust toolchain.
- **nginx only.** Caddy, Traefik, and HAProxy were not tested. Caddy's
  `forward_auth` could play the role of `auth_request`, but Caddy has no built-in
  rate limiting for the puzzle and admission routes.
- **Containers need host cron.** The Compose stack's retirement and backups stop
  containers, which only the host can do without giving a container the Docker
  socket, so they run from three cron lines. A restore in the stack follows the
  same manual procedure inside a tools container, which the test does not cover.
  Docker images are built locally, never pulled, until releases exist.
- **Hybrid post-quantum TLS only.** Older distributions and clients, such as
  Safari before version 26, cannot connect. This is deliberate.
- **Two names, two certificates, both roles on an Issuer's server.** A server
  that only issues keeps a local Origin as a canary for `doctor`.
- **Clients.** Browsers do not implement Privacy Pass, so pages use the
  unpublished browser package, and a plain HTML form or link cannot carry a token.
- **One process per role.** No replicas or failover; a restart interrupts requests
  for about a second.
- **No migrations.** `doctor` predicts a format change; it cannot perform one.
- **Recovery stays manual.** The stopped-recovery procedure is about thirty
  commands, deliberately, because it decides which credentials survive.
- **Counters reset on restart** and are per process. They are meant for
  diagnosis and scraping, not accounting.
- **Small deployments give small crowds.** Unlinkability among few users is weak,
  whatever the software does.
- **What was not measured.** No operator outside the project tried these guides.
  Neither setup was run against Let's Encrypt itself: the Compose stack's certbot
  was tested against Pebble with real HTTP-01 validation, and the systemd guide's
  certbot commands come from certbot's documentation. The systemd units were
  verified statically, not under PID 1, and the Compose stack ran on Docker
  Desktop for macOS locally. The time and command counts are from scripted runs.
