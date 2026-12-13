# Troubleshooting

Most problems show up in one of three places: `doctor`, the service logs, or the
counters that the services keep. This page starts with `doctor`, then goes
through the questions operators ask most.

## Start with doctor

```sh
freebird-privacy-pass-service doctor /etc/freebird/freebird.conf
```

`doctor` reads the configuration and both roles' stored keys without stopping or
changing anything, then asks the running services for a challenge and their key
directory over loopback. Each line has a level and an area:

```text
ok   keys: Origin type-2 current key 8b0597315908c1aa (genesis key from setup)
FAIL origin (loopback): the Origin is not running or not listening on 127.0.0.1:8082
      fix: systemctl status freebird-origin; journalctl -u freebird-origin -n 50
summary: 10 ok, 1 warnings, 1 failures
```

`FAIL` means something is broken or will break at the next start. `warn` means
something needs attention but works now. `info` reports a fact. The exit status
is 1 if any line failed. Fix failures from the top down, because a later failure
often follows from an earlier one.

Run `doctor` as root on a server, so that it can read both state directories. Add
`--public` to repeat the checks through nginx, TLS, and DNS as clients see them.
Use `--ca <file>` for a private certificate authority and `--connect <ip>` to
test a server before its DNS records point at it.

| Area | What it checks |
| --- | --- |
| `config` | The file parses and every value is valid. Errors name the line. |
| `state` | Each state directory exists, has mode 0700, is owned by its service user throughout, and has the files that each enabled feature needs. |
| `disk` | Free space where the state lives. SQLite cannot record spent tokens on a full disk. |
| `keys` | The stores are intact and in a format this binary reads, the system clock is not behind the latest time the Origin recorded, the Origin's names and settings match the file, and both roles agree on the current and next key. |
| `backup` | `backup_dir` is set and its newest backup matches the current keys. |
| `systemd` | `/etc/freebird/serving-enabled` exists, when the units are installed. Without it, systemd skips starting both services. |
| `nginx` | The nginx file matches what `render-nginx` writes for the current configuration. |
| `issuer (loopback)` | The Issuer answers, serves its directory and key history, and serves the key that its state says is current. |
| `origin (loopback)` | The Origin answers with a valid challenge that names the configured Issuer and Origin and uses the Issuer's current key. This is the check that tokens issued now will be accepted. |
| `origin metrics` | How many token checks were accepted or refused, and why. |
| `public` | With `--public`, the same Issuer directory and Origin challenge through nginx at the public names. |

## A service does not start

Read its log first. A refusal caused by state or configuration exits with
status 1, which systemd does not retry:

```sh
journalctl -u freebird-issuer -n 50     # or freebird-origin
```

After fixing the cause, run `systemctl reset-failed freebird-issuer` and start it
again. In the [Docker Compose stack](compose.md), read `docker compose logs issuer`
instead. Docker restarts a refused container repeatedly, with growing delays, until
the cause is fixed, and a container that waits for `config/serving-enabled` says so in its
log. Run `doctor` there as `./freebird doctor`.

| Message | Cause | Fix |
| --- | --- | --- |
| ``error: invalid configuration: line 12: unknown key `pwo` `` | A typo or an option this version does not know. | Fix that line. `deploy/freebird.conf.example` lists every option. |
| `cannot open issuer state (missing, invalid, or already owned)` with the hint about another process | Another process holds the state's lock: the service itself, or an offline command such as `provision`. | Stop the service before offline commands, or use the `-live` command. Never delete a `.lock` file. |
| The same message with no other process running | The state is missing, or files in it are owned by another user, often root after an offline command ran as root. | `doctor` names the first file with the wrong owner. Fix with `chown -R freebird-issuer: /var/lib/freebird-issuer/state` (or the Origin's user and directory). |
| `config enables pow but its state is missing; ...` (or app admission, exchange, scoped tokens, credits, refunds) | A feature was switched on without creating its state. | Run the `init-issuer-*` command in the message as the Issuer's user while the Issuer is stopped, or switch the feature off. |
| `clock is behind the origin high-water mark` | The system clock is behind the latest time the Origin recorded (its high-water mark): the clock moved backwards since the Origin last served. | Fix time synchronization (`timedatectl status`) and wait until the clock passes the recorded time. Do not edit the database. |
| `no advertising origin key at this time` | The Origin holds no key that is valid now, for example after a rotation that it could not follow. | Run `doctor`; its `keys` lines show the schedule. On a host with both roles, `rotate` installs keys on both. |
| `cannot open origin (invalid configuration/state or already owned)` after a configuration change, or `max_token_lifetime_hours cannot change after setup` | `issuer_name`, `origin_name`, or a scoped-token setting changed after setup. `doctor` reports `pinned names differ from the configuration`. | Restore the values used at setup. Changing them means a new deployment. |
| `schema vN unsupported; no migration` | The binary and the state are from incompatible versions. | Run the binary that matches the state. Freebird never migrates or resets state silently. |
| `cannot bind loopback listener` | Another process uses the port, often a second copy of the service. | `ss -ltnp` shows the owner. |
| systemd says the start was skipped because a condition failed | `/etc/freebird/serving-enabled` is missing. The recovery procedure removes it on purpose. | Create it once both roles are ready: `install -m 0644 /dev/null /etc/freebird/serving-enabled`. |

## Why are tokens refused?

The Origin answers every refusal with the same `401` and a fresh challenge, on
purpose: a client learns nothing about why. The operator can. Each Origin counts
its token checks by outcome, `doctor` prints the counts, and the Origin logs an
hourly summary:

```sh
curl -s http://127.0.0.1:8082/freebird/metrics | grep '^freebird_origin_requests_total'
journalctl -u freebird-origin -g 'summary'
```

| Outcome | Meaning | What to do |
| --- | --- | --- |
| `accepted` | The token was valid and is now spent. | Nothing. |
| `no_token` | The request carried no token and got a challenge. This is the normal first step of every client. | Nothing, unless clients never come back with a token: then they either cannot reach the Issuer (see [Clients cannot reach the Issuer](#clients-cannot-reach-the-issuer)) or were never admitted. |
| `replayed` | The token was already spent. | A few are normal: a client retried after a lost response, or a user submitted twice. Many mean a client reuses tokens. |
| `expired` | The token's challenge has expired, or this Origin never issued it. Each challenge belongs to one UTC clock hour, and a token for it is accepted until five minutes after that hour ends, so a token obtained at 10:58 expires at 11:05. | Clients should get a token right before using it. If clients must get tokens long before they use them, enable longer-lived scoped tokens with `max_token_lifetime_hours` before `setup` (see [integration](integration.md#let-users-obtain-scoped-tokens-ahead-of-time)). Restoring from a backup, as [Backup and recovery](recovery.md) describes, also makes every older token `expired`. |
| `unknown_key` | The token was signed with a key that this Origin does not hold. | The Origin is not following a rotation, or the token came from another Issuer. Check `doctor`'s `keys` lines and the Origin's `key follower:` log lines. |
| `bad_signature` | The signature does not verify with the key that the token names. | The token was altered or forged. Investigate the client that sent it. |
| `wrong_scope` | The token was issued for another scope, or an ordinary token reached a scoped route. | Check the `Freebird-Scope` values that nginx sets for the route and for the challenge. |
| `malformed` | The `Authorization` header could not be parsed, or appeared twice. | A client or proxy mangles the header. |

HTTP responses are counted too, as `freebird_http_responses_total`. At the
Origin, `429` means both token-check workers were busy, and `503` means it could
not use its store or clock. At the Issuer, the status of
`POST /private-token/issue` explains failed issuance:

| Status | Meaning |
| --- | --- |
| `200` | Issued. |
| `400` | A malformed or repeated admission header, or an invalid scoped-token request. |
| `403` | Admission refused: the code is spent, expired, or unknown, or a standing or exchange token is invalid. |
| `413`, `415` | The body is too large, or the content type is wrong. |
| `422` | The token request is malformed, the batch is too large, or it names no key the Issuer can sign with. |
| `429` | The signers are busy, or an exchange source reached its daily cap. |
| `503` | The Issuer has no usable key, clock, or store. |

## Clients cannot reach the Issuer

- **TLS handshake fails.** Freebird's nginx accepts only TLS 1.3 with a hybrid
  post-quantum key exchange. Safari before version 26, the curl that ships with
  macOS, and other clients built against OpenSSL older than 3.5 cannot connect.
  [Post-quantum readiness](post-quantum.md) lists the clients that can.
  `doctor --public` reports a handshake failure separately from DNS and
  connection failures.
- **A browser page gets a CORS error.** Add the page's exact web address, scheme
  and host such as `https://app.example.org` (a web origin, not the Freebird
  Origin), to `browser_origin`, restart the Issuer, and allow
  the Issuer in the page's Content Security Policy `connect-src`.
- **`404` from nginx.** The nginx file is older than the configuration. Render it
  again; `doctor` warns when the two differ.

## Rotation problems

- **The Origin did not install the new key.** Look for `key follower:` lines in
  the Origin's log. The follower checks every five minutes and installs a key
  only if its start time is at least `key_notice_hours` away when it first sees
  it. Set the Issuer's `key_notice_hours` to the largest notice that any of its
  Origins uses.
- **`freebird-retire.service` fails every hour.** `backup_dir` is empty or
  missing; `rotation-due` exits with status 255 without it. Set it, then run
  `systemctl start freebird-retire`.
- **`rotate` refuses.** Read its message with `journalctl -u freebird-rotate`. It
  never changes keys when the two roles disagree, and it does not start a new
  rotation until the previous one is finished.

## Recover from common mistakes

| Mistake | Recovery |
| --- | --- |
| Ran an offline command as root | `chown -R` the state directory back to its service user, as `doctor` shows. |
| Lost an invitation before handing it out | Provision another. The lost one expires after 24 hours and is useless afterwards. |
| Restored a server snapshot or copied state back | Keep both services stopped and follow [Backup and recovery](recovery.md), which invalidates the restored invitations and tokens before serving again. |
| Changed a name after setup | Change it back. A new name needs a new deployment, because tokens are bound to both names. |
| Deleted a `.lock` file or edited a database | Stop both services and restore from the newest backup following [Backup and recovery](recovery.md). |

## Reporting a problem

`doctor` output contains names, paths, public key IDs, and counts, and is safe
to share. Never share invitations, admission codes, application keys, tokens, or
`Authorization` headers, and never attach state directories: they contain the
Issuer's private key. Report security problems privately, as
[SECURITY.md](https://github.com/flammafex/freebird/blob/main/SECURITY.md) explains.
