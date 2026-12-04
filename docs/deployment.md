# One Ubuntu host runs both experimental services.

Run Freebird for testing only. This guide sets up the supported topology on
one Ubuntu 26.04 host: nginx terminates HTTPS, and systemd runs one Issuer and
one Origin that listen only on loopback. An Origin can also run on its own host and
[follow a remote Issuer](#run-an-origin-for-a-remote-issuer). Use a single-tenant host because
other local accounts can connect directly to the loopback HTTP ports.

Do not use this deployment for production authorization. It does not support
replicas, failover, production containers, a CDN, or a load balancer. The
[release gates](https://github.com/flammafex/freebird/blob/main/SECURITY.md)
apply, including independent cryptographic review.

```text
client ── HTTPS ── nginx ── 127.0.0.1:8081 ── Issuer (private key, invitations)
                    └───── 127.0.0.1:8082 ── Origin (public key, spent tokens)
```

Set public identities in the config file. The services do not read
`Host`, forwarding headers, or client addresses. Restrict hostnames and
routes in nginx, and pass admission and authorization headers unchanged.
Disable request caching and retries. Keep those headers and request bodies
out of logs, although warnings and errors can contain client IP addresses.

An operator who runs both roles can correlate issuance and redemption by using
network metadata. Blind signing does not prevent that correlation.

## Prepare the host for local state and HTTPS.

Put `/var/lib` on local storage to support exclusive process locks and durable
SQLite writes. Do not use NFS. Synchronize the system clock and check it
with `timedatectl status` before starting either service. Startup is refused
if the clock is behind the time recorded in durable state.

Install nginx, systemd, and a stable Rust toolchain that can build the
checked-out source. Do not build with nightly Rust, which compiles a
`curve25519-dalek` backend with a known arithmetic bug, as the
[security policy](https://github.com/flammafex/freebird/blob/main/SECURITY.md)
explains. Configure two distinct lowercase DNS names that point to this host.
Names cannot include a trailing dot. They can include a port if clients use
one. The [evaluation stack](evaluation.md) runs the same pieces in containers
on your workstation if you want to try Freebird before preparing a host.

nginx accepts only TLS 1.3 with a hybrid post-quantum key exchange, which
needs the OpenSSL 3.5 in Ubuntu 26.04; on an older OpenSSL, `nginx -t`
rejects the rendered file. Clients without hybrid key exchange, such as Safari
before version 26, cannot connect. [Post-quantum readiness](post-quantum.md)
lists the clients that can.

Obtain certificates for both names from your ACME provider before enabling
the TLS server blocks. You may need a temporary HTTP-only configuration for
ACME. The rendered nginx file uses `/etc/letsencrypt/live/<name>/fullchain.pem`
and `privkey.pem`. Install a renewal hook that runs
`nginx -t && systemctl reload nginx`. Keep invitation and token headers out of
your nginx logs, and leave debug logging disabled.

Build and install the binary from a reviewed checkout as root. Freebird has no
prebuilt binaries or packages until independent review allows publishing.
Create separate service accounts for the two roles and install the two units:

```sh
cargo build --release --locked -p freebird-privacy-pass-service \
  --bin freebird-privacy-pass-service --example loopback_client
install -o root -g root -m 0755 target/release/freebird-privacy-pass-service \
  /usr/local/bin/freebird-privacy-pass-service
useradd --system --user-group --no-create-home --home-dir /nonexistent \
  --shell /usr/sbin/nologin freebird-issuer
useradd --system --user-group --no-create-home --home-dir /nonexistent \
  --shell /usr/sbin/nologin freebird-origin
install -o root -g root -m 0644 deploy/systemd/freebird-issuer.service \
  deploy/systemd/freebird-origin.service deploy/systemd/freebird-rotate.service \
  deploy/systemd/freebird-retire.service deploy/systemd/freebird-retire.timer \
  /etc/systemd/system/
```

## Run setup to write the config file and initialize both roles.

One file, `/etc/freebird/freebird.conf`, configures both services, the nginx
file, and the demo page. It holds public names, paths, and switches, never
invitations or keys. Run `setup` as root to create it and initialize both
roles:

```sh
bin=/usr/local/bin/freebird-privacy-pass-service
"$bin" setup /etc/freebird/freebird.conf
```

If the file is absent, `setup` asks seven questions and writes it with mode
`0644`. Press Enter to accept a default:

| Question | Default | Effect |
| --- | --- | --- |
| Issuer public name | none | Sets `issuer_name`, the nginx name, and the advertised `https://<name>/private-token/issue`. |
| Origin public name | none | Sets `origin_name`. It must use a different host from the Issuer. |
| Browser origins | none | Lets up to 16 web pages, given as space-separated origins such as the demo at `https://<origin_name>`, call the Issuer. This enables CORS only. |
| Proof-of-work puzzle | no | Creates the puzzle state and serves `/freebird/pow/` to anyone. |
| App admission | no | Creates the application store and serves `/freebird/app/admission`. |
| Issuer state directory | `/var/lib/freebird-issuer/state` | Holds the private key, invitations, and optional admission state. |
| Origin state directory | `/var/lib/freebird-origin/state` | Holds the public keys and spent tokens. |

To skip the questions, copy
[`deploy/freebird.conf.example`](https://github.com/flammafex/freebird/blob/main/deploy/freebird.conf.example)
to `/etc/freebird/freebird.conf`, edit it, and run the same command. The file
also sets each loopback listener and service user. Keep the default state
directories and listeners with the packaged units and nginx file. The units
allow writes only below `/var/lib/freebird-issuer` and
`/var/lib/freebird-origin`.

`setup` then performs every initialization step in one process:

1. It refuses before changing anything if either state directory exists, a
   service user is missing, or the file is invalid.
2. It initializes the Issuer, plus the puzzle and app store if the file
   enables them.
3. It initializes the Origin from the Issuer's genesis public key, so no key
   file is exported or copied by hand, and pins both names in the Origin's
   state. A later name change is refused at startup.
4. It gives each state directory to its service user and prints the genesis
   key ID and the remaining steps.

`setup` does not reset a failed or partial initialization. Inspect what it
left, and preserve it rather than overwriting it.

Confirm that both roles report the same key, using each role's user:

```sh
issuer=/var/lib/freebird-issuer/state
origin=/var/lib/freebird-origin/state
runuser -u freebird-issuer -- "$bin" issuer-key-status "$issuer"
runuser -u freebird-origin -- "$bin" origin-key-status "$origin"
```

The Issuer's `active` row and the Origin's `advertising` row show the key ID
that `setup` printed. Run later offline maintenance commands, including status
and provisioning, as the role user with its unit stopped. Each command takes
an exclusive lock. Running one as root can leave root-owned SQLite or lock
files that prevent startup. Do not delete `.lock` files.

Write the nginx file from the same configuration:

```sh
"$bin" render-nginx /etc/freebird/freebird.conf > /etc/nginx/conf.d/freebird.conf
```

The rendered file sets both server names, TLS ports and protocol, upstreams,
the demo's Content Security Policy, and the demo page's Issuer. It omits the puzzle and
app-admission routes unless the configuration enables them. Render it again
after changing names, listeners, `pow`, or `app_admission`. The
[template](https://github.com/flammafex/freebird/blob/main/deploy/nginx/freebird.conf)
shows the full result with both routes enabled.

Create one invitation and capture it in a private file so that it does not
appear in the journal or in shell arguments:

```sh
(umask 077; runuser -u freebird-issuer -- "$bin" provision "$issuer") \
  > /root/freebird-invitation
```

Protect the output file as a bearer secret. An invitation expires in 24 hours
and can be used once. If output fails after provisioning, the invitation may
be irretrievable. Do not assume that it is safe to retry.

## Start both services and verify access through nginx.

The two units from
[`deploy/systemd/`](https://github.com/flammafex/freebird/tree/main/deploy/systemd)
run `serve-issuer --config` and `serve-origin --config` with the same file, so
they need no edits. nginx includes `/etc/nginx/conf.d/` in its `http` context.
Keep an existing default virtual host because the Freebird blocks are not
default servers.

Take the first cold backup and record the
[external key catalog](recovery.md#the-catalog-checks-both-key-histories)
before enabling serving. Set `backup_dir` in `/etc/freebird/freebird.conf` to an
absolute directory on storage outside every snapshot that you might restore,
such as a separate volume, then run `retire` once. With nothing to retire, it
only writes the backup and catalog. Check the certificate paths, names, and
ports before activation:

```sh
install -d -o root -g root -m 0700 /mnt/freebird-backups   # your backup_dir
"$bin" retire /etc/freebird/freebird.conf
systemctl daemon-reload
systemd-analyze verify /etc/systemd/system/freebird-*.service /etc/systemd/system/freebird-retire.timer
nginx -t
# Only after both roles are initialized, names/keys agree, and checks pass:
install -o root -g root -m 0644 /dev/null /etc/freebird/serving-enabled
sync -f /etc/freebird
systemctl enable --now freebird-issuer.service freebird-origin.service
systemctl enable --now freebird-retire.timer
systemctl is-active freebird-issuer.service freebird-origin.service
systemctl reload nginx
curl --fail --silent --show-error \
  https://issuer.example.org/.well-known/private-token-issuer-directory
curl -i https://origin.example.org/private-token/protected
curl --fail --silent --show-error https://issuer.example.org/freebird/key-history
```

The key history lists the genesis key with `not-before` 0, and its `head`
equals that entry's `chain` value. Verify that the directory's
`issuer-request-uri` is
`https://issuer.example.org/private-token/issue`. The protected route returns
401 with one `WWW-Authenticate` header. nginx returns 404 for unknown paths.
Port 80 redirects normal requests to HTTPS and does not proxy them to Freebird.

Keep `/etc/freebird/serving-enabled` present to allow systemd starts for both
roles. If the file is absent, even a manual start is skipped. Check `is-active`
and the listener because a skipped start can exit successfully. Removing the
file does not stop running processes.

Run the end-to-end test with one fresh invitation. The test consumes it:

```sh
target/release/examples/loopback_client --tls-ca /path/to/trusted-ca.pem \
  --connect 127.0.0.1 https://issuer.example.org/ \
  https://origin.example.org/ < /root/freebird-invitation
```

Use a pinned CA that can validate both DNS names. The client prints only status
codes: `issuance: 200; redemption: 200; replay: 401; invitation retry: 403`.
For local tests, the client also accepts numeric loopback HTTP addresses. It
cannot connect to a remote host and is not a general-purpose SDK.

## Provision invitations without stopping the Issuer.

Run `provision-live` as the Issuer's service user to create invitations while
the Issuer serves. The command uses the local control socket:

```sh
(umask 077; runuser -u freebird-issuer -- "$bin" provision-live "$issuer") \
  > /root/freebird-invitation
```

Connect as the Issuer's UID. Connections from root and other users are refused.
Each successful call durably creates one single-use code before sending the
reply. The code expires in 24 hours. If the reply is lost, the code remains
unclaimed until it expires. It is not refunded or resent. Use offline
`provision` while the Issuer is stopped.

With `public_metadata = true`, `provision-live "$issuer" --scope ballot:42`
creates a code that buys one scoped token for that scope, and
`--expires <unix>` sets its expiry when `max_token_lifetime_hours` is on.
The code is printed on the first line and the expiry, if any, on the second.
Offline `provision` creates unscoped codes only.

Keep `<state-dir>/control.sock` within the Unix socket path limit of about
100 bytes to allow Issuer startup. The default state path,
`/var/lib/freebird-issuer/state`, fits.

Use the optional [browser puzzle](demo.md) for open admission or
[app admission](app-admission.md) to let application servers request codes for
their users. Proof-of-work raises the cost of collecting tokens. It does not
prove that each visitor is unique. WebAuthn, vouching, and multi-instance
operation are unsupported.

## Change admission methods by editing the config file.

Each admission method is independent of browser access. A browser page can
obtain tokens with invitations or app-admission codes while the puzzle stays
off. To change methods later, stop the Issuer and edit the file:

- **Turn a method off** by setting `pow = false` or `app_admission = false`.
  Its routes disappear even though its state remains.
- **Turn the puzzle on** by running
  `runuser -u freebird-issuer -- "$bin" init-issuer-pow "$issuer"`, then
  setting `pow = true`.
- **Turn app admission on** by running
  `runuser -u freebird-issuer -- "$bin" init-issuer-app-admission "$issuer"`,
  then setting `app_admission = true`.
- **Allow or change the browser pages** by setting `browser_origin` to one
  origin or a space-separated list of up to 16.
- **Let one admission buy several tokens** by setting `batch_size` above 1.
  The Issuer then accepts experimental generic batches. Each app's daily cap
  then counts batches, not tokens.
- **Accept tokens from other Issuers** by running
  `runuser -u freebird-issuer -- "$bin" init-issuer-exchange "$issuer"`, then
  setting `exchange = true`, as the
  [next section](#accept-tokens-from-other-issuers) describes.

**Token refunds** (`reverse_max_tokens`, experimental) need `app_admission`
and state that `setup` creates. Set the option before `setup` to let
applications give tokens back through the reverse flow. `standing_tokens = true`
also needs `public_metadata`, and lets applications hand out standing tokens
that users present to the Issuer instead of an admission code.

**Anonymous credits** (`credit_amount`, experimental) need state that `setup`
creates. Set `credit_amount` (credits per credential) and `credit_epoch_days`
(how long a credential lasts) before `setup`, then add credit routes from the
template's commented credit example to the application's server block on the
Issuer's host. `rotate` and `rotate-live` schedule a new credit key for the
next epoch boundary at least 15 minutes away, and retire the old one a day
after that boundary.

**Scoped tokens** (`public_metadata = true`, experimental) cannot be turned
on later. Set the option in the config file before running `setup`. Setup
then generates a separate signing key for scoped tokens, which takes from
a few seconds to a minute, and installs it on the Origin. Applications can
then request codes for one scope, as described in
[scoped tokens](integration.md#limit-who-can-get-a-token-for-each-scope).
To let users obtain scoped tokens ahead of time, also set
`max_token_lifetime_hours` (2 to 2160) before `setup`; it cannot change
later. The Origin then keeps each old scoped-token key until its tokens
expire, so rotations happen at most once every `max_token_lifetime_hours`.

The Issuer refuses to start if the file enables a method whose state is
missing. Render the nginx file again, run `nginx -t`, reload nginx, and start
the Issuer.

## Accept tokens from other Issuers.

With the experimental `exchange = true`, the Issuer accepts a token from
another Issuer that it trusts, in place of an admission code, and issues its
own tokens in return. The Origin is unchanged and keeps trusting only this
Issuer. The [design](design/issuer-exchange.md) explains the trust model, and
the [protocol contract](protocol/contract.md#exchange-between-issuers-is-freebirds-own-extension)
specifies it.

Enable it like the other admission methods: set `exchange = true` in the
config file before `setup`, or stop the Issuer, run
`runuser -u freebird-issuer -- "$bin" init-issuer-exchange "$issuer"`, and set
`exchange = true`. The Issuer reads each source's directory, key history,
and trust list over HTTPS, so install the egress drop-in and render the nginx
file again:

```sh
install -d /etc/systemd/system/freebird-issuer.service.d
install -o root -g root -m 0644 deploy/systemd/freebird-issuer-exchange-sources.conf \
  /etc/systemd/system/freebird-issuer.service.d/exchange-sources.conf
systemctl daemon-reload
"$bin" render-nginx /etc/freebird/freebird.conf > /etc/nginx/conf.d/freebird.conf
nginx -t && systemctl reload nginx
```

The rendered file serves `/freebird/exchange/`, for challenges and for
browsers that complete an exchange there, and `/freebird/exchange-sources`
without a rate limit. Add each trusted Issuer as
a source while the Issuer serves:

```sh
runuser -u freebird-issuer -- "$bin" exchange-add "$issuer" community-a \
  issuer.community-a.example \
  https://issuer.community-a.example/.well-known/private-token-issuer-directory 500
```

The command reads the source's directory, installs its current key, and
prints the key ID. Confirm that ID with the source's operator, because the
command trusts the directory as served. Use these options when adding or
changing a source with `exchange-set`:

- **`--rate <n>`** sets how many tokens one exchanged token buys, up to
  `batch_size`. Use 1 for any partner that also trusts this Issuer: with
  rates whose product exceeds 1, users could multiply tokens by exchanging
  back and forth, so the command refuses that unless you pass
  `--allow-amplification`.
- **`--output scoped:<scope>`** issues one scoped token for that scope
  instead, and **`--expires <unix>`** fixes its expiry. **`--output credit`**
  issues one credit credential. Both need rate 1 and the matching Issuer
  setting.
- **`--notice-hours <n>`** sets how far ahead the source must announce a new
  key. Use 0 only for an Issuer that replaces keys without announcing them,
  such as one outside Freebird; a takeover of that source's directory then
  gets a key accepted at once, limited only by the daily cap.
- **`--cutoff <unix>`** accepts only source keys that started signing before
  that time. Use it to migrate users from an Issuer that is shutting down, or
  to refuse keys after a source's compromise. The command warns if the source
  publishes no key history to prove start times.
- **`--ca <pem-file>`** trusts only that CA for the source's certificate.

`exchange-list` prints each source's name, issuer name, cap, today's use, rate,
output, state, notice hours, cutoff, and expiry. `exchange-remove` stops
accepting a source at once. Re-adding a source gives it a new challenge, so
tokens obtained for the old one stop working.

The Issuer follows each source's keys and logs each change with the prefix
`exchange follower:`. It publishes its sources at `/freebird/exchange-sources`
as a hash-chained trust list without daily caps. Save its `head` and compare
it later, or record it with a public timestamping service, to detect a rewritten list.
Exchange changes also change the recovery catalog, so the retire timer writes
a fresh backup after them.

## Rotate keys with one command.

Start a rotation with `systemctl start freebird-rotate`. The unit stops both
services for a few seconds and runs `rotate`, which takes these steps:

1. It retires any old keys that are due.
2. It stages a new Issuer key and installs it on the Origin first. With
   `public_metadata = true`, it does the same for the scoped-token key,
   which takes up to a minute longer while both services are stopped.
3. It schedules the key on the Issuer at the first whole hour at least
   `key_notice_hours` plus 15 minutes away. Both keys of a scoped-token
   deployment start at that hour.
4. It checks that both roles agree, then writes a cold backup and a new
   key-history catalog under `backup_dir`.

The unit then starts both services again, even if `rotate` refused. Read the
summary, including the start time `S`, with `journalctl -u freebird-rotate`.
Running it again while a rotation is pending changes nothing.

The `freebird-retire.timer` finishes each rotation. Every hour it runs
`rotation-due`, which reads the key stores without stopping anything. When
the new key has started, or the key history differs from the newest catalog,
the timer stops both services for a few seconds and runs `retire`. That
command removes the old Issuer key from `S`, retires the old Origin key from
`S+420`, and writes a new backup and catalog. A new rotation can start only
after the Origin has retired the previous key.

Set `key_notice_hours` to the largest notice that any following Origin uses,
including remote Origins. They install the new key from the directory before
`S`. To rotate without the units, stop both services and run
`"$bin" rotate /etc/freebird/freebird.conf` as root. Run `retire` after `S+420`.

### Rotate without stopping the Issuer when the Origin follows.

With `follow_issuer = true`, the running Issuer can stage and schedule keys
over its control socket and load them while it serves:

```sh
runuser -u freebird-issuer -- "$bin" rotate-live /etc/freebird/freebird.conf
```

`rotate-live` retires keys that are due, stages a key for each enabled series,
and schedules it for the same hour `S` as `rotate`. The directory announces the
key at once, and the Origin installs it from the directory. The command refuses
without `follow_issuer = true` on a host that runs both roles. It cannot read
the Origin's state while the Origin runs, so check the Origin's log for the
installation. `retire-live` retires due keys the same way, and
`issuer-key-status-live`, `stage-issuer-key-live`, `activate-issuer-key-live`,
and `retire-issuer-key-live` are the live counterparts of the offline commands.
A live change writes no cold backup or catalog: `rotation-due` reports work due
until the stopped `retire` from `freebird-retire.timer`, or one you run, writes
them. Staging a scoped-token key takes up to a minute, during which the control
socket answers nothing else.

### Rotate on the Issuer alone when the Origin follows.

The Origin follows the Issuer's directory by default (`follow_issuer = true`),
so a rotation can also stop only the Issuer. Schedule the new key at least
`key_notice_hours` ahead, as the
[local runner guide](quick-start.md#let-the-origin-follow-the-issuers-directory)
shows. Run each command as the Issuer's user:

```sh
systemctl stop freebird-issuer
runuser -u freebird-issuer -- "$bin" stage-issuer-key "$issuer"
new="$(runuser -u freebird-issuer -- "$bin" issuer-key-status "$issuer" |
  awk '$1=="staged"{print $2}')"
S=$(( ($(date +%s) / 3600 + 2) * 3600 ))
runuser -u freebird-issuer -- "$bin" activate-issuer-key "$issuer" "$new" "$S"
systemctl start freebird-issuer
journalctl -u freebird-origin -f   # wait for "key follower: installed key <new> ..."
```

The Origin installs the key without a restart and retires the old key 420
seconds after `S`. Each of those changes alters the Origin's key history, so
the retire timer sees that the history differs from the newest catalog. It
then retires the old Issuer key and writes a new backup and catalog.

With `follow_issuer = false`, use the
[offline rotation procedure](quick-start.md#stop-each-role-before-changing-its-keys)
instead: stop both services, install the successor's public key on the Origin
first, and compare statuses and activation times. Status commands require the
role to be stopped.

## Run an Origin for a remote Issuer.

An Origin can follow an Issuer that another operator runs. The Origin's host
needs only the Origin, nginx, and a TLS certificate for the Origin's name.
Create the `freebird-origin` user and install the Origin unit, then run:

```sh
"$bin" setup-origin /etc/freebird/freebird.conf
```

`setup-origin` asks four questions: the Issuer's public name, this Origin's
public name, the state directory, and an optional PEM file with the only CA
to trust for the Issuer's certificate. It writes a configuration with
`roles = "origin"`. It then reads `https://<issuer_name>/.well-known/private-token-issuer-directory`,
initializes the Origin with the Issuer's current key, and prints that key ID.
Confirm the key ID with the Issuer's operator, because setup trusts the
directory as served. If the directory is unreachable, setup creates no state.

The packaged Origin unit allows only loopback addresses. Install
[`deploy/systemd/freebird-origin-remote-issuer.conf`](https://github.com/flammafex/freebird/blob/main/deploy/systemd/freebird-origin-remote-issuer.conf)
as `/etc/systemd/system/freebird-origin.service.d/remote-issuer.conf` so that
the Origin can reach the Issuer. `render-nginx` writes only the Origin's
server blocks for this configuration. The Origin then installs each key that
the Issuer announces and retires the old one, as on a single host.

An Origin-only host has no Issuer key history, so the recovery catalog does
not apply. After restoring its state, run `recover-origin-context`. If the
Issuer moved to a key that the restored Origin lacks, install that key with
`install-origin-key` at a future hour; the follower reports the missing key.

Check `journalctl -u freebird-issuer -u freebird-origin` if a unit refuses to
start. A state or configuration refusal exits with status 1 and does not
trigger an automatic restart. Correct the cause, then run
`systemctl reset-failed` and start the unit. Do not edit SQLite files or roll
back the clock.

Use [stopped recovery](recovery.md) because a provider snapshot, disk image, or
database copy can reopen spent tokens and invitations if you restart without
invalidating them. The procedure checks key history for compatibility and
invalidates old credentials before you restart. It is not automatic failover.
Retain the state and the old binary until you validate an upgrade. Startup
rejects older experimental schemas and does not migrate them.
