# Deploy on a server

This guide runs an Issuer and an Origin on one Ubuntu 26.04 server behind nginx
and HTTPS, managed by systemd. It takes about half an hour, most of it waiting
for the build and for DNS. If you have not tried Freebird yet, the
[quickstart](quickstart.md) shows the same pieces on your own machine first. If
you would rather install only Docker, [Deploy with Docker Compose](compose.md)
runs the same pieces in containers and obtains its own certificates.

Freebird is experimental and has had no independent security review. Do not use
it to protect anything real yet. It runs one process per role, with no replicas
or failover.

```text
client ── HTTPS ── nginx ── 127.0.0.1:8081 ── Issuer (private key, invitations)
                    └───── 127.0.0.1:8082 ── Origin (public key, spent tokens)
```

The steps at a glance:

1. Prepare the server: two DNS names, nginx, certbot, and Rust.
2. Build Freebird and install the binary, the service users, and the units.
3. Run `setup`, which writes the config file, initializes both roles, and takes
   the first backup.
4. Get certificates and install the nginx site.
5. Start the services and check them with `doctor --public`.
6. Admit a user and spend a token through HTTPS.

## 1. Prepare the server

You need:

- **Two DNS names that point to the server**, one for the Issuer and one for the
  Origin, such as `issuer.example.org` and `origin.example.org`. They must be
  different hosts. If you will protect a site that you already run, the Origin's
  name is that site's name; see [Protect a service](protect-a-service.md).
- **Ubuntu 26.04**, for the OpenSSL 3.5 that nginx needs for
  [hybrid post-quantum TLS](post-quantum.md), the only TLS that Freebird's nginx
  site accepts. Clients without it, such as Safari before version 26, cannot
  connect.
- **A single-tenant server.** Other local accounts could connect to the services'
  loopback ports directly.
- **Local storage** for `/var/lib`, not NFS, and a synchronized clock
  (`timedatectl status`). The services refuse to start if the clock is behind the
  time that their state records.
- **Separate storage for backups**, such as a second volume, that a snapshot of
  the server does not include. [Backup and recovery](recovery.md) explains why.

Install the packages and a stable Rust toolchain. Never build with nightly Rust,
which compiles a dependency with a known arithmetic bug, as the
[security policy](https://github.com/flammafex/freebird/blob/main/SECURITY.md)
explains:

```sh
apt install nginx certbot git build-essential
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh   # or your preferred Rust installer
```

An operator who runs both roles can correlate issuance and redemption through
network metadata such as IP addresses and timing. Blind signing does not prevent
that. Running the Origin on another host, operated by someone else, reduces it.

## 2. Build and install

Freebird has no prebuilt packages until an independent review allows releases,
so build from a checkout that you have reviewed. As root:

```sh
git clone https://github.com/flammafex/freebird.git && cd freebird
cargo build --release --locked -p freebird-privacy-pass-service \
  --bin freebird-privacy-pass-service --example loopback_client
install -o root -g root -m 0755 target/release/freebird-privacy-pass-service \
  /usr/local/bin/freebird-privacy-pass-service
useradd --system --user-group --no-create-home --home-dir /nonexistent \
  --shell /usr/sbin/nologin freebird-issuer
useradd --system --user-group --no-create-home --home-dir /nonexistent \
  --shell /usr/sbin/nologin freebird-origin
install -o root -g root -m 0644 deploy/systemd/freebird-*.service \
  deploy/systemd/freebird-*.timer /etc/systemd/system/
systemctl daemon-reload
```

The units run each role as its own user, with write access only to its own state
directory under `/var/lib`, and only on loopback.

## 3. Run setup

One file, `/etc/freebird/freebird.conf`, configures both services, the nginx
site, and the maintenance commands. It holds names, paths, and switches, never
keys or invitations. Create a private backup directory on your backup storage,
then run `setup` as root:

```sh
install -d -o root -g root -m 0700 /mnt/backup/freebird    # on separate storage
bin=/usr/local/bin/freebird-privacy-pass-service
"$bin" setup /etc/freebird/freebird.conf
```

`setup` asks eight questions. Press Enter to accept a default:

| Question | Default | Effect |
| --- | --- | --- |
| Issuer public name | none | Sets `issuer_name`, the nginx name, and the advertised `https://<name>/private-token/issue`. |
| Origin public name | none | Sets `origin_name`. It must use a different host from the Issuer. |
| Browser origins | none | Lets up to 16 web pages, given as space-separated origins such as the demo at `https://<origin_name>`, call the Issuer. This enables CORS only. |
| Proof-of-work puzzle | no | Creates the puzzle state and serves `/freebird/pow/` to anyone. |
| App admission | no | Creates the application store and serves `/freebird/app/admission`. |
| Issuer state directory | `/var/lib/freebird-issuer/state` | Holds the private key, invitations, and optional admission state. |
| Origin state directory | `/var/lib/freebird-origin/state` | Holds the public keys and spent tokens. |
| Backup directory | none | Sets `backup_dir`, where `setup`, `rotate`, and `retire` write cold backups and a catalog of every key. |

Keep the default state directories with the packaged units. To skip the
questions, copy
[`deploy/freebird.conf.example`](https://github.com/flammafex/freebird/blob/main/deploy/freebird.conf.example)
to `/etc/freebird/freebird.conf`, edit it, and run the same command. The example
explains every option; most deployments change only the names and `backup_dir`.

`setup` refuses before changing anything if a state directory exists, a service
user is missing, or the file is invalid. Then it initializes the Issuer and any
admission methods you chose, initializes the Origin from the Issuer's public key,
gives each state directory to its service user, and writes the first backup. It
never resets a failed or partial initialization: inspect what it left instead.

## 4. Get certificates and install the nginx site

The nginx site needs a certificate for each name, and certbot needs nginx to
answer its HTTP challenge. Break the circle with the plain-HTTP part of the site
first:

```sh
"$bin" render-nginx /etc/freebird/freebird.conf --http-only > /etc/nginx/conf.d/freebird.conf
nginx -t && systemctl reload nginx
for name in issuer.example.org origin.example.org; do
  certbot certonly --webroot -w /var/lib/letsencrypt -d "$name" \
    --deploy-hook "systemctl reload nginx"
done
"$bin" render-nginx /etc/freebird/freebird.conf > /etc/nginx/conf.d/freebird.conf
nginx -t && systemctl reload nginx
```

certbot's timer renews both certificates through the same plain-HTTP blocks and
reloads nginx after each renewal. The rendered site also sets the server names,
TLS settings, upstreams, rate limits, and minimal logs that record only the host
name, method, status, and size of each request. It includes the puzzle and
app-admission routes only when the configuration enables them, so render it
again after changing names, listeners, or admission methods. The
[template](https://github.com/flammafex/freebird/blob/main/deploy/nginx/freebird.conf)
shows the full result.

nginx includes `/etc/nginx/conf.d/` in its `http` context. Keep an existing
default virtual host, because the Freebird blocks are not default servers.

## 5. Start the services and check them

The units start only while `/etc/freebird/serving-enabled` exists. The recovery
procedure removes it so that nothing restarts a half-restored server. Create it,
start both services and the hourly retire timer, and check everything:

```sh
install -o root -g root -m 0644 /dev/null /etc/freebird/serving-enabled
systemctl enable --now freebird-issuer freebird-origin freebird-retire.timer
"$bin" doctor /etc/freebird/freebird.conf --public
```

`doctor --public` checks the configuration, both state directories, the keys
that both roles hold, the backup, the nginx file, both running services, and the
public names through DNS, nginx, and TLS as clients reach them. Every line should
read `ok` or `info`, and the last line should report `0 failures`.
[Troubleshooting](troubleshooting.md) explains any other result.

Optionally, let systemd run `doctor` daily and rotate keys every quarter, as
[Maintain a deployment](maintenance.md) describes:

```sh
systemctl enable --now freebird-doctor.timer freebird-rotate.timer
```

## 6. Admit a user and spend a token

Create one invitation, as the Issuer's user so that the code never appears in the
journal or in a command line, and spend it with the test client from the build:

```sh
(umask 077; runuser -u freebird-issuer -- "$bin" provision-live \
  /var/lib/freebird-issuer/state) > /root/freebird-invitation
target/release/examples/loopback_client --tls-ca /etc/ssl/certs/ca-certificates.crt \
  --connect 127.0.0.1 https://issuer.example.org/ https://origin.example.org/ \
  < /root/freebird-invitation
```

Expect `issuance: 200; redemption: 200; replay: 401; invitation retry: 403`: the
token worked once, its second use was refused, and the spent invitation could
not buy another. The test client prints only status codes. It connects to the
given address but checks the certificates against the public names.

An invitation is a bearer secret: anyone who has it can get a token. It expires
after 24 hours and works once. If output fails after provisioning, the invitation
may be lost; provision another.

Your server now issues and accepts tokens. Next:

- [Protect a service](protect-a-service.md) to put the token check in front of
  your own routes, or [integrate an application](integration.md).
- Choose how users are admitted: invitations (below), your application
  ([app admission](app-admission.md)), or the [puzzle](demo.md).
- Read [Maintain a deployment](maintenance.md) for what runs by itself and what
  needs you.

## Provision invitations without stopping the Issuer.

Run `provision-live` as the Issuer's service user to create invitations while
the Issuer serves. The command uses the local control socket:

```sh
issuer=/var/lib/freebird-issuer/state      # used by the commands in the rest of this guide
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

[Maintain a deployment](maintenance.md#rotate-keys) explains when and why to
rotate. This section explains what the commands do.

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

Run `"$bin" doctor /etc/freebird/freebird.conf` after starting the Origin. On an
Origin-only host it reads the remote Issuer's directory with the configured CA
and checks that the Origin challenges with the Issuer's current key.

If this Origin protects a site that you already run on the same name, set
`origin_site = false` and follow [Protect a service](protect-a-service.md)
instead of publishing the rendered Origin site.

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
start, and see [Troubleshooting](troubleshooting.md#a-service-does-not-start).
A state or configuration refusal exits with status 1 and does not
trigger an automatic restart. Correct the cause, then run
`systemctl reset-failed` and start the unit. Do not edit SQLite files or roll
back the clock.

Use [stopped recovery](recovery.md) because a provider snapshot, disk image, or
database copy can reopen spent tokens and invitations if you restart without
invalidating them. The procedure checks key history for compatibility and
invalidates old credentials before you restart. It is not automatic failover.
Retain the state and the old binary until you validate an upgrade, as
[Maintain a deployment](maintenance.md#upgrade-freebird) describes. Startup
rejects older experimental schemas and does not migrate them.
