# Maintain a deployment

After the [server guide](deployment.md), a Freebird host needs about as much
attention as a reverse proxy: renewing certificates, installing updates, and
checking now and then that it still works. This page lists every recurring task,
says which ones run by themselves, and says what happens if you neglect them.

Commands assume the paths from the [systemd setup](deployment.md). With the
[Docker Compose stack](compose.md#maintain-it), run the same tasks with
`./freebird doctor`, `./freebird rotate`, and `./freebird retire` from cron
instead of the systemd timers.

```sh
bin=/usr/local/bin/freebird-privacy-pass-service
conf=/etc/freebird/freebird.conf
```

## What runs by itself and what needs you

| Task | Who does it | If you neglect it |
| --- | --- | --- |
| Install keys the Issuer announces, and retire old ones, on each Origin | The Origin, every five minutes, when `follow_issuer = true` (the default) | Nothing to neglect. If it cannot reach the Issuer, it keeps its keys and logs `key follower:` lines. |
| Remove an old private key after a rotation, and back up after every key change | `freebird-retire.timer`, hourly | Old private keys stay on disk longer than needed, and backups fall behind. Tokens keep working. Without `backup_dir`, the timer fails every hour. |
| Certificate renewal | Your ACME client, such as certbot's timer, with a deploy hook that reloads nginx | Browsers and Origins on other hosts refuse the expired certificate, and nothing works. |
| Health check | `freebird-doctor.timer`, daily, if you enable it, or your own monitoring of `doctor` | You learn about problems from your users. |
| Key rotation | You, with `systemctl start freebird-rotate`, or `freebird-rotate.timer` if you enable it | Nothing breaks. One key signs every token for longer, so a stolen key would be valid for longer. |
| Admitting users | Your application (app admission), the proof-of-work puzzle, or you (`provision-live`) | Users cannot get new tokens. An invitation you created expires unused after 24 hours. |
| Software updates | You | You miss fixes. See [Upgrade Freebird](#upgrade-freebird). |
| Restore after losing a disk | You, from the cold backups that the retire timer writes | See [Backup and recovery](recovery.md). |

Two things in this table never happen without you: generating or scheduling a
new signing key, and restoring state. Both change what clients can verify, so
Freebird treats them as deliberate decisions.

## Check health

`doctor` reads the configuration and the stored keys without stopping or
changing anything, asks both running services for their status over loopback,
and checks that the Origin trusts the key the Issuer signs with:

```sh
"$bin" doctor "$conf"
"$bin" doctor "$conf" --public     # also go through nginx and DNS, as clients do
```

It exits with status 0 when nothing failed and 1 otherwise, so you can run it
from cron, a systemd timer, or your monitoring system. The server guide installs
a timer that runs it once a day; when it finds a failure, `systemctl --failed`
lists `freebird-doctor.service` and `journalctl -u freebird-doctor` shows why:

```sh
systemctl enable --now freebird-doctor.timer
```

Run `doctor` as root to let it inspect state files; as another user it skips the
checks it cannot read and says so. [Troubleshooting](troubleshooting.md) lists
what each finding means.

## Watch the counters and the hourly summary

Both services count what they do, per outcome, and never record who did it. Once
an hour, if anything happened, each logs one summary line:

```sh
journalctl -u freebird-origin -g 'summary'
```

```text
origin summary (last hour): 41 accepted, 37 challenged without a token; refused 2 replayed, 1 expired, 0 unknown key, 0 bad signature, 0 wrong scope, 0 malformed; HTTP 3x400 0x429 0x503
```

In `HTTP 3x400 0x429 0x503`, the number before each `x` is a count: three responses
with status 400, none with 429 or 503. [Troubleshooting](troubleshooting.md#why-are-tokens-refused)
explains each outcome.

The same counters, since the service started, are served in Prometheus text
format on each service's loopback listener, for a Prometheus or other scraper on
the same host:

```sh
curl -s http://127.0.0.1:8081/freebird/metrics    # Issuer
curl -s http://127.0.0.1:8082/freebird/metrics    # Origin
```

nginx never forwards `/freebird/metrics`, so it is not reachable from the
network. The counters hold no token, key, address, scope, or header value. Route
labels are fixed route patterns such as `/private-token/issue`, never the
requested URL.

## Rotate keys

A key rotation replaces the Issuer's signing key. You do not have to rotate on
any schedule, and Freebird never rotates on its own unless you enable the timer.
Rotating limits how long a stolen key stays useful.

A rotation never interrupts tokens. `rotate` announces the new key at least
`key_notice_hours` (one hour by default) plus 15 minutes ahead. Every Origin that
follows the Issuer installs it from the directory during that time. When the new
key's start time arrives, the Issuer signs with it and Origins ask for tokens
under it. Tokens signed with the old key just before keep working until five
minutes after the switch. The retire timer then
removes the old private key and takes a backup.

```sh
systemctl start freebird-rotate              # one rotation now
journalctl -u freebird-rotate -n 20          # when the new key starts
```

The unit stops both services for a few seconds while it works, then starts them
again. To rotate without stopping the Issuer, run
`runuser -u freebird-issuer -- "$bin" rotate-live "$conf"` instead; the retire
timer still takes the backup afterwards.

To rotate on a schedule, enable the packaged timer, which starts
`freebird-rotate` at 04:00 on the first day of each quarter:

```sh
systemctl enable --now freebird-rotate.timer
```

If Origins on other hosts follow this Issuer with a larger `key_notice_hours`,
set this Issuer's `key_notice_hours` to the largest of them, so that every Origin
sees each new key early enough to install it. `doctor` shows the current key,
when it started, and any key that is scheduled to start.

## Upgrade Freebird

Freebird has no releases yet, so an upgrade means building a newer checkout.
Check the new build against your existing state before you switch to it:

```sh
git -C /path/to/freebird pull
cargo build --release --locked -p freebird-privacy-pass-service --bin freebird-privacy-pass-service
/path/to/freebird/target/release/freebird-privacy-pass-service doctor "$conf"
```

The new build's `doctor` reads the state the way the new services will. If it
reports `this binary cannot use this state`, do not install it: the state uses a
format that the new build does not read, and Freebird never migrates or resets
state silently. Read the [changelog](https://github.com/flammafex/freebird/blob/main/CHANGELOG.md)
for what changed.

If `doctor` passes, install the binary and restart both services:

```sh
install -o root -g root -m 0755 /path/to/freebird/target/release/freebird-privacy-pass-service "$bin"
systemctl restart freebird-issuer freebird-origin
"$bin" render-nginx "$conf" > /etc/nginx/conf.d/freebird.conf && nginx -t && systemctl reload nginx
"$bin" doctor "$conf" --public
```

Keep the previous binary until the new one has served for a while. Rendering the
nginx file again picks up template changes; `doctor` also warns when the file on
disk differs from what `render-nginx` would write. A restart refuses requests for
about a second. The records of spent tokens and the unspent admission codes are
on disk, so a restart neither reopens a spent token nor loses a code.

## Change the configuration

Edit `/etc/freebird/freebird.conf`, then let `doctor` predict whether the
services will start with it, before you restart them:

```sh
"$bin" doctor "$conf"
systemctl restart freebird-issuer freebird-origin
"$bin" render-nginx "$conf" > /etc/nginx/conf.d/freebird.conf && nginx -t && systemctl reload nginx
```

Some settings are fixed at `setup` because the Origin's state depends on them:
`issuer_name`, `origin_name`, `public_metadata`, and `max_token_lifetime_hours`.
`doctor` reports a changed name or token lifetime as a failure, because the Origin
would refuse to start. Features that need state, such as `pow`, `app_admission`,
`exchange`, or `public_metadata`, fail the same way when their state is missing,
and `doctor` names the command that creates it.

## Back up

The retire timer writes a cold backup of both state directories, with a
catalog of every key, to `backup_dir` after every key change. That is all the
backup that Freebird needs: tokens and admission codes are deliberately not
restored, because a restored record of spent tokens would let them be spent
again. [Backup and recovery](recovery.md) explains how to restore, and why the
catalog must live outside anything that you might restore with the server.

Keep `backup_dir` on storage that a provider snapshot of the server does not
include, such as a separate volume or a mounted remote disk. `doctor` warns when
the newest backup no longer matches the keys.
