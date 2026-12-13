# Choose where each role runs

Freebird's two services can share one small server or run on separate machines
run by different people. Start with one server; nothing about it prevents you
from moving the Origin, or adding more Origins, later.

| Topology | How to set it up | When it fits |
| --- | --- | --- |
| **One server, both roles** | The [Docker Compose stack](compose.md), or `setup` with [systemd](deployment.md) | A single site or community. The simplest choice: one config file, one nginx site, automatic certificates, retirement, and backups. |
| **One Issuer, Origins on other servers** | `setup` on the Issuer's server, `setup-origin` on each Origin's server ([remote Origin](deployment.md#run-an-origin-for-a-remote-issuer)) | Several sites share one admission policy, or a site runs on a machine that should not hold the signing key. Each Origin follows the Issuer's public directory over HTTPS and needs no secret from it. |
| **Independently run Issuer and Origins** | As above, with each operator running their own part | You accept tokens from an Issuer that someone else runs, or you run an Issuer for other people's sites. The Origin's operator confirms the Issuer's key ID with the Issuer's operator once, at setup. |
| **An existing site as the Origin** | `origin_site = false` and the nginx auth snippet ([Protect a service](protect-a-service.md)) | The routes to protect already live in an nginx site that you run. |
| **One Origin accepting several Issuers' users** | Exchange on your own Issuer ([exchange](deployment.md#accept-tokens-from-other-issuers)) | Freebird-specific. An Origin trusts exactly one Issuer; your Issuer can accept other Issuers' tokens in place of admission codes. |

None of these needs a database server, an orchestrator, a hosted service, or an
account anywhere. Each role keeps its state in SQLite files in its own directory.

## A server that only issues

`setup` always creates both roles. Rotation, backup, and `doctor` all check the
Issuer's keys against a local Origin, so they need one. On a server
whose only job is to issue tokens for Origins elsewhere, keep the local Origin
running anyway and set `origin_site = false`: it publishes nothing, costs almost
nothing, and gives `doctor` a local Origin on which to check that the Issuer's
keys work. Its `origin_name` is never published, but it must differ from the
Issuer's name and stays fixed after setup.

## What sharing roles reveals

Blind signatures stop anyone from matching a spent token to the admission that
paid for it from the token alone. They do not hide the network around it:

- **One operator of both roles** sees, in nginx, the address and time of each
  issuance and each redemption. A user who gets a token and spends it a second
  later from the same address is easy to link. Separating the roles between
  different operators who do not share logs removes that view; running both on
  one server does not, even with separate service users.
- **The application that admits users** knows who received each admission code.
  If it also runs the Origin, the same timing caution applies.
- **Small deployments give small crowds.** A token is anonymous only among the
  tokens issued under the same key, scope, and time window. If five people
  obtain tokens in an hour, a spent token is one of five. Encourage clients to
  obtain tokens ahead of use, where your design allows it, and avoid scopes that
  few users share.
- **Freebird logs little by default.** The rendered nginx site records only the
  host name, method, status, and size of each request, and the services record
  counts, never addresses, tokens, codes, or scopes. Your own site's logs, if the
  Origin protects an existing site, follow your own nginx configuration.

[Concepts](concepts.md#what-each-party-can-and-cannot-learn) summarizes what each
party learns.
