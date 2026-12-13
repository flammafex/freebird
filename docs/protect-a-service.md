# Protect a service that you already run

This guide adds a token check to an existing nginx site without changing your
application. Requests to the routes you choose reach the application only with
a valid, unspent token. Everything else on the site keeps working as before.

You need an Issuer first: your own, from the [server guide](deployment.md),
or one that someone else runs. This guide covers the Origin side.

Freebird is experimental. Do not use it to protect anything real until it has
had an independent security review.

## What changes and what does not

| Piece | Changes? |
| --- | --- |
| Your application | No. It receives only requests whose token the Origin has accepted and spent, with the token removed. |
| Your nginx site | Yes: one `include` line, and `auth_request` lines in each protected location. |
| Your pages or API clients | Yes: they must obtain and present tokens. A plain link or HTML form cannot attach a token, so pages use the [browser package](integration.md#the-browser-retries-a-challenged-request-with-one-token). |
| New service on the host | The Freebird Origin, listening on `127.0.0.1:8082` only. |

The Origin's public name, `origin_name`, must be the host name of your site,
such as `app.example.org`. The browser package refuses a challenge that names a
different host from the page it runs on, so with a mismatch no token is ever
sent.

## 1. Point the Origin at your site

On the host that runs your site, configure an Origin whose name is your site's
name. If the Issuer runs elsewhere, use `setup-origin` and answer its four
questions, as the
[remote Origin section](deployment.md#run-an-origin-for-a-remote-issuer)
describes. If this host also runs the Issuer, use `setup`.

Then tell Freebird that your own server block serves that name, so that
`render-nginx` does not write a second one. In `/etc/freebird/freebird.conf`,
which `setup` wrote with `origin_site = true`, change that line to:

```toml
origin_site = false
```

With `origin_site = false`, `render-nginx` writes only the Issuer's site, or
nothing at all on an Origin-only host, and the demo page is not published.

## 2. Install the auth snippet

Render the snippet from the same config file, so that it uses the Origin's
configured listener, and include it in your site's `server` block:

```sh
bin=/usr/local/bin/freebird-privacy-pass-service
mkdir -p /etc/nginx/snippets
"$bin" render-nginx /etc/freebird/freebird.conf --auth-snippet \
  > /etc/nginx/snippets/freebird-auth.conf
```

```nginx
server {
    server_name app.example.org;
    # ... your existing TLS and other settings ...
    include /etc/nginx/snippets/freebird-auth.conf;
}
```

The snippet defines two internal locations:

- **`/_freebird_auth`** checks and spends a token on every request.
- **`/_freebird_auth_writes`** lets `GET` and `HEAD` through without a token and
  checks every other method. Use it when a form is shown and submitted at the
  same URL.

Both forward only the token to the Origin. Cookies and other request headers
never reach it. Including the snippet changes nothing yet; the next step decides
which routes use it.

## 3. Protect the routes you choose

Add `auth_request` to each location that needs a token, and remove the token
before the request reaches your application:

```nginx
location /api/ {
    auth_request /_freebird_auth;
    proxy_set_header Authorization "";
    proxy_set_header Freebird-Scope "";
    proxy_set_header Host $host;            # repeat your other proxy_set_header lines
    proxy_pass http://127.0.0.1:3000;
}
```

Clearing `Authorization` keeps the spent token away from your application, and
clearing `Freebird-Scope` stops a client from sending its own scope header to it.
nginx drops all of a server's `proxy_set_header` lines in a location that sets
any of its own, so repeat the ones your application needs, such as `Host` and
`X-Forwarded-For`, in each protected location. Then check and reload:

```sh
nginx -t && systemctl reload nginx
"$bin" doctor /etc/freebird/freebird.conf
curl -si https://app.example.org/api/ | head -n 1
```

`doctor` should end with `0 failures`, and `curl` should print a `401` status
line: a request without a token gets a `WWW-Authenticate: PrivateToken`
challenge and never reaches your application. Use a curl built with OpenSSL 3.5
or later, such as Ubuntu 26.04's; the curl that ships with macOS cannot connect
if your site, like Freebird's own, accepts only
[hybrid post-quantum TLS](post-quantum.md).

## Recipes

Each recipe uses the snippet above. They differ in which routes need a token and
in how users are admitted, which is the policy that decides who can get tokens.

| Goal | nginx | Admission |
| --- | --- | --- |
| Protect a public API from automated abuse | `auth_request /_freebird_auth;` in `location /api/` | The [proof-of-work puzzle](demo.md) (`pow = true`) for open access, or [app admission](app-admission.md) for your own users. |
| Restrict a registration or submission endpoint | `auth_request /_freebird_auth_writes;` in `location = /register`: the form loads freely and each submission spends one token | Invitations from `provision-live`, or app admission for users your application approves. |
| Anonymous, rate-limited access | Protect the routes; one token is one request | Your application hands each account a fixed number of codes per day through app admission. Spends cannot be linked to the account. Set `batch_size` so that one code buys several tokens. |
| No accounts at all | Protect the routes | The proof-of-work puzzle. Anyone can get tokens by spending computation, and nobody is identified. Proof-of-work does not prove that each visitor is a different person. |
| Several sites share one Issuer | Each site runs its own Origin with its own `origin_name` and follows the same Issuer | Tokens are bound to the site that challenged for them and cannot be spent at another. |
| One site trusts several Issuers | Not supported directly: an Origin trusts exactly one `issuer_name` | Let your Issuer accept tokens from the other Issuers through [exchange](deployment.md#accept-tokens-from-other-issuers), a Freebird-specific extension. |

### Bind a token to one resource

A *scope* is a label, set by nginx, that a token is tied to: a token obtained
under one scope is refused under any other. Without a scope, a token works on
any protected route of the site. To make a
token valid for one resource only, such as one poll, copy `_freebird_auth`
into your server block under a new name and set a fixed scope instead of the
empty one:

```nginx
location = /_freebird_auth_poll {
    # ... the same lines as /_freebird_auth in the snippet ...
    proxy_set_header Freebird-Scope "poll:2026-spring";
}
```

Set scopes only in nginx, never from client input, and use labels that many
users share, because a token is anonymous only among tokens with the same
scope. The [integration guide](integration.md#set-a-scope-to-bind-a-token-to-one-resource)
explains scopes for resources chosen by the request, such as ballots.

## Test the protected route

Run [`doctor`](troubleshooting.md#start-with-doctor) after each change. To test
a real token against your route, you need an invitation and the test client
from a checkout of this repository. First, on the Issuer's host, create the
invitation as the Issuer's service user:

```sh
(umask 077; runuser -u freebird-issuer -- "$bin" provision-live \
  /var/lib/freebird-issuer/state) > invitation
```

Copy the `invitation` file privately to the machine with the checkout, then run
the client there. It requests the route without a token, obtains one token for
the challenge, spends it, and checks that a second use is refused:

```sh
cargo build --release --locked -p freebird-privacy-pass-service --example sidecar_client
target/release/examples/sidecar_client --method POST --tls-ca /etc/ssl/certs/ca-certificates.crt \
  --connect <your-site-ip> https://issuer.example.org/ \
  https://app.example.org/register < invitation
```

It prints the three statuses and then your application's response body:

```text
challenge: 401; first: 200; replay: 401
```

The client never prints the invitation or the token.

`scripts/test-existing-site.py` runs this whole guide against real binaries,
nginx, and a stand-in application, including a form route that loads without a
token and a submission that needs one.

## Standards and Freebird-specific parts

Freebird keeps the standard parts standard, so that other Privacy Pass software
can interoperate with them. The parts that decide who gets tokens are its own.

| Part | Standard or Freebird-specific |
| --- | --- |
| The `401` challenge, the `Authorization: PrivateToken` header, and token verification | Standard: RFC 9577, token type `0x0002` (RFC 9578, RFC 9474) |
| The Issuer directory at `/.well-known/private-token-issuer-directory` and key `not-before` times | Standard: RFC 9578 |
| Issuance at `/private-token/issue` | Standard request and response, plus the Freebird-specific `Freebird-Admission` header that carries the admission code. A client that cannot send it cannot get tokens from a Freebird Issuer. |
| Admission: invitations, app admission, the puzzle | Freebird-specific. Privacy Pass calls this role the Attester and leaves it to each deployment. |
| `auth_request` integration, the `Freebird-Scope` header, `origin_site`, the auth snippet | Freebird-specific conveniences between nginx and the Origin on one host. They never leave the host. |
| Exchange between Issuers, key history, metrics | Freebird-specific |
| Scoped tokens, batches, refunds, standing tokens, credits | Experimental, following Internet-Drafts that may still change. See the [roadmap](roadmap.md). |
