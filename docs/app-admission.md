# Application servers can request one-use admission codes.

Use app admission to let a trusted application server request one-use codes
from the Issuer. The application selects users based on its own policy,
such as membership, a subscription, a voter roll, or a social trust graph.
It gives each selected user one code. The user's client spends it to obtain
one token, which the application's server verifies using the Issuer's public
key as an Origin would.

This feature is experimental and is not for production use. It runs on the
[single-host deployment](deployment.md).

## Blinding prevents linking an admission code to a redeemed token.

Blinding prevents the application, the Issuer, or both together from linking
a distributed code to the token that is redeemed at the Origin. As in any
Privacy Pass deployment, IP addresses and timing can provide a separate way
to correlate activity.

The Issuer records which application requests codes and how many it requests
per day. Freebird does not store user accounts, social graphs, or end-user
identities. Each party has access to different parts of the exchange:

| Party | Information |
|---|---|
| Application server | The server can link each admission code that it distributes to the user who received it. |
| Issuer | The Issuer receives the application's identity and the time of each request for a code. It signs a blinded request and does not receive the resulting token. |
| Origin | The Origin receives a valid token once. The token does not identify the application or user that obtained it. |

## Create the store to enable app admission.

Run the following command once as the Issuer's service user to create
`app-clients.sqlite` in the Issuer state directory:

```sh
runuser -u freebird-issuer -- "$bin" init-issuer-app-admission "$issuer"
```

Initialization fails if the store already exists. Answering yes to app
admission during `setup` creates the store for you. Set
`app_admission = true` in `/etc/freebird/freebird.conf` to serve
`POST /freebird/app/admission`, and render the nginx file again. The Issuer
refuses to start if the setting is true and the store is missing, malformed,
or locked. With `app_admission = false`, the route stays off even if the
store exists. Browser access does not affect this route. Startup does not
create the store.

An Issuer started without a config file serves the route exactly when the
store exists, as the
[local runner](quick-start.md#serve-the-directory-and-challenge-over-loopback-http)
explains.

## Set quotas and control which keys can request codes.

Run these commands as the Issuer's service user to add an application, adjust
its cap, inspect usage, or revoke its key. The commands use the local
control socket while the Issuer serves. They open the store directly while
it is stopped:

```sh
# Prints the new key once. Store it like a password; the Issuer keeps only a value derived from it.
(umask 077; runuser -u freebird-issuer -- "$bin" app-add "$issuer" my-app 500) \
  > /root/my-app.key
runuser -u freebird-issuer -- "$bin" app-cap "$issuer" my-app 1000
runuser -u freebird-issuer -- "$bin" app-list "$issuer"
runuser -u freebird-issuer -- "$bin" app-revoke "$issuer" my-app
```

Use these limits and command results to manage applications:

- Choose an **application name** of 1–64 characters using lowercase letters,
  digits, and `-` so that it can be registered. The store supports up to 256
  applications.
- Set a **daily cap** of 1 to 100,000 to limit how many codes an application
  can receive per UTC day.
- Use `app-list` to **check usage and status**. It prints
  `app <name> <cap> <issued-today> <active|revoked>` once per application,
  followed by `end`.
- Use `app-revoke` to **block a key immediately**. Run `app-add` with a
  revoked name to issue a replacement key and reactivate the application.
  The usage for that UTC day is preserved, so this does not reset the cap.
  Adding a name that is still active fails.
- **Revoke and re-add the application** if `app-add` succeeds but its output
  is lost. The key cannot be recovered.

## Send an authenticated POST to receive one code.

The key, `fba_<name>.<43 characters>`, never leaves the application server.
Each request carries a **proof** instead: an HMAC over the request, the
current time, and a fresh random nonce, keyed by a value derived from the
key. The Issuer accepts each proof once, within 60 seconds of its own clock,
so keep the application server's clock synchronized. Someone who records the
traffic learns nothing that they can reuse, even if they break its TLS
later. The [server package](https://github.com/flammafex/freebird/blob/main/packages/freebird-server/README.md)
builds the proof for you, and the
[protocol contract](protocol/contract.md#applications-prove-possession-of-their-keys)
defines it for other languages.

Send one POST from the application server with the proof in
`Authorization` and no request body:

```http
POST /freebird/app/admission HTTP/1.1
Host: issuer.example.org
Authorization: Freebird-App app="my-app", time="1796300000", nonce="…", mac="…"
```

The status indicates whether the Issuer returned a code:

| Status | Meaning |
|---|---|
| 200 | `{"admission":"<43 characters>"}` contains one code that expires in 24 hours and can be used once. |
| 401 | The proof is missing, malformed, more than 60 seconds from the Issuer's clock, already used, or does not verify, or the application is unknown or revoked. |
| 429 | The daily cap was reached, the Issuer is busy, or the nginx rate limit was reached. For the daily cap, `Retry-After` gives the seconds until the next UTC midnight. A busy Issuer omits `Retry-After`. |
| 400 | The request contained a body, or a `Freebird-Scope` or `Freebird-Expires` header that is malformed, repeated, or not enabled (see below). |
| 503 | A temporary failure prevented the request from completing. |

The Issuer counts the request toward the cap before it creates the code.
If creation fails, the request still counts. Give the code to exactly one
user and keep it out of logs. The user's client sends it in
`Freebird-Admission` with one token request, just as it would send an
operator invitation.

Keep the application key on the server. Browsers cannot call this endpoint
cross-site, even if you enable the [browser demo](demo.md). The nginx
template limits the route to POST, a body size of 1 KiB, and 60 requests
per minute per client address with a burst of 20. The
[integration flow](integration.md) uses this endpoint with protected nginx
routes and the browser and server packages.

### Request a code for one scope.

When the Issuer runs with `public_metadata = true`, the application can
add one `Freebird-Scope` header with a scope of 1 to 128 visible ASCII
characters, such as `ballot:42`:

```http
POST /freebird/app/admission HTTP/1.1
Host: issuer.example.org
Authorization: Freebird-App app="my-app", time="1796300000", nonce="…", mac="…"
Freebird-Scope: ballot:42
```

The proof covers the scope, so it cannot be moved to another scope.

The response is `{"admission":"<43 characters>","scope":"ballot:42"}`. The
code buys one scoped token (type `0xDA7A`) for that scope and nothing
else. It is refused for any other scope and for ordinary tokens, and a
refusal leaves it unspent. Protect the matching route with the same scope
in nginx, as described in the [integration guide](integration.md#set-a-scope-to-bind-a-token-to-one-resource).
This lets the application decide who may use each scoped resource, for
example who may vote on each ballot. Each scoped code counts toward the
daily cap like any other code.

The Issuer refuses a scope before it charges the cap: a malformed or
repeated header returns 400, and so does any scope when `public_metadata`
is off. The Issuer sees the scope of every code and request, so use scopes
that many users share.

### Set when a scoped token expires.

When the operator sets `max_token_lifetime_hours`, users can obtain scoped
tokens ahead of time and use them until they expire. Add one
`Freebird-Expires` header with a Unix time on a whole hour, between one hour
and `max_token_lifetime_hours` ahead, such as the time a ballot closes:

```http
Freebird-Scope: ballot:42
Freebird-Expires: 1767225600
```

The response adds `"expires":1767225600`. Without the header, the code
expires at the latest UTC midnight within the maximum. Give every code for
one scope the same expiry, so that the expiry does not distinguish users.
Pass the expiry to the user with the code; the browser package needs both.

## Give tokens back after serving a request.

When the operator sets `reverse_max_tokens`, an application can refund a token or give a user several new tokens in the same exchange. This is the reverse flow. The client sends a `PrivacyPass-Reverse` request with its token. nginx forwards it to the application with the spent token in `Freebird-Redeemed`. The application then posts both to `/freebird/app/reverse` with a proof of its key and returns the result in its own `PrivacyPass-Reverse` response header. The [server package](integration.md#give-users-tokens-back) does this in one call. The Issuer issues at most once per token, returns the same response to a retry, and charges the daily cap once per token. It trusts the application to send only tokens that nginx has spent.

With `standing_tokens = true`, the application can instead hand a well-behaved user a standing token, a scoped token for `standing:<app-name>`. The user later presents it to the Issuer in place of an admission code, to buy new tokens without asking the application again. Stop giving returning users admission codes to require a standing token from them. Each standing token works once, and the daily cap is charged when it is handed out, not when it is spent.

## Settle pay-for-usage credit spends.

With `credit_amount` set, a pay-for-usage route gives the application a spend ID in `Freebird-Credit-Spend`. After serving the request, the application posts `{"spend": "<id>", "used": <credits>}` to `/freebird/app/credit/settle` with a proof of its key, which must belong to the application that nginx names in `Freebird-Credit-App` on that route, and returns the refund in a `PrivacyPass-Reverse` response header. `settleCredit` in the server package does this. Settling does not charge the daily cap, because the user paid with credits. A spend that nobody settles within five minutes is charged in full when the user collects the refund.

## Recovery revokes every application key.

During [stopped recovery](recovery.md), `recover-issuer-admission` revokes
every application key so that a restored database cannot bring back a
revoked key. It also clears all usage. Run `app-add` after recovery to
give each application a replacement key.

## The admission test checks quotas and revocation.

Run `python3 scripts/test-app-admission.py` to check app admission against a
real Issuer. The test adds an application, requests codes up to the cap,
checks for 429, and lists usage. It confirms that issuance accepts a code
and that a revoked key returns 401.
