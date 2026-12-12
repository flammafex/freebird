# Freebird checks tokens before requests reach the application.

Use nginx and the Freebird packages to protect application routes without
implementing Privacy Pass in the application. This experimental setup uses
the [single-host deployment](deployment.md) and
[app admission](app-admission.md). Do not use it in production.

nginx controls which requests reach the application, and the Freebird
packages handle admission and tokens:

1. Route protected requests through **nginx and the Freebird Origin** so that
   the application receives only requests that carry a valid, unspent token.
2. Use `packages/freebird-server` to **request admission codes** for users
   who meet the application's access rules.
3. Use `packages/freebird-client` in the browser to **obtain and spend a
   token** on a protected request.

```text
browser ──► nginx ──auth_request──► Freebird Origin (checks + spends token)
   │          └──► your application (only if the token was accepted)
   │
   ├──► your application server ──► Freebird Issuer /freebird/app/admission
   │      (your policy decides)       (returns one admission code)
   └──► Freebird Issuer /private-token/issue (code + blinded request → token)
```

## nginx checks tokens before proxying protected requests.

If your application already has its own nginx site, follow
[Protect a service](protect-a-service.md): set `origin_site = false` and include
the snippet from `render-nginx <config> --auth-snippet`. This section describes
the commented examples in the rendered file, which also cover scopes chosen
per request.

Copy the locations between `BEGIN app-protection example` and
`END app-protection example` in the nginx template into the server block
that serves your application. The example is commented out at the end of
the template. Set the upstream address to your application.

Verify that nginx includes the `auth_request` module so that it can call
the Origin before proxying a request. Ubuntu's packaged nginx includes
the module. Check with `nginx -V 2>&1 | grep auth_request`.

Each protected location handles access as follows:

- Send an **internal `auth_request` subrequest** to the Origin's
  `/private-token/protected` route to check the token. Forward only
  `Authorization` and the `Freebird-Scope` value that nginx sets.
- **Proxy the request to the application** only if the Origin verified and
  spent the token and returned 200.
- **Return the Origin's 401 challenge** with
  `WWW-Authenticate: PrivateToken …` so that the browser can obtain a token.
  nginx does not contact the application for that request.
- **Strip `Authorization` and `Freebird-Scope`** before proxying to the
  application. The Origin has spent the token, so the application does not
  need it.

### Set a scope to bind a token to one resource.

Set `Freebird-Scope` in the internal auth location to bind a token to a
resource such as a ballot, pool, or thread. Without scoping, a token works
on any protected route of the Origin. The template's `/ballot/` example
derives `ballot:<id>` from the query string. A token for `ballot:1` is
refused at `ballot:2` or at an unscoped route. The browser receives a fresh
challenge for the requested scope.

Apply these checks so that clients cannot set arbitrary scopes:

- **Set `Freebird-Scope` only in nginx** so that clients cannot set the value
  directly. Do not forward a client-supplied scope header. The Origin
  accepts this header because it listens on loopback behind nginx. Do not
  expose the Origin's port directly.
- Use **1–128 visible ASCII characters** for a scoped value and an empty
  value for an unscoped request. The Origin returns 400 for two scope
  headers or an invalid value.
- **Allow only listed scope values** in nginx because each distinct scope
  creates challenge records for the hour. Do not copy arbitrary client
  input. The template returns 403 for identifiers outside its list.

The Origin binds the scope by deriving the challenge's redemption context
from its secret, the hour, and the scope. It uses the same cryptography
and preserves the exact bytes of unscoped challenges.

### Limit who can get a token for each scope.

A scope alone stops a token from moving between resources, but anyone with
an admission code can get a token for any scope. To decide who may use
each scope, such as who may vote on each ballot, set
`public_metadata = true` before running `setup`. This experimental option
uses scoped tokens (type `0xDA7A`) that carry their scope in the signature:

- The application requests a code for one scope, as described in
  [app admission](app-admission.md#request-a-code-for-one-scope), only for
  users who are eligible for that scope.
- The Issuer signs a scoped token only with a code for that exact scope.
- On a scoped route, the Origin accepts only a scoped token for the
  route's scope and refuses ordinary tokens. Unscoped routes keep using
  ordinary tokens.

The nginx configuration does not change. The browser package handles the
new challenge and token automatically. The Issuer sees each token's scope,
so a token is unlinkable only among the tokens for that scope. Use scopes
that many users share.

### Let users obtain scoped tokens ahead of time.

With `max_token_lifetime_hours` also set before `setup`, scoped tokens
carry an expiry, and each scoped route offers the same challenge to every
user for as long as its key lasts. A user can obtain a token when the
application approves them and redeem it later, for example vote days
after becoming eligible. This also separates the time a user obtains a
token from the time they use it, which makes the two harder to
correlate. The application sets the expiry when it requests the code, as
described in [app admission](app-admission.md#set-when-a-scoped-token-expires).
The browser package's fetch-ahead helper obtains the token, and one of its
[token stores](https://github.com/flammafex/freebird/blob/main/packages/freebird-client/README.md#keep-tokens-for-later-in-a-token-store)
keeps it until the page presents it, in memory or across sessions.

## The application server requests an admission code for one user.

Register the application once with `app-add` for
[app admission](app-admission.md). Keep its key in the server's secret store.
Request one code when a user meets the application's access rules:

```js
import { requestAdmission } from '../path/to/freebird/packages/freebird-server/src/index.mjs';

const code = await requestAdmission({
  issuer: 'https://issuer.example.org',
  key: process.env.FREEBIRD_APP_KEY,
});
// Send `code` to that one user over your authenticated session. Never log it.
```

With `public_metadata = true`, pass `scope: 'ballot:42'` to get a code
that buys one token for that scope only.

`requestAdmission` throws an error with `status` 429 at the daily cap.
The error's `retryAfter` is the number of seconds until the next UTC
midnight. A revoked or incorrect key results in 401.

Give each code to one user who is ready to request a token. A code can be
spent on exactly one token and expires after 24 hours.

## The browser retries a challenged request with one token.

Use `fetchWithToken` to obtain a token after verifying the Issuer in the
challenge, then retry the protected request:

```js
import { fetchWithToken } from '../path/to/freebird/packages/freebird-client/src/index.mjs';

const response = await fetchWithToken('https://app.example.org/ballot/?ballot=1', {
  issuer: 'https://issuer.example.org',
  // Called at most once, only after the challenge and Issuer directory check out.
  admission: () => fetch('/my-app/admission-code').then(r => r.text()),
  init: { method: 'POST', body: vote },
});
```

After receiving a 401 `PrivateToken` challenge, `fetchWithToken` checks
that the challenge names the configured Issuer and one of its published
keys whose `not-before` time, if any, has passed. A scheduled key that the
directory announces ahead of time does not count until it starts. It then
obtains one admission code, gets one token, and retries the
request once with that token. On a scoped route with `public_metadata`
on, it obtains a scoped token and presents it with its `extensions`. If
the Origin refuses the retry,
`fetchWithToken` throws an error with stage `access`. It does not retry
with the same code or log codes or tokens.

Set `browser_origin` in `/etc/freebird/freebird.conf` to the page's origin,
or to a space-separated list of up to 16 origins, so that the browser can
contact the Issuer. This enables CORS only. The
puzzle stays off unless `pow = true`, so the page can use app-admission codes
alone. Allow `connect-src` to the Issuer in the page's Content Security
Policy. The [browser demo](demo.md) uses the same package.

## Check tokens in application code when nginx cannot.

Some tokens never pass through an nginx-protected route: a vote cast from a
command-line tool, a token inside a WebSocket or peer-to-peer message, or a
request that the application must validate before the token is spent. An
application on the same host as the Origin can ask the Origin directly with
two helpers from the server package:

```js
import { fetchChallenge, redeemToken }
  from '../path/to/freebird/packages/freebird-server/src/index.mjs';

const ORIGIN = 'http://127.0.0.1:8082';   // The Origin's loopback listener.

// 1. Give the client a challenge for the resource.
const challenge = await fetchChallenge({ origin: ORIGIN, scope: 'ballot:42' });

// 2. The client obtains a token for that challenge and sends
//    authorizationHeader(token) back in its own message.

// 3. Validate the rest of the message first, then spend the token.
if (!(await redeemToken({ origin: ORIGIN, authorization, scope: 'ballot:42' }))) {
  // Refuse the message: the token is invalid, already spent, or for another scope.
}
```

On the client, pass the challenge to `obtainToken(challenge, { issuer,
admission })` from the browser package, and send the value of
`authorizationHeader(token)` with the message. The browser package's test
suite runs in Node.js, so a command-line tool can use the same functions.

Treat the results strictly:

- **`true`** means that the Origin verified the token and recorded it as
  spent.
- **`false`** means that the Origin refused it. The client needs a new token.
- **An error** means anything else: a busy Origin (429), an unavailable
  store (503), a malformed scope (400), a network failure, or a timeout.
  Never count an error as acceptance. `redeemToken` does not retry. As with
  nginx, a lost response can spend the token.

The helpers connect only to numeric loopback addresses, because the Origin
listens only on loopback. An application on another host runs its own
Origin that [follows the Issuer](deployment.md#run-an-origin-for-a-remote-issuer).

The application now chooses the scope instead of nginx, and the Origin trusts
the `Freebird-Scope` header because it arrives over loopback. Derive the
scope from server state, such as the ballot that the message is for, and
never copy client-supplied text into it. Allow only valid identifiers,
because on routes without fetch-ahead tokens each distinct scope creates
challenge records for the hour. Keep the Origin's port closed to the network,
and use a single-tenant host, as the
[deployment guide](deployment.md) requires.

This pattern has two advantages over nginx. The application can reject a
malformed or late request before the token is spent, and it keeps the token,
which it can publish and others can
[verify offline](#verify-old-tokens-offline-from-the-published-key-history).
For ordinary HTTP routes, nginx remains the simpler choice.

## Accept members of another community.

An Issuer with [exchange](deployment.md#accept-tokens-from-other-issuers)
enabled accepts a token from another Issuer that it trusts in place of an
admission code. A user admitted by community A can then get your tokens
without a code from your application, and your Origin keeps trusting only
your Issuer. In the browser package, pass `exchange` instead of `admission`:

```js
const response = await fetchWithToken('https://app.example.org/post', {
  issuer: 'https://issuer.example.org',
  exchange: {
    name: 'community-a',   // The source's name in your Issuer's exchange-list.
    source: { issuer: 'https://issuer.community-a.example', admission: codeFromCommunityA },
  },
  init: { method: 'POST', body },
});
```

The client fetches your Issuer's exchange challenge for that source, checks
that it names the source and one of the source's published keys, obtains a
source token with community A's admission code, and exchanges it for your
token. Your Issuer learns that the user came from community A, but your
Origin does not.

In a browser, the page calls both Issuers across origins. Your Issuer allows
it through `browser_origin`, and the source Issuer must list your page's
origin in its own `browser_origin` too. An Issuer can list up to 16 origins,
so community A can allow its own page and the pages of the communities that
accept its members. Programs outside a browser need no such setting.

A browser with Private Access Tokens, such as Safari, can obtain the source
token itself when the source is an Issuer that the browser trusts. Add that
Issuer as a source with 0 notice hours, and pass
`exchange: { name, native: true }` instead of `source`. The client posts its
issuance request to your Issuer's exchange route, the browser answers the 401
with a token on its own retry, and your Issuer exchanges it. Elsewhere, the
call fails with stage `exchange` and status 401, so offer another way in.
Safari answers only if your Issuer's name has no port and is the host that
the page posts to.

## Obtain several tokens for one admission code.

When the Issuer sets `batch_size` above 1, `obtainTokens` in the browser
package turns one admission code into several tokens for the same challenge.
This uses the experimental generic batching from
draft-ietf-privacypass-batched-tokens-10:

```js
import { obtainTokens, authorizationHeader }
  from '../path/to/freebird/packages/freebird-client/src/index.mjs';

const tokens = await obtainTokens(challengeHeader, {
  issuer: 'https://issuer.example.org', admission: code, count: 4,
});
// Spend each token once, for example with authorizationHeader(tokens[i]).
```

All the tokens answer the same challenge, so they work only at the same
Origin and scope, and only until five minutes after the end of the hour.
Request exactly `batch_size` tokens so that the batch size does not
distinguish your users. Each app's daily cap counts batches, not tokens.

## Verify old tokens offline from the published key history.

An application that publishes spent tokens, such as a voting record, can let
anyone check them later without asking Freebird. The Issuer serves
`/freebird/key-history`, which lists every key that has started signing with
a hash chain. The server package verifies the history and a token's signature
with the matching key:

```js
import { fetchKeyHistory, verifyKeyHistory, verifyTokenOffline }
  from '../path/to/freebird/packages/freebird-server/src/index.mjs';

const history = verifyKeyHistory(
  await fetchKeyHistory({ issuer: 'https://issuer.example.org' }),
  { issuerName: 'issuer.example.org', previousHead: savedHead },
);
const signed = verifyTokenOffline(tokenBytes, history, { at: castTime });
```

`previousHead` checks that the history extends the one you saw before. `at`
checks that the token's key could have been redeemed at that time. Offline
verification proves only that the Issuer signed the token with a published
key. It does not show which Origin scope the token was for or that it was
spent once, so require each token to appear once in your published record.

## Give users tokens back.

With `reverse_max_tokens` set before `setup`, the application can refund a
token, for example when a request turned out to need few resources, or
return up to `reverse_max_tokens` new tokens for one spent token. Uncomment
the `Freebird-Redeemed` line in the template's app-protection example so
that nginx gives the application the spent token. In the browser,
`fetchWithReverse` sends the request for new tokens and returns any that the
application gives back. On the server, `reverseFromHeaders` and
`reverseIssue` obtain the signed response to return in the
`PrivacyPass-Reverse` header. A refunded ordinary token is usable for about
an hour, and a refund of a fetch-ahead scoped token lasts until it expires.

With `standing_tokens = true`, the application can return a standing token
instead: `fetchWithReverse` with `reverse: { standing: '<app-name>' }`
asks for one, and the `standing` option of `obtainToken` or
`fetchWithToken` spends it at the Issuer in place of an admission code.
This lets an application keep users who behaved well supplied with tokens
without handing out further codes, and stop doing so for users who did
not.

## Charge credits instead of single tokens.

With `credit_amount` set before `setup`, each admission code buys an anonymous credential holding that many credits, and nginx charges a price per route. A spend can't be linked to the purchase or to other spends, and the user keeps the rest of the balance. The template's commented credit example shows both kinds of route:

- **A fixed-price route** sets `Freebird-Cost` in its internal auth location. The Issuer checks the spend, and nginx returns the remaining balance to the browser in `PrivacyPass-Reverse`. The application needs no code.
- **A pay-for-usage route** also sets `Freebird-Credit-Mode: hold` and names its application in `Freebird-Credit-App`, so that only that application can settle the spend. The Issuer holds the price and gives the application a spend ID in `Freebird-Credit-Spend`. After serving, the application calls `settleCredit` from the server package with the amount it used and returns the result in `PrivacyPass-Reverse`.

In the browser, load the WebAssembly module from `packages/freebird-credit-wasm` (build it with `wasm-pack`) and pass it to `fetchWithCredits` with a `CreditWallet`. The wallet buys a credential with an admission code when it needs one, spends, applies refunds, and collects any refund whose response was lost. Store the wallet's JSON yourself, and treat it as secret, because it holds the user's credentials. The page's Content Security Policy must allow `'wasm-unsafe-eval'` in `script-src`. Credit routes must be served by nginx on the Issuer's host, because only the Issuer can check a spend, and leftover credits expire after `credit_epoch_days`.

## Use the packages from a source checkout.

Use the packages from this repository or vendor them at a fixed commit.
Release publishing requires independent cryptographic review, so the packages
are available only as source in the repository.

Install `@cloudflare/privacypass-ts` 0.9.0 as a peer dependency of the
browser package. Freebird uses only its RSA path. The dependency carries the
`sjcl` ECC advisory
[GHSA-2w8x-224x-785m](https://github.com/advisories/GHSA-2w8x-224x-785m).

## A protected request spends its token once.

A protected request spends its token even if the response is lost. If
the browser needs another token, it must obtain another admission code.
Tokens from a challenge expire five minutes after the end of the hour in
which they were issued.

## The integration test checks token use and scoping.

Run `python3 scripts/test-app-sidecar.py` to check the real Freebird binaries
behind nginx with TLS and a stub application. The test verifies that
unauthenticated requests never reach the application and that a token works
once for GET and for POST. It also verifies that the Origin refuses a token
at another scope and that nginx ignores client-supplied scope headers.
