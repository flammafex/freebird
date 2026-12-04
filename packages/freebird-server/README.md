# The Freebird server package requests admission codes

This experimental Node.js ESM package runs on your application server. It
requests Freebird admission codes for users that your application approves,
asks a co-located Origin to check and spend tokens that arrive in your own
messages, verifies the Issuer's published key history and tokens offline,
verifies Issuers' exchange trust lists, and handles the server side of the
experimental reverse flow and anonymous credits. It
has no dependencies and requires **Node.js 22.20, 24.5, or later**: the
Issuer accepts only hybrid post-quantum TLS, which Node.js offers from OpenSSL
3.5 on. With Node.js's built-in fetch, an HTTPS Issuer is refused with a
`TypeError` when `process.versions.openssl` is older than 3.5;
`hasPostQuantumTls()` reports the same check. Use it from a Git checkout
because it is **private and unpublished**.

## One request exchanges an application key for an admission code

Call `requestAdmission` after checking that the user is eligible.

```js
// Relative to the root of the checkout; adjust the path in your application.
import { requestAdmission } from './packages/freebird-server/src/index.mjs';

// After verifying the user is eligible:
const code = await requestAdmission({
  issuer: 'https://issuer.example',
  key: process.env.FREEBIRD_APP_KEY,
});
// Hand only `code` to the eligible user, never the app key.
```

`requestAdmission({ issuer, key, fetch?, allowInsecureLoopback? })` sends a
single `POST /freebird/app/admission` with an empty body. The key itself is
never sent: `Authorization` carries a proof of possession, an HMAC over the
request, the current time, and a fresh nonce, which the Issuer accepts once
within 60 seconds of its clock. Keep the server's clock synchronized; a 401
from an Issuer whose `Date` differs by more than 60 seconds says so. The
function rejects redirects, times out after 10 seconds, and returns a
validated 43-character base64url admission code. It does not retry
automatically. `reverseIssue` and `settleCredit` send the same kind of proof.

To send a request with your own HTTP client, build the header with
`appAuthorization(key, { path, scope?, expires?, body? })`, passing the exact
headers and body that the request carries. Each value is valid for one
request.

The function takes a configured Issuer and key and accepts two optional
settings.

- Pass the **configured HTTPS origin** as `issuer` so that proofs go only to
  the intended Issuer. Omit the path, credentials, query, and
  fragment. Do not accept this URL from the user.
- Pass the application's **`fba_<name>.…` key** from the Issuer's `app-add`
  as `key`.
- Set **`fetch`** to use a different Fetch implementation. The default is
  Node's global `fetch`.
- Set **`allowInsecureLoopback`** to `true` to allow `http://127.0.0.1` for
  tests only. By default, the Issuer must use HTTPS.

### Request a code for one scope (experimental)

When the Issuer runs with `public_metadata = true`, pass `scope` to request a
code that buys one scoped token (type `0xDA7A`) for that scope only:

```js
const { admission, scope, expires } = await requestAdmission({
  issuer: 'https://issuer.example',
  key: process.env.FREEBIRD_APP_KEY,
  scope: 'ballot:42',
});
```

- A **scope** is 1–128 visible ASCII characters. The function sends it in
  `Freebird-Scope` and requires the response to name the same scope.
- A **scoped call returns an object**, `{ admission, scope, expires? }`,
  instead of a code string.
- Set **`expires`** to a positive whole-hour Unix timestamp to send
  `Freebird-Expires` when the Issuer sets `max_token_lifetime_hours`. The
  response must include the same expiry. Without it, the Issuer may choose a
  default and returns it as `expires`. The Issuer enforces its configured
  lifetime window. Give the expiry to the user with the code, because the
  browser package needs both.

## Errors distinguish rejected keys from busy Issuers

Check the exported `FreebirdError` for `status` and `reason`. On `401`, the
Issuer rejected the key. Check the key's configuration and whether it was
revoked. On `429`, the daily cap was reached or the Issuer is busy. On `429`
or `503`, `retryAfter`, when present, gives the suggested wait in seconds
from `Retry-After`.

A network error or timeout may have no `status`. Malformed success data
causes a protocol error. An invalid key format or invalid options cause a
`TypeError`. Keep the Issuer's raw errors and responses on the server.

## The key stays on the server when a code is sent to a user

Keep the **application key on the server** and check user eligibility there
before requesting admission. Send each code to exactly one eligible user
over HTTPS in a response that must not be cached.

Each code can be used once and is valid for up to 24 hours. Keep application
keys, admission codes, and tokens out of logs, URLs, and analytics.

The server package has no peer dependency and uses Node's built-in cryptography. The
separate [browser client](../freebird-client/README.md) uses
`@cloudflare/privacypass-ts@0.9.0` as a peer. The client uses only the RSA path,
but the advisory for its transitive `sjcl` dependency remains unresolved:
[GHSA-2w8x-224x-785m](https://github.com/advisories/GHSA-2w8x-224x-785m).

## Check and spend tokens that arrive in application messages

Use these two functions when a token reaches your application outside an
nginx-protected route, for example in a WebSocket message, a peer-to-peer
message, or a command-line tool, or when you must validate a request before
its token is spent. The application must run on the same host as the Origin.
The [integration guide](../../docs/integration.md#check-tokens-in-application-code-when-nginx-cannot)
explains the pattern and its trust requirements.

```js
import { fetchChallenge, redeemToken } from './packages/freebird-server/src/index.mjs';

const origin = 'http://127.0.0.1:8082';
const challenge = await fetchChallenge({ origin, scope: 'ballot:42' });
// Send `challenge` to the client. It returns authorizationHeader(token) in its message.
const accepted = await redeemToken({ origin, authorization, scope: 'ballot:42' });
```

`fetchChallenge({ origin, scope?, fetch?, timeout? })` asks the Origin's
`GET /private-token/protected` route for a challenge and resolves to the
`WWW-Authenticate` value, which the client passes to `obtainToken`. With
`scope`, it sends `Freebird-Scope`, and the challenge is for that scope.

`redeemToken({ origin, authorization, scope?, fetch?, timeout? })` sends the
client's `PrivateToken token="…"` value, with `extensions="…"` for a scoped
token, to the same route:

- It resolves to **`true`** only when the Origin verified and spent the token.
- It resolves to **`false`** when the Origin refused the token: invalid,
  already spent, expired, or for another scope.
- It **throws** a `FreebirdError` with stage `redemption` for everything
  else: 400 for a malformed or repeated scope, 429 when the Origin is busy,
  503 when its store is unavailable, any other status, a network failure, or
  a timeout. `status` and `retryAfter` are set when available. Never treat
  an error as acceptance.

Both functions validate their input before any request and throw `TypeError`
for invalid input:

- Set **`origin`** to the Origin's loopback listener: `http://` with a numeric
  `127.x.y.z` or `[::1]` host, an optional port, and no path, query, or
  credentials.
- Set **`scope`**, when you use one, to 1–128 visible ASCII characters. Derive
  it from your own server state, never from client input, because the Origin
  trusts the header from loopback.
- Pass **`authorization`** exactly as the client sent it. It must start with
  `PrivateToken`, contain no control characters, and be at most 8,192
  characters long.

`fetchChallenge` throws a `FreebirdError` with stage `challenge` on any
response other than a 401 with a `PrivateToken` challenge. Neither function
retries. Set `timeout` in whole milliseconds; the default is 10 seconds.
Errors never contain the token, the `Authorization` value, or the scope.

## Verify published key history and tokens offline

An application that publishes spent tokens, such as a voting record, can let
anyone check them later without asking the Issuer:

```js
import {
  fetchKeyHistory, verifyKeyHistory, verifyTokenOffline,
} from './packages/freebird-server/src/index.mjs';

const doc = await fetchKeyHistory({ issuer: 'https://issuer.example' });
const history = verifyKeyHistory(doc, { issuerName: 'issuer.example' });
const signed = verifyTokenOffline(tokenBytes, history, { at: Date.now() / 1000 });
```

`fetchKeyHistory({ issuer, fetch?, allowInsecureLoopback? })` fetches
`GET /freebird/key-history`, requires HTTP 200 and JSON, rejects redirects,
times out after 10 seconds, and caps the streamed body at 1 MiB. It uses the
same Issuer URL rules as `requestAdmission`; insecure loopback is for tests only.
It returns the parsed document, not a verified history.

`verifyKeyHistory(doc, { issuerName, previousHead? })` validates the identity,
public keys, hourly activation times, hash chain and head. Save the returned
`head` and pass it as `previousHead` next time to require prefix continuity.
It returns `{ head, keys }`; each key has a hexadecimal `keyId`, its
`tokenType`, `spki` bytes, `notBefore`, and `issuanceEnd` (Unix seconds, or
`null` for the final key of its type).
The hash chain is not an authenticated signature: obtain the initial history
from a trusted Issuer and retain your checkpoint.

`verifyTokenOffline(token, history, { at? })` accepts a 354-byte `Uint8Array`
or the canonical **padded base64url token value**, without the Authorization
header wrapper. Pass a history returned by `verifyKeyHistory`. It checks the
type, key ID and RSA-PSS/SHA-384 signature, returning
`{ keyId, notBefore, issuanceEnd }`. Optional `at` is Unix seconds: it requires
`notBefore <= at < issuanceEnd + 300`, with no upper bound for the final key.
Omitting `at` checks only the signature. Invalid data throws.

This proves that the Issuer signed the token with a published key. It does
**not** establish which Origin challenge or scope the token was for, prove
when it was redeemed, or prove single spending. Callers must enforce those
properties and uniqueness themselves, for example by requiring every token
or nullifier to appear only once in a public set.

### Scoped and fetch-ahead tokens (experimental)

The key history lists scoped-token keys (type `0xDA7A`, 55930 in JSON)
alongside ordinary ones, ordered by start time and then token type. The hash
chain covers each entry's own type, and `issuanceEnd` is the next start time
among keys of the same type.

`verifyTokenOffline(token, history, { at?, extensions? })` also verifies
scoped tokens. Supply the token's serialized Freebird scope `Extensions` as
`Uint8Array` bytes or canonical padded base64url in `extensions`. It derives
the scope-specific public exponent with HKDF-SHA384 and checks RSA-PSS/SHA-384
with a 48-byte salt over the prefixed message. Missing, malformed, or changed
extensions are rejected.

A fetch-ahead token carries `[Expiration, Scope]` extensions, with precision
3600 and a positive hourly expiry, and the result includes `expires`. When
`at` is supplied, `at >= expires` is rejected with no clock-skew grace. The
signed expiry, not the old key's 300-second grace, is the upper time bound.
Omitting `at` checks the signature and extension structure, not whether the
token has expired. Scoped tokens have the same limits as ordinary tokens.

## Verify an Issuer's exchange trust list (experimental)

An Issuer with [exchange between Issuers](../../docs/deployment.md#accept-tokens-from-other-issuers)
publishes the Issuers that it trusts as a hash-chained trust list. Check it
the way you check the key history:

```js
import { fetchTrustList, verifyTrustList } from './packages/freebird-server/src/index.mjs';

const doc = await fetchTrustList({ issuer: 'https://issuer.example' });
const list = verifyTrustList(doc, { issuerName: 'issuer.example', previousHead: savedHead });
// list.latest.sources: who this Issuer trusts now, and on what terms.
```

`fetchTrustList({ issuer, fetch?, allowInsecureLoopback? })` fetches
`GET /freebird/exchange-sources` with the same URL rules, redirect refusal,
timeout, and 1 MiB limit as `fetchKeyHistory`. It returns the parsed document,
not a verified list.

`verifyTrustList(doc, { issuerName, previousHead? })` checks the format and
the Issuer's name, re-encodes every version exactly as the Issuer does, and
recomputes the chain and head. With `previousHead`, it also requires that head
to appear in the chain, so the list extends the one that you saw before. It
returns `{ head, versions, latest }`, where `latest` is the newest version or
`null`. Each version lists `sources` with `name`, `issuerName`, `directory`,
`rate`, `output`, `expires`, `cutoff`, `noticeHours` (`null` when the Issuer
recorded the version before it knew its default notice), `active`, and
`keyIds` in lowercase hex. Daily caps are never published. Invalid data and
integers too large for JavaScript to represent exactly throw.

The chain shows that a list extends an earlier one. It cannot stop an Issuer
from showing different lists to different readers; save heads and compare
them, or record them with a public timestamping service, to detect that.

## Refund or return tokens after serving a request (reverse flow, experimental)

When the Issuer runs with `reverse_max_tokens`, the application can give a user tokens back in
the same exchange. nginx forwards the spent token in `Freebird-Redeemed` (uncomment that line
in the app-protection example) and the client's `PrivacyPass-Reverse` request:

```js
import { reverseFromHeaders, reverseIssue } from './packages/freebird-server/src/index.mjs';

const reverse = reverseFromHeaders(req.headers);
if (reverse && requestWasCheap) {
  const value = await reverseIssue({ issuer: 'https://issuer.example', key: process.env.FREEBIRD_APP_KEY, ...reverse });
  res.setHeader('PrivacyPass-Reverse', value);
}
```

- **Charging:** the Issuer issues at most once per token, returns the identical response to a
  retry, and charges the application's daily cap once per token.
- **Errors:** `reverseIssue` throws a `FreebirdError` with stage `reverse` and the HTTP status:
  - 400: malformed request, or the wrong kind or number of tokens.
  - 401: rejected key.
  - 403: invalid token, or a token no longer accepted.
  - 409: the same token with a different request.
  - 429: the Issuer is busy or the cap is reached.
- **Trust:** the Issuer cannot see that nginx spent the token, so it trusts the application to
  send only tokens that reached it through nginx after `auth_request` succeeded.

**Standing tokens:** when the Issuer runs with `standing_tokens = true`, the client's reverse
request may be a standing request, which the application forwards with the same `reverseIssue`
call. The Issuer then issues a standing token: a 0xDA7A token with scope `standing:<app-name>`
and no expiry. The app key must belong to the app named in the scope. The application must give
a standing token only to a client it has vouched for, because the token replaces an admission
code for any number of later purchases, one per token.

## Settle anonymous credits held for the app (experimental)

When the Issuer runs with `credit_amount` and app admission, a route can hold a credit spend for
the app to settle (nginx sends `Freebird-Credit-Mode: hold`). nginx forwards the spend ID in
`Freebird-Credit-Spend`. The application does its work, then settles with the credits it used,
and forwards the returned value in `PrivacyPass-Reverse`, which returns the rest to the client:

```js
import { creditSpendFromHeaders, settleCredit } from './packages/freebird-server/src/index.mjs';

const spend = creditSpendFromHeaders(req.headers);
if (spend) {
  const value = await settleCredit({
    issuer: 'https://issuer.example', key: process.env.FREEBIRD_APP_KEY, spend, used: creditsUsed,
  });
  res.setHeader('PrivacyPass-Reverse', value);
}
```

- **Idempotent:** settling again with the same `used` returns the same value. A different amount
  is refused with 409. An amount above the charge is refused with 400, a key for another
  application with 403, and an unknown spend with 404.
- **Charging:** settlement does not count against the daily cap, because the credits are the payment.
- **Errors:** `settleCredit` throws a `FreebirdError` with stage `credit` and the HTTP status.
- **Trust:** the Issuer accepts a settlement only with the key of the application that nginx
  names in `Freebird-Credit-App` on the route, and refuses any other key with 403. Treat the
  spend ID as a secret anyway: settling with `used` equal to the charge returns nothing to the
  client.

## The tests run without a dependency install

Run `node --test` in this directory. The tests use Node's built-ins, a mocked
`fetch`, and a loopback listener.
