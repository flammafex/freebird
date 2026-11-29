# The Freebird server package requests admission codes

This experimental Node.js ESM package requests Freebird admission codes for an
application and has no dependencies. It requires **Node.js 20 or later**. Use
it from a Git checkout because it is **private and unpublished**.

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
single `POST /freebird/app/admission` with an empty body and
`Authorization: Bearer <key>`. It rejects redirects, times out after 10
seconds, and returns a validated 43-character base64url admission code.
It does not retry automatically.

The function takes a configured Issuer and key and accepts two optional
settings.

- Pass the **configured HTTPS origin** as `issuer` so that the key is sent
  only to the intended Issuer. Omit the path, credentials, query, and
  fragment. Do not accept this URL from the user.
- Pass the application's **`fba_…` secret** from the Issuer as `key` to
  authorize the request.
- Set **`fetch`** to use a different Fetch implementation. The default is
  Node's global `fetch`.
- Set **`allowInsecureLoopback`** to `true` to allow `http://127.0.0.1` for
  tests only. By default, the Issuer must use HTTPS.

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

## Verify published key history and tokens offline

### Experimental scoped admission and metadata tokens

`requestAdmission({ issuer, key, scope, ...options })` accepts an optional
scope of 1–128 visible ASCII bytes. It sends `Freebird-Scope` and requires
the response's scope to match. **Breaking change (unpublished package):**
scoped calls return `{ admission, scope, expires? }`, not a bare code.
Unscoped calls still return a code string.

`requestAdmission({ issuer, key, scope, expires?, …options })` optionally
sends `Freebird-Expires` as a positive whole-hour Unix timestamp. When
requested, the response must include the same expiry. If omitted, the
Issuer may choose a default, returned as `expires`. The Issuer enforces
its configured lifetime window.

`verifyKeyHistory(doc, options)` accepts both type 2 and 0xDA7A (55930),
ordered by activation time then token type. Returned keys include
`tokenType`; `issuanceEnd` is the next activation in that same series.
The chain binds each entry's own token type.

`verifyTokenOffline(token, history, { at?, extensions? })` also verifies
0xDA7A signatures. Supply the serialized Freebird scope Extensions as
`Uint8Array` bytes or canonical padded base64url in `extensions`. It
derives the metadata-dependent public exponent with HKDF-SHA384 and
checks RSA-PSS/SHA-384 with a 48-byte salt over the prefixed message.
Missing, malformed or changed extensions are rejected. These experimental
tokens retain the verification and single-spend limitations below.

It also accepts `[Expiration, Scope]` metadata with precision 3600 and a
positive hourly expiry, returning `expires` alongside the key information.
When `at` is supplied, `at >= expires` is rejected with no clock-skew grace.
Expiring tokens use their signed expiry rather than the old key's
300-second retirement grace as the upper time bound. Omitting `at` checks
the signature and metadata structure, not whether the token has expired.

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
It returns `{ head, keys }`; each key has a hexadecimal `keyId`, `spki` bytes,
`notBefore`, and `issuanceEnd` (Unix seconds, or `null` for the final key).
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
  is refused with 409. An amount above the charge is refused with 400, and an unknown spend with 404.
- **Charging:** settlement does not count against the daily cap, because the credits are the payment.
- **Errors:** `settleCredit` throws a `FreebirdError` with stage `credit` and the HTTP status.
- **Trust:** the spend ID is a secret. Whoever holds it can settle the spend, and settling with
  `used` equal to the charge returns nothing to the client. The Issuer does not check which app
  received the spend, so forward the spend ID only to the route that spent it.

## The tests run without a dependency install

Run `node --test` in this directory. The tests use Node's built-ins, a mocked
`fetch`, and a loopback listener.
