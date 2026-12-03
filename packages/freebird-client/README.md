# The Freebird browser package obtains and spends tokens

This experimental ESM package obtains and redeems Freebird Privacy Pass
tokens in a secure browser context with Web Crypto and Fetch. Use the package
from a Git checkout because it is **private and unpublished**.

The package ships unbundled source. Install the exact peer dependency
`@cloudflare/privacypass-ts@0.9.0` in your project and configure your bundler
to resolve it to one copy. The repository's [demo build](../../demo/web/README.md)
uses esbuild with its own `node_modules` to resolve the dependency for imports
from the checkout.

The sections below start with the ordinary flow: obtaining one token and
retrying a protected request with it. Later sections cover the experimental
options that an Issuer can enable: scoped tokens, batches, the reverse flow,
standing tokens, and anonymous credits.

## One call obtains a token and retries a challenged request

Import `fetchWithToken` to request a protected resource.

```js
// Relative to the root of the checkout; adjust the path in your application.
import { fetchWithToken } from './packages/freebird-client/src/index.mjs';

const response = await fetchWithToken(
  new URL('/private-token/protected', location.origin),
  { issuer: 'https://issuer.example', admission: code },
);
```

The package provides four functions for requesting resources, obtaining tokens,
formatting authorization headers, and requesting admission codes.

- Call **`fetchWithToken(url, { issuer, admission, init, ...options })`** to
  request an absolute protected URL and get a `Response`. The first request
  has no token. On `401` with a valid `PrivateToken` challenge, the function
  obtains one token and retries once with `Authorization: PrivateToken token="…"`.
  A second `401` throws. Other Origin responses are returned unchanged.
  `init` accepts `method`, `headers`, `body`, and `signal`. Pass a string or
  `Uint8Array` as `body`. The `signal` applies to the protected requests. The
  headers in `init` cannot include `Authorization` or `Freebird-Admission`.
  Use this function only if the Origin rejects unauthenticated requests
  before making changes, because a request with a body can be sent twice.
- Call **`obtainToken(challengeHeader, { issuer, admission, ...options })`**
  with the full `WWW-Authenticate` header to get a serialized token as a
  padded base64url string. Before sending the blind-RSA issuance request, the
  function checks the issuer name and the advertised type-2 key against the
  configured Issuer's directory. The issuer name check includes the port.
  The issuance URI must stay on the configured Issuer's origin.
- Call **`authorizationHeader(token)`** to format an `Authorization` header
  value when your code handles redemption.
- Call **`admissionFromPow(issuer, payload, options?)`** to exchange an ALTCHA
  solution for one 43-character admission code. The function posts the
  payload to `/freebird/pow/admission`. Solve the proof before calling it.
  With `options.scope`, request the puzzle with the same `Freebird-Scope`
  header, solve it, and pass the payload with the scope. The function then
  returns `{ admission, scope, expires? }`, where `expires` is a Unix time
  present only when the code expires. The code buys one token for that scope.
  A proof solved for another scope is refused before any request is sent.

Pass the HTTPS origin as `issuer`, including any non-default port. Omit the
path, query, fragment, and credentials. Pass an admission code as a string
or a function that returns a code or a promise for one. Use a function if
obtaining a code requires user interaction or a server call. The function is
called at most once, after the directory and challenge have been validated.

Requests omit cookies and other ambient credentials, reject redirects, bypass
caches, and suppress referrers. Set `timeout` to change the per-request limit
from the default of 30,000 milliseconds. Set `fetch` to supply an
implementation other than the platform `fetch`. For tests, set
`allowInsecureLoopback` to allow HTTP on `127.0.0.1` only. The token APIs
accept `onStage(stage)` and pass it the credential-free names `challenged`,
`admitted`, and `issued`.

### Solve the puzzle without the widget

`admissionFromPuzzle({ issuer, solve, scope?, signal?, ...options })` obtains
an admission code through the Issuer's proof-of-work puzzle in a program
without a page, such as a command-line tool or a Node.js service. It fetches a
challenge from `/freebird/pow/challenge`, calls your `solve(challenge,
{ signal })`, and exchanges the solution through `admissionFromPow`. It returns
a code, or `{ admission, scope, expires? }` when you pass `scope`.

The package does not include a solver, so it adds no dependency. The headless
library in the pinned `altcha` 3.6.0 package, which the demo also uses, works
in Node.js and in browsers. In Node.js, use 22.20, 24.5, or later, because the
Issuer accepts only hybrid post-quantum TLS:

```js
import { solveChallenge, pbkdf2 } from 'altcha/lib';
import { admissionFromPuzzle } from './packages/freebird-client/src/index.mjs';

const code = await admissionFromPuzzle({
  issuer: 'https://issuer.example',
  solve: challenge => solveChallenge({ challenge, deriveKey: pbkdf2.deriveKey }),
});
```

One `timeout` covers the whole exchange, including solving. The default is 30
seconds; raise it for slow devices. `signal` aborts the call at any point,
and a solver that ignores the signal no longer holds up the call. A solver that
returns nothing, throws, or finishes after the deadline produces an error, and
no proof is sent. Errors use stage `admission`. Solving takes a few seconds on
one core.

## Errors identify the failed stage and reason

Check the exported `FreebirdError` for `stage` and `reason`, and for `status`
when available. The `stage` can be `directory`, `challenge`, `admission`,
`issuance`, `access`, `storage`, or `exchange`. The `reason` can be `http`, `protocol`, `network`,
`timeout`, or `aborted`. HTTP status codes distinguish the following cases.

| Status | Meaning |
| --- | --- |
| `403` | The proof of work or admission code was refused. Obtain a fresh one. |
| `422` | The Issuer key does not match. Fetch a fresh challenge before trying again. |
| `429` | The service is busy. If `retryAfter` is present, it gives the suggested wait in seconds. |
| `401` at `access` | The Origin refused the token. No further retry is made. |

The `retryAfter` property can also be set on `503`. A cross-origin endpoint
must expose `Retry-After` for the client to read it; Freebird's Issuer exposes it to
its configured `browser_origin`. Invalid caller
configuration throws `TypeError`. Errors from admission and stage callbacks
that you provide propagate to the caller.

## Configured origins control where credentials are sent

Keep the application key on the server and configure the browser to use
trusted origins.

- Keep the **application key on the server**, for example by using the
  [server package](../freebird-server/README.md). Give the browser only an
  admission code. One code authorizes one issuance, and each token can be
  redeemed once. If issuance fails, do not assume that the code is still usable.
- Keep **keys, admission codes, and tokens** out of logs, URLs, and analytics.
  Keep tokens in memory unless a user needs them across sessions, and then keep
  them only in a [token store](#keep-tokens-for-later-in-a-token-store). Use
  secure, configured Issuer and protected origins. Do not derive them from
  untrusted input.
- Set **`browser_origin`** in the Issuer's config file to the page's origin,
  or to a space-separated list of up to 16 origins. The Issuer then allows the
  `Content-Type`, `Freebird-Admission`, `Authorization`, and `Freebird-Scope`
  request headers from those origins only. This does not turn on the proof-of-work
  puzzle. If the protected resource is cross-origin, configure it to allow
  `Authorization` and expose `WWW-Authenticate`.

The pinned peer's transitive `sjcl` dependency is affected by
[GHSA-2w8x-224x-785m](https://github.com/advisories/GHSA-2w8x-224x-785m), which
concerns elliptic-curve point validation. The client uses only the peer's
public-verification RSA path, but the dependency finding remains unresolved.

## Keep tokens for later in a token store

Some tokens are obtained now and spent later: fetch-ahead scoped tokens,
standing tokens, refunded tokens, and the rest of a batch. A token store holds
them between the two steps, so that no app has to write its own storage. The
package provides three stores with the same interface:

| Store | Where | Keeps tokens |
| --- | --- | --- |
| `MemoryTokenStore()` | Browsers and Node.js | Until the page or process ends. Use it unless a user needs tokens across sessions. |
| `IndexedDBTokenStore({ name })` | Browsers | Across sessions, in the page origin's IndexedDB database `name`. |
| `FileTokenStore({ path })` from `freebird-client/node` | Node.js | Across runs, in one file. |

```js
import { IndexedDBTokenStore, fetchToken, fetchWithToken } from './packages/freebird-client/src/index.mjs';

const store = new IndexedDBTokenStore({ name: 'freebird-tokens' });
const options = { issuer: 'https://issuer.example', admission: code, store };
// Now: obtain a fetch-ahead token. With `store`, only a summary comes back.
await fetchToken('https://app.example/ballot/?ballot=42', options);
// Later, perhaps in another session: the stored token is taken and presented.
const response = await fetchWithToken('https://app.example/ballot/?ballot=42', {
  ...options, init: { method: 'POST', body: vote },
});
```

Every store has these asynchronous methods:

- **`put(entry)`** checks and stores one entry.
- **`take({ issuer, origin, scope, kinds })`** removes and returns the matching
  entry that expires first, or `null`. It removes the entry *before* you
  present the token, because a presented token may be spent even if the
  response is lost. Without `scope`, only unscoped entries match. Expired
  entries that it finds are discarded.
- **`list()`** and **`count(match?)`** report kinds, Issuers, Origins, scopes,
  and validity, never token values. **`prune()`** removes expired entries, and
  **`clear()`** removes everything.

Each entry records its kind (`ordinary`, `scoped`, `standing`, or `refund`),
its Issuer and Origin, its scope, and an absolute `notAfter` time:

- An **ordinary** token is valid until its challenge's deadline, computed from
  the challenge's `max-age` when it was received, minus 30 seconds.
- A **fetch-ahead** scoped token is valid until its expiry.
- A **refund** keeps the deadline of the token that it replaced, and its entry
  keeps the challenge that it was bound to. When you present a token outside
  the store with `fetchWithReverse`, pass `challengeReceivedAt` (Unix seconds)
  so that a refund cannot outlive the original challenge.
- A **standing** token has no expiry. It is stored with the Issuer as its
  Origin, because it is spent at the Issuer, under the scope
  `standing:<app-name>`. When it is taken, the store checks the Issuer's key
  history and discards the token if the Issuer no longer accepts its key. If
  the history cannot be fetched, the store returns the token and lets the
  Issuer decide. Pass `fetch`, `timeout`, or `allowInsecureLoopback` to the
  store's constructor to control that request.

The token functions accept the store as the `store` option. Without it, they
behave exactly as before:

- **`fetchWithToken`** and **`obtainToken`** take a matching entry before they
  ask for an admission code. If the Origin refuses a stored token,
  `fetchWithToken` throws its usual `access` error and does not spend an
  admission code in the same call.
- **`fetchToken`**, **`obtainTokens`**, and **`fetchWithReverse`** put their
  tokens into the store. The store then owns them, so these calls return no
  token values: `fetchToken` returns the entry's summary, `obtainTokens` the
  number of tokens stored, and `fetchWithReverse` `{ response, stored }`.

`saveWallet(store, wallet)` and `loadWallet(store)` keep one `CreditWallet` in
the same store. `loadWallet` returns `null` when none is saved.

`FileTokenStore` keeps a versioned file with mode `0600` in a directory with
mode `0700`. It creates the directory if needed and refuses an existing one
with other permissions. It replaces the file atomically
and uses a lock file so that two processes never take the same token, and it
recovers a lock left by a process that has exited. A corrupt file or an
unknown version is an error, never silently replaced. In browsers, one
IndexedDB transaction per `take` keeps two tabs from taking the same token.
Store failures throw a `FreebirdError` with stage `storage`.

Stored tokens are bearer secrets, and the stores do not encrypt them. Any
script that runs on your page can read the page's IndexedDB, and a stored
scope such as `ballot:42` can reveal what a user takes part in. Use a strict
Content Security Policy, keep nothing that identifies the user next to the
tokens, and do not sync a store across devices.

## Scoped tokens with public metadata (experimental)

When the Issuer runs with `public_metadata = true`, a scoped route challenges
for token type `0xDA7A`. The token functions handle it without extra options:

- **`obtainToken(challengeHeader, options)`** chooses the token type from the
  challenge. For `0xDA7A`, it requires exactly one Freebird scope extension
  and uses `ClientWithMetadata` in PSS mode. It returns
  `{ token, extensions }`, both canonical padded base64url strings, where an
  ordinary token is returned as a string. Pass either form to
  `authorizationHeader(result)`.
- **`fetchWithToken(url, options)`** handles both forms, including the
  `extensions` authorization parameter.
- **Directory keys** are checked against the series that matches the token
  type, and keys that have not started yet are not usable.
- **The admission code must authorize that scope.** HTTP 400 and 403 surface
  as issuance errors with the HTTP status. Codes and tokens are never logged.
- **`obtainTokens`** refuses scoped batches with a `FreebirdError` before it
  requests admission.

### Fetch ahead with an expiration

When the Issuer also sets `max_token_lifetime_hours`, scoped tokens carry an
expiry, so a page can obtain one early and present it later.

`obtainToken(challengeHeader, { …, expires? })` accepts a positive whole-hour
Unix timestamp. An admission callback may instead return
`{ admission, expires }`; if both supply an expiry, they must match.
The client prepends Expiration (precision 3600) to the suggested scope.
It rejects malformed or stale explicit expiry options before invoking the
admission callback. Local validation allows five minutes of clock skew
(`E > localNow - 300`); this does not extend the Origin's strict `now < E`
acceptance window. Callback-provided expiry is validated after the callback.

`fetchToken(url, { issuer, admission, expires?, …options })` GETs a scoped
route for its challenge and returns `{ token, extensions, expires? }`
without redeeming it. Later, either use `authorizationHeader(result)` or
`fetchWithToken(url, { issuer, token: result, …options })`. Providing `token`
presents it directly, without obtaining a new admission or token. The result
can be serialized and restored, but the token itself is still **single-use**,
not reusable across successful redemptions. To keep it across sessions, pass a
[token store](#keep-tokens-for-later-in-a-token-store) as `store` instead;
`fetchToken` then returns only a summary, and `fetchWithToken` with the same
`store` takes and presents the token later.

## Obtain several tokens with one admission (experimental)

`obtainTokens(challengeHeader, { issuer, admission, count, ...options })`
uses the same challenge validation, transport settings and admission callback
as `obtainToken`. Set `count` to an integer from 2 to 64; the Issuer must
explicitly enable batching with a sufficient `batch_size`.

```js
import { obtainTokens, authorizationHeader } from './src/index.mjs';
const tokens = await obtainTokens(challengeHeader, {
  issuer: 'https://issuer.example', admission: code, count: 4,
});
// Present each token at most once, using authorizationHeader(tokens[i]).
```

With a [token store](#keep-tokens-for-later-in-a-token-store) as `store`,
`obtainTokens` puts every token into the store and resolves to the number
stored, and `fetchWithToken` with the same store spends them one by one.

This experimental API implements draft-ietf-privacypass-batched-tokens-10
Section 7 QUIC-varint framing, with independent type-2 blinding states.
One admission buys the whole batch. The result is an array of padded
base64url tokens in request order, omitting refused (absent) entries.
It does not retry issuance or redeem automatically. Keep tokens and codes
out of logs and URLs; do not reuse an admission after a network failure.
The pinned privacypass-ts 0.9.0 generic batch API is wire-compatible for
type 2: the interop harness tests four-token issuance, finalization and
individual redemption/replay.

## Get tokens back when you redeem one (reverse flow, experimental)

`fetchWithReverse(url, { issuer, admission, reverse: { count }, ...options })` works like
`fetchWithToken`, and also sends a `PrivacyPass-Reverse` request with the token
(draft-meunier-privacypass-reverse-flow-07, HTTP transport -http-00). It resolves to
`{ response, tokens }`. If the application decides to refund the token, or to give
several back, `tokens` holds the new ones; otherwise it is empty.

```js
import { fetchWithReverse } from './src/index.mjs';
const { response, tokens } = await fetchWithReverse('https://app.example/api', {
  issuer: 'https://issuer.example', admission: () => getCode(), reverse: { count: 1 },
});
// Present tokens[0] later with `fetchWithReverse(url, { token: tokens[0], challenge, ... })`.
```

- `count` is 1 to 64 for ordinary tokens and exactly 1 for a scoped token, which keeps the
  redeemed token's scope and expiry.
- Each new token binds the same challenge as the token that was redeemed. A refunded
  ordinary token is therefore usable only while that challenge is accepted, about an hour.
  A fetch-ahead scoped token's refund lasts until it expires.
- To present a stored token, pass `token` and the `challenge` header it was obtained for.
- With a [token store](#keep-tokens-for-later-in-a-token-store) as `store`, returned refund and
  standing tokens go into the store, and the call resolves to `{ response, stored }`.
- A malformed reply throws a `FreebirdError` with stage `reverse`. The request is not retried.

### Standing tokens: vouch for a client once, and spend it later (experimental)

An application can hand out a **standing token** instead of a refund. The client asks for it with
`fetchWithReverse(url, { issuer, admission, reverse: { standing: '<app-name>' } })`. The client
fetches `<issuer>/freebird/standing/<app-name>`, checks that challenge exactly as it checks an
Origin's (the 0xDA7A series, the issuer name, and the key), and sends a standing request as its
`PrivacyPass-Reverse` request. The application forwards it with `reverseIssue` as usual.
`tokens` then holds at most one `{ token, extensions }` with the `standing:<app-name>` scope.
`reverse.standing` excludes `count` (it must be 1 or unset), and it may not be combined with
`expires`. The admission code redeems the origin token. The standing token needs no admission.

To spend a standing token, pass it as `standing` instead of `admission` to `obtainToken`,
`obtainTokens` or `fetchWithToken`. The client validates it before sending and then sends
`Authorization: PrivateToken token="…", extensions="…"` instead of `Freebird-Admission`.
Each standing token buys what one code buys: one type-2 token, or a batch of up to the Issuer's
`batch_size` with `obtainTokens`. A reuse fails with an `issuance` error and status 403.
Exactly one of `admission`, `standing`, and `exchange` must be given. Otherwise the call throws a `TypeError`
before any request. A standing token cannot buy a scoped (0xDA7A) token.

```js
const { tokens: [standing] } = await fetchWithReverse(url, {
  issuer: 'https://issuer.example', admission: () => getCode(),
  reverse: { standing: 'my-app' },
});
// Later, instead of an admission code:
const token = await obtainToken(challengeHeader, { issuer: 'https://issuer.example', standing });
```

With a [token store](#keep-tokens-for-later-in-a-token-store), `fetchWithReverse` stores the
standing token under the Issuer's origin. Take it with
`store.take({ issuer, origin: issuer, scope: 'standing:<app-name>', kinds: ['standing'] })` and pass
the entry as `standing`.

Keep standing tokens as private as admission codes: a holder can buy tokens once for each one.

## Get tokens through another Issuer (exchange, experimental)

When your Issuer accepts tokens from another Issuer through
[exchange between Issuers](../../docs/deployment.md#accept-tokens-from-other-issuers),
pass `exchange` instead of `admission` or `standing`. It works with
`obtainToken`, `obtainTokens`, `fetchWithToken`, `obtainCredential`, and
`fetchWithCredits`:

```js
const response = await fetchWithToken('https://app.example/post', {
  issuer: 'https://issuer.example',
  exchange: {
    name: 'community-a',
    source: { issuer: 'https://issuer.community-a.example', admission: () => codeFromCommunityA() },
  },
  init: { method: 'POST', body },
});
```

`exchange` is `{ name, source: { issuer, admission | standing }, expires? }`.
After it validates your Origin's challenge, the client:

1. fetches your Issuer's challenge for the source `name`, and requires a
   type-2 challenge that names the source as its Issuer, your Issuer as its
   Origin, and a usable key from the source's directory;
2. calls the source `admission` at most once, after both challenges and both
   directories check out, and obtains one source token from the source Issuer
   with it, or with a `standing` token;
3. sends your Issuer its usual issuance request, a single request, a batch of
   `count`, a scoped request, or a credential request, with
   `Authorization: PrivateToken token="…"` carrying the source token and no
   `Freebird-Admission`.

The source Issuer receives only the source admission. Your Issuer receives
only the source token. For a scoped output, give the expiry that your Issuer
requires as `exchange.expires` or the usual `expires` option; if you give both,
they must match. A token taken from a [token store](#keep-tokens-for-later-in-a-token-store),
a token that you supply, or a wallet that can already pay skips the exchange.
A credit exchange does not retry after an epoch change, so the source
admission is never used twice.

An invalid exchange challenge, an unknown source, and your Issuer's refusals
of the source token (400, 403, 429 with `retryAfter`, or 401 for a native
exchange) throw a
`FreebirdError` with stage `exchange`. Other failures keep their usual stages.
Codes and tokens are never logged.

In a browser, the page calls both Issuers across origins. Your Issuer allows
it through `browser_origin`, and the source Issuer must list your page's
origin in its own `browser_origin` too; an Issuer can list up to 16.
Programs outside a browser need no such setting.

### Let the browser obtain the source token

A browser with Private Access Tokens, such as Safari, obtains tokens itself
from Issuers that it trusts, such as Cloudflare's. If your Issuer accepts
such an Issuer as a source, pass `exchange: { name, native: true }`, with an
optional `expires`, and no `source`:

```js
const wallet = await obtainCredential({
  issuer: 'https://issuer.example',
  wasm,
  exchange: { name: 'private-access-tokens', native: true },
});
```

The client posts its usual issuance request to
`<issuer>/freebird/exchange/<name>` without `Authorization` or
`Freebird-Admission`. Your Issuer answers 401 with the source's challenge. A
browser that can satisfy it retries the identical request with a token, and
your Issuer answers the retry with the issuance response. The page never sees
the source token. When nothing answers the challenge, as outside such a
browser, the call throws a `FreebirdError` with stage `exchange` and status
401; offer another admission method then. Safari answers only when the
challenge's Origin, your Issuer's name, equals the host that the page posts
to, so the name must not include a port.

## Anonymous credits: spend credits from a wallet (experimental, unaudited)

Anonymous credits (token type `0xE5AD`, from `draft-schlesinger-privacypass-act-01`) let a user
hold a balance and spend it at a route that costs credits. The cryptography runs in the
WebAssembly module `freebird-credit-wasm`, which this package does not import itself: the app
loads the module and passes it in, so the package has no build dependency. Build the module
first, as its README describes, then load it with the bundler's WebAssembly support or
`initSync`. The page's Content-Security-Policy must allow `'wasm-unsafe-eval'`.

```js
import * as wasm from './freebird-credit-wasm/pkg/freebird_credit_wasm.js';
import {
  CreditWallet, fetchWithCredits, collectRefunds, IndexedDBTokenStore, loadWallet, saveWallet,
} from './packages/freebird-client/src/index.mjs';

// The wallet holds secrets, so protect it like a session. A token store can keep it.
const store = new IndexedDBTokenStore({ name: 'freebird-tokens' });
const wallet = (await loadWallet(store)) ?? new CreditWallet();
try {
  const { response, refund } = await fetchWithCredits('https://origin.example/ballot', {
    issuer: 'https://issuer.example', wallet, wasm, admission: () => admissionCodeFor(user),
  });
} finally {
  await saveWallet(store, wallet);
}
```

- **Persist the wallet after every call, in a `finally`.** The wallet changes in place and
  keeps a spend's pending refund in it before the request goes out, so a reload or a lost
  response does not lose credits. Call `collectRefunds({ issuer, wallet, wasm, fetch })` later to finish
  any refund that was pending.
- **`fetchWithCredits(url, options)`** sends the request. On a `401` anonymous-credit challenge
  it checks the challenge (the issuer, the origin, the key in the directory's `58797` series),
  gets a credential if the wallet cannot pay the cost, spends it, and retries with
  `Authorization`. It resolves to `{ response, wallet, refund }`. `refund` is `'refunded'` when
  the balance is updated, `'pending'` when the refund is not ready within `refundWaitSeconds`
  (default 330), and `response` is `null` when the response was lost and the refund was collected.
- **`obtainCredential(options)`** fetches a credential for the Issuer's current epoch. Pass
  `admission` as a function. The Issuer spends a code even when the client cannot finalize the
  response, so the client calls the function again after a context change at an epoch boundary.
- **Admission:** give exactly one of `admission` (a code, or a function that returns one) or
  `standing` (a standing token). A wallet that already holds a usable credential needs neither.
- **Errors:** `FreebirdError` with the stage `challenge`, `issuance`, `access`, or `refund`. Messages
  are fixed text, and the module's messages for a bad credential are passed through.
- **Limits:** the module does not persist its state. A credential whose response is lost before
  it is finalized needs a new admission code. Keep `refundWaitSeconds` short in an interactive page.

## The blind-RSA tests run when the pinned peer is available

Run `node --test` in this directory with Node 23 or later, because the test
harness resolves the peer through module hooks; the repository uses Node 26. The pure
tests and tests with mocked `fetch` require no dependency install. The
blind-RSA flow tests reuse the peer from the demo's pinned dependency install.
They skip with an explanation if the peer is unavailable. You do not need to
install dependencies in this package.

The interoperability harness in [`interop/ts`](../../interop/ts/README.md)
runs the pinned peer directly against a live Issuer and Origin, including
scoped and fetch-ahead tokens.
