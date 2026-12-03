# Freebird's roadmap follows the needs of applications that use it

Freebird is experimental. The independent cryptographic review described in [SECURITY.md](https://github.com/flammafex/freebird/blob/main/SECURITY.md) is the sole release blocker. None of these features is a release gate.

## Freebird implements selected Internet-Drafts as experimental options

Freebird implements Privacy Pass drafts that applications using Freebird need, ahead of their publication as RFCs. Each draft keeps its own code path and settings, leaves the type-2 path unchanged, and pins one draft revision, so a later revision is a contained change. The independent review covers each draft that Freebird ships.

**Generic batched issuance** from [draft-ietf-privacypass-batched-tokens-10](https://datatracker.ietf.org/doc/draft-ietf-privacypass-batched-tokens/) is implemented for type `0x0002`. The operator sets `batch_size`, and one admission buys up to that many tokens in one request. Freebird's signer reproduces the draft's Appendix A.4 type-2 responses byte for byte, and the pinned `@cloudflare/privacypass-ts` 0.9.0 obtains and redeems a batch from a live Freebird Issuer. Remaining work: libFuzzer targets for the batch codecs, and a demo that obtains several tokens per solved puzzle.

**Public-metadata issuance** from [draft-ietf-privacypass-public-metadata-issuance-03](https://datatracker.ietf.org/doc/draft-ietf-privacypass-public-metadata-issuance/), with partially blind RSA from [draft-irtf-cfrg-partially-blind-rsa-02](https://datatracker.ietf.org/doc/draft-irtf-cfrg-partially-blind-rsa/), is implemented as token type `0xDA7A`. It binds a public label into the token's signature. With `public_metadata = true`, the label is the route's scope, such as a ballot. An application server requests an admission code for one scope, and a token obtained with that code works only at that scope. An application can therefore limit each ballot, or any other scoped resource, to the users it chooses. The Issuer, Origin, follower, rotation, recovery catalogs, and the browser and server packages support it, and `@cloudflare/privacypass-ts` 0.9.0 obtains and redeems scoped tokens from a live Freebird. Application servers, live invitations (`provision-live --scope`), and scoped puzzles can issue scoped codes, and a Go client built on CIRCL checks interoperability alongside the TypeScript one.

**The expiration extension** from [draft-ietf-privacypass-expiration-extension-00](https://datatracker.ietf.org/doc/draft-ietf-privacypass-expiration-extension/) is implemented for scoped tokens. With `max_token_lifetime_hours`, the application sets each scoped code's expiry, and users can obtain a scoped token ahead of time and redeem it before it expires. The Origin offers one fixed challenge per scope and keeps old keys until their tokens expire. No independent implementation of this draft exists to test against.

**Reverse issuance** from [draft-meunier-privacypass-reverse-flow-07](https://datatracker.ietf.org/doc/draft-meunier-privacypass-reverse-flow/), with its HTTP transport, is implemented for refunds and for returning several tokens per redemption. The application decides after serving a request, and the Issuer signs, so Origins keep only public keys. The Issuer feedback loop is implemented as standing tokens: an application hands a well-behaved user a scoped token for `standing:<app-name>`, which the user presents to the Issuer instead of an admission code. No independent implementation of these drafts exists to test against.

**Anonymous credit tokens** from [draft-schlesinger-privacypass-act](https://datatracker.ietf.org/doc/draft-schlesinger-privacypass-act/) are implemented for balances: one credential holds a number of credits, and a client spends any amount and receives a credential for the remainder. nginx charges a fixed price per route, or holds the price until the application settles what it used. They use new cryptography (BBS signatures and zero-knowledge proofs on curve25519, through an unaudited crate), a WebAssembly client in the browser, and need nginx on the Issuer's host, because only the Issuer can verify a spend. Credit keys rotate at epoch boundaries, offline or live, and a settlement is bound to the application named on the route. Freebird does not plan separate swaps of fixed-denomination tokens, which credit tokens supersede.

## Application servers can request one-use codes

An [application server](app-admission.md) authenticates with its own secret key and requests one-use codes up to a fixed daily cap that the operator sets for that server.
The application uses its own policy to decide which users receive codes. Freebird stores no user accounts or social graph and receives no identities for end users.
The application server can act as an Origin and verify the resulting tokens with the Issuer's public key.

## The integration kit protects application routes through nginx

The [integration kit](integration.md) lets an application protect routes and request codes without implementing Privacy Pass. Each part handles a distinct job:

- **nginx `auth_request`** sends checks for any protected application route to Freebird's Origin. Only requests with a valid, unspent token reach the application. The application does not implement cryptography or replay storage.
- **An optional scope** that the operator configures binds tokens to one resource, such as a ballot or pool identifier. A token obtained for one resource cannot be spent on another.
- **The browser client** uses code from the demo to obtain a challenge, request a token with an admission code, and redeem it at the protected URL.
- **The server helper** requests admission codes from the Issuer.

The browser and server packages are in this repository. They are not published while release publishing is blocked.

## Online scheduling removes the rotation restart

The Issuer's directory announces each scheduled key with its RFC 9578 `not-before` time, and Origins install and retire keys from it while they serve. On a host with both roles, `systemctl start freebird-rotate` performs a whole rotation with a cold backup and catalog, and `freebird-retire.timer` finishes it. Each step stops both services for a few seconds.

**Online scheduling on the Issuer** is implemented for ordinary and scoped-token keys. `rotate-live` stages and schedules keys over the Issuer's control socket, and the Issuer loads them while it serves, so with following Origins a rotation needs no restart. The cold backup that records each key change still stops both services briefly. Credit keys rotate the same way, at epoch boundaries.

## Publishing follows independent review

Freebird builds only from source until the independent review passes. After the review, the plan is to publish release binaries with checksums, a container image, and the browser and server packages.
The release workflow and CI checks block every form of publishing until then. The evaluation stack in `deploy/container/` builds its image locally and is not a release artifact.

## Exchange between Issuers is implemented as an experimental option

An Issuer with `exchange = true` accepts a token from another Issuer that it trusts, in place of an admission code, and issues its own tokens, a scoped token, or a credit credential in return. Origins keep trusting one Issuer, so they never learn which community a user came from. Sources are managed like applications, with a daily cap, a rate, an output, notice hours, and an optional key cutoff for each. The Issuer follows each source's keys and publishes its trust list with a hash chain. Clout's federation between communities and Rendezvous's federation between servers motivated the feature. The [protocol contract](protocol/contract.md#exchange-between-issuers-is-freebirds-own-extension) specifies it, and the [design](design/issuer-exchange.md) explains its choices.

An Issuer can allow up to 16 browser origins, so a source Issuer can allow the pages of the communities that accept its members. Live Safari tests showed that Safari's Private Access Tokens can be exchanged at a Freebird Issuer, and that Safari completes the exchange by itself on `POST /freebird/exchange/<name>`, from the same origin or across origins. The browser package's `exchange: { name, native: true }` option uses that route, as the [design](design/issuer-exchange.md#safari-completes-an-exchange-on-the-post-route) describes. Neither test covered iOS, real cross-site domains, or Apple's rate limits.

## Post-quantum work continues after the transport

Every HTTPS connection already uses TLS 1.3 with a hybrid post-quantum key exchange, so recorded traffic stays confidential. Three steps remain, as [post-quantum readiness](post-quantum.md) explains: application keys should stop crossing the network, so that they stay secret even if TLS were broken; a post-quantum token type needs a specification whose unlinkability holds against unlimited computing power; and releases, once the hold lifts, should be signed with hash-based or hybrid signatures.

## Application demand would justify trust in multiple Issuers

**Trust in multiple Issuers** would let one Origin accept tokens from more than one Issuer. RFC 9576 Section 6.2 warns that each additional Issuer leaks information about the Client to the Origin, and exchange between Issuers covers the applications that motivated the idea. Freebird does not plan to implement it unless an application needs several large, equivalent Issuers.

## Two proposals have no implementation commitment

Neither of these options is committed:

- **Memory-hard proof-of-work** with Argon2id or scrypt would reduce the advantage of GPUs but require WebAssembly and a less restrictive browser security policy.
- **Post-quantum tokens** would require a standard successor to RSA blind signatures.
