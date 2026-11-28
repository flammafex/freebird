# Freebird's roadmap follows what its applications need

Freebird is experimental. The independent cryptographic review described in [SECURITY.md](https://github.com/flammafex/freebird/blob/main/SECURITY.md) is the sole release blocker. None of these features is a release gate.

## Freebird implements selected Internet-Drafts as experimental options

Freebird implements Privacy Pass drafts that its applications need, ahead of their publication as RFCs. Each draft keeps its own code path and settings, leaves the type-2 path unchanged, and pins one draft revision, so a later revision is a contained change. The independent review covers each draft that Freebird ships.

**Generic batched issuance** from [draft-ietf-privacypass-batched-tokens-10](https://datatracker.ietf.org/doc/draft-ietf-privacypass-batched-tokens/) is implemented for type `0x0002`. The operator sets `batch_size`, and one admission buys up to that many tokens in one request. Freebird's signer reproduces the draft's Appendix A.4 type-2 responses byte for byte, and the pinned `@cloudflare/privacypass-ts` 0.9.0 obtains and redeems a batch from a live Freebird Issuer. Remaining work: libFuzzer targets for the batch codecs, and a demo that obtains several tokens per solved puzzle.

The planned drafts, in order:

1. **Public-metadata issuance**, with the CFRG's partially blind RSA, binds public information such as a ballot, denomination, or period into the signature. It would give Prestige per-ballot eligibility and Scarcity denominations under one key.
2. **The expiration extension** would give tokens a lifetime independent of key rotation, which long-lived scoped tokens need.

Later candidates are the reverse-flow drafts, for exchanging spent tokens for new ones, and anonymous credit tokens, for balances.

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

## Online scheduling would remove the rotation restart

The Issuer's directory announces each scheduled key with its RFC 9578 `not-before` time, and Origins install and retire keys from it while they serve. On a host with both roles, `systemctl start freebird-rotate` performs a whole rotation with a cold backup and catalog, and `freebird-retire.timer` finishes it. Each step stops both services for a few seconds.

**Online scheduling on the Issuer** is the remaining planned step. The Issuer would stage and schedule keys over its control socket and load the new key while it serves. With following Origins, a rotation would then need no restart at all, although the cold backup that records each key change would still stop both services briefly.

## Publishing follows independent review

Freebird builds only from source until the independent review passes. After the review, the plan is to publish release binaries with checksums, a container image, and the browser and server packages.
The release workflow and CI checks block every form of publishing until then. The evaluation stack in `deploy/container/` builds its image locally and is not a release artifact.

## Application demand would justify other admission models

Freebird does not plan to implement these models unless an application needs them:

- **Issuer-to-issuer admission** would let one Issuer act as an Origin for another Issuer's tokens and exchange each token for one local admission. An application that trusts another community can usually request codes on its behalf.
- **Trust in multiple Issuers** would let one Origin accept tokens from more than one Issuer. A single Issuer can serve many independent applications.

## Two proposals have no implementation commitment

Neither of these options is committed:

- **Memory-hard proof-of-work** with Argon2id or scrypt would reduce the advantage of GPUs but require WebAssembly and a less restrictive browser security policy.
- **Post-quantum tokens** would require a standard successor to RSA blind signatures.
