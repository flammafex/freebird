# Freebird implements Privacy Pass in Rust

Freebird is an **experimental, unreleased** implementation of publicly verifiable Privacy Pass tokens. Do not deploy it as a production authorization system.

Freebird uses RFC 9578 token type `0x0002`, which uses RSA-2048 blind signatures with the RFC 9474 SHA-384/PSS deterministic-message variant.
An Origin verifies tokens with the Issuer's public key and does not receive the signing key.
RFC 9577 defines the HTTP headers for challenges and redemption. Freebird limits issuance through a nonstandard, one-use operator invitation.

## Independent cryptographic review blocks release

GitHub release publishing is blocked pending independent review of the RSA backend and protocol integration, the sole release blocker.
The RFC 9474 library is pinned to a compatibility fork that uses stable RustCrypto RSA. Bidirectional tests against pinned TypeScript and Go implementations passed locally.
[SECURITY.md](SECURITY.md) records the dependency provenance and the limits of the test evidence.

The [deployment guide](docs/deployment.md) covers an experimental single-host setup with nginx terminating TLS for one loopback-only process per role.
One config file drives both services and the nginx file. The `setup` command asks seven questions, writes that file, and initializes both roles, including the Origin's copy of the Issuer's public key.
The [evaluation stack](docs/evaluation.md) runs the Issuer, Origin, nginx, and browser demo in local containers with one command. It is not a supported deployment.
SQLite state is exclusive and crash-durable. The setup has no automatic failover. Restoring a backup requires invalidating old invitations or challenge contexts.

Offline key staging, public-key export, activation, and retirement support one local instance per role. The Issuer's directory lists a scheduled key with its RFC 9578 `not-before` time.
An Origin started from the config file follows that directory: it installs each announced key before the key starts and retires the old key, without a restart. It can follow an Issuer on the same host or a remote Issuer over HTTPS.
The Issuer also publishes the history of every key that has started signing, with a hash chain, so that auditors can verify old tokens offline after a rotation.
On a host with both roles, `systemctl start freebird-rotate` performs a whole rotation, including a cold backup and key-history catalog, and an hourly timer finishes it.
Freebird does not support HSMs, online Issuer rotation, multiple instances per role, or zeroization of superseded key memory.

Use this source checkout to test the protocol. The workspace crates have `publish = false`. The `freebird-crypto` and `freebird-common` crates on crates.io come from the earlier Freebird and do not implement this protocol.

## One admission permits one signing attempt

Run `provision-live` to provision invitations while the Issuer runs. [Application servers](docs/app-admission.md) can request one-use codes under a daily cap and use their own policy to decide which users receive them.

The [integration guide](docs/integration.md) explains how to protect any application route through nginx, optionally bind tokens to one resource, and use the unpublished browser and server packages.
The optional [browser demo](docs/demo.md) lets anyone solve an ALTCHA proof-of-work puzzle for one admission, then obtain and redeem a token in JavaScript.
Browser access and the puzzle are separate settings, so a browser page can use invitations or app-admission codes without exposing a public puzzle.
Proof-of-work raises the cost of collecting admissions but does not establish that a solver is a unique person.

Freebird implements generic batched issuance from draft-ietf-privacypass-batched-tokens-10 as an experimental option: one admission can buy up to `batch_size` tokens in one request.
It also implements scoped tokens with public metadata from draft-ietf-privacypass-public-metadata-issuance-03 as an experimental option: an application can request a code for one scope, such as a ballot, and the resulting token works only at that scope. With the expiration extension, such tokens can carry an expiry and be obtained ahead of use.
With the reverse flow, an application can refund a spent token, give several back in the same exchange, or hand out a standing token that the user later presents to the Issuer instead of an admission code.
With anonymous credits, an admission buys a balance of credits that the user spends route by route without the spends being linkable.
It does not support renewal or a non-consuming token-check endpoint.
It does not provide a general-purpose browser client, published binaries or packages, a published container image, a Kubernetes manifest, or a production authorization deployment.
The [roadmap](docs/roadmap.md) lists the Internet-Drafts that Freebird implements and plans to implement next.

## Three crates separate parsing, signing, and serving

| Crate | Role |
| --- | --- |
| `freebird-common` | This crate strictly parses RFC 9577/9578 type-2 wire data and HTTP headers. |
| `freebird-crypto` | This crate adapts blind RSA for a fixed profile and tests it against independent RFC vectors. |
| `freebird-privacy-pass-service` | This experimental service runs the Issuer and Origin on loopback and stores durable records of admission and spend. |

The reference client tests obtain a challenge, submit one blinded request with an admission, finalize the token, and redeem it once.
They exercise both Axum routers and live loopback HTTP, including rejection of reuse after replay or restart. The reference client is not a general-purpose SDK.

Run these commands to test the workspace, check formatting, lint all targets, and check repository consistency:

```sh
cargo test --locked --workspace
cargo fmt -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
python3 scripts/ci-static-checks.py
```

The [protocol contract](docs/protocol/privacy-pass-phase1.md) defines the implementation profile, and the [RFC fixture provenance](common/test-fixtures/privacy-pass/README.md) identifies the source of its test vectors.
The [local runner guide](docs/quick-start.md) exercises the protocol over loopback, starting with `setup` and a config file.

## Either the MIT or Apache-2.0 license applies

Freebird is available under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE). Read [SECURITY.md](SECURITY.md) before testing or reporting a vulnerability.
