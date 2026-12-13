# Freebird's security policy and release status

Freebird is experimental. Do not deploy it in production, and do not rely on its privacy protection. **Independent security review is the sole release blocker.** Until it passes, the release workflow refuses to publish binaries, packages, or container images.

Freebird and its integration of the blind-RSA library have not undergone an independent security audit. Passing published RFC vectors does not evaluate side channels, fault resistance, parser safety, operations, or privacy. You can use Freebird to evaluate the design, run the tests, and check interoperability.

This document is for security reviewers and for anyone deciding whether to test Freebird. [Concepts and vocabulary](docs/concepts.md) defines the terms that it uses.

## Report vulnerabilities through a private channel

Use GitHub private vulnerability reporting for this repository if it is available. Otherwise, open a public issue that requests a private security contact.
Do not post exploit details, secrets, logs, or proof-of-concept code publicly. In the private report, include the affected commit, steps to reproduce, and expected and actual behavior.
Identify whether the issue concerns the Issuer, Origin, client flow, persistence, or cryptography.

## Independent review is the only open release gate

The independent review must cover these parts, including their timing and fault defenses:

- **Blind RSA:** the pinned compatibility fork of `blind-rsa-signatures`, described [below](#the-lockfile-pins-a-third-party-rsa-compatibility-fork), and Freebird's adapter in `crypto/`.
- **Partially blind RSA for scoped tokens:** the fork's `src/pbrsa.rs` and Freebird's adapter in `crypto/src/public_metadata.rs`.
- **Anonymous credits:** the unaudited `anonymous-credit-tokens` crate, Freebird's wrapper in `crypto/src/credit.rs`, and the WebAssembly build in `packages/freebird-credit-wasm`.
- **The HTTPS client** (`reqwest` with `rustls`, the `aws-lc-rs` provider for hybrid ML-KEM key exchange, and Web PKI roots), configured in `privacy_pass_service/src/tls.rs`, which an Origin uses to follow a remote Issuer and an Issuer uses to follow its exchange sources.
- **The protocol integration:** how the Issuer and Origin parse requests, store one-use state, and use these primitives.
- **Read-only store inspection:** the SQLite virtual file system in `privacy_pass_service/src/fsutil.rs` (`inspect_sqlite`), which `doctor`, `rotation-due`, and backups use to read the stores without creating their WAL or shared-memory files. It is `unsafe` FFI.

Every other gate is met. CI repeats the automated checks on every change, and [recorded evidence](#recorded-evidence-supports-the-met-gates) covers the campaigns and drills:

| Gate | Requirement |
| --- | --- |
| Protocol conformance | Independent RFC vectors pass, and negative tests reject invalid encodings and signatures. |
| Reference flow | A Rust client obtains a real challenge, requests one blind signature with one admission, and redeems the token once. Replays and mismatched tokens are rejected. |
| One-use state | Invitations and tokens cannot be reused under concurrency, after a restart, after a crash, or after a same-hour clock rollback. |
| Public-key Origin and key rotation | The Origin has no path to a private key. Offline, live, and followed key changes keep both roles in agreement, and a rotation drill completes two full rotations. |
| Backup and recovery | Stopped restores invalidate old credentials, and fault injection leaves no partial state. |
| Deployment topology | The single-host template passes an automated round trip through nginx TLS with the real binaries, and negotiates only TLS 1.3 with hybrid post-quantum key exchange. The Docker Compose stack passes the same round trip with certificates from an ACME server. |
| Interoperability | Independently written clients and verifiers agree with Freebird on the wire formats. |
| Parser fuzzing | Every fuzz target ran without failures. |
| Release materials | Before any tag, maintainers verify that the packages, CLI, CI, deployment files, and public documentation describe and exercise only the protocol in the [protocol contract](docs/protocol/contract.md). Intermediate commits are not deployed. |

The [protocol contract](docs/protocol/contract.md#tests-check-each-protocol-rule) details what the tests check. Passing these checks does not establish production readiness.

## The lockfile pins a third-party RSA compatibility fork

The lockfile pins `blind-rsa-signatures 0.18.0` to [`kixel-ai/rind` commit `13f6c4565d2ac0c7a4488eba35933b2ca85ff317`](https://github.com/kixel-ai/rind/tree/13f6c4565d2ac0c7a4488eba35933b2ca85ff317/thirdparty/blind-rsa-signatures).
This Git-pinned third-party fork adapts [upstream commit `45d0abfa829c3623389daae30bc35e9b2f3b550c`](https://github.com/jedisct1/rust-blind-rsa-signatures/tree/45d0abfa829c3623389daae30bc35e9b2f3b550c) to stable RustCrypto `rsa 0.10.0` and `pkcs1 0.8.0`. It is not an upstream release or evidence of independent review.

The fork retains the upstream MIT license and attribution, and it adds `RIND.md`.
The only changes to code, manifests, or tests are in `Cargo.toml`, `src/lib.rs`, `src/pbrsa.rs`, and `tests/vectors.rs`.
The blinding implementation in `src/brsa.rs`, `src/mgf1.rs`, and the published vector data are byte-identical to upstream.
The fork adapts the derived-key trait types and access to CRT parameters in `src/pbrsa.rs` to the stable RSA API.
Source provenance and passing vectors do not establish cryptographic equivalence, side-channel safety, or fault resistance.

The experimental type `0xDA7A` adapter in `crypto/src/public_metadata.rs` uses the fork's partially blind RSA in `src/pbrsa.rs`, including its safe-prime checks and per-metadata key derivation. The Issuer signs with it only when `public_metadata = true`, from a separate key store (`issuer-metadata-keys.sqlite`) that the type-2 store refuses to open. The Origin verifies scoped tokens only with keys of that series, and no key can belong to both series. The Origin cannot check that a scoped-token key uses safe primes, so it relies on the directory's token type and the Issuer's separate store. The adapter reproduces the draft-irtf-cfrg-partially-blind-rsa-02 vectors, which do not evaluate side channels or fault resistance.

Maintainers must monitor the pin, review upstream changes and advisories, and replace the fork when a suitable upstream release is available.
Changes to the fork or its resolved backend require a fresh source diff, RFC vector and integration tests, and security review before changing the pin.
There is no accepted upstream compatibility patch.

## The credit-token crate is experimental and unaudited

The lockfile also pins `anonymous-credit-tokens 0.4.2` from crates.io, for experimental anonymous credit tokens (type `0xE5AD`). Its author also wrote the drafts it implements, and it describes itself as experimental and unaudited. It brings in `curve25519-dalek`, `blake3`, and `ciborium`. The Issuer uses it when `credit_amount` is set, and the browser package runs its client half compiled to WebAssembly (`packages/freebird-credit-wasm`, with `wasm-bindgen` pinned).

## `cargo audit` passes with one ignored advisory and one warning

On 2026-11-29, `cargo audit` of this lockfile exited 0 with one ignored advisory and one allowed warning:

- `.cargo/audit.toml` ignores `RUSTSEC-2026-0620`, a scalar multiplication bug in the AVX-512 backend of `curve25519-dalek` 4.1.3, which reaches Freebird only through `anonymous-credit-tokens`. That version compiles the backend only with a nightly compiler. CI and the container image build with stable Rust, so the affected code is not compiled. The fix is in `curve25519-dalek` 5.1.0, which `anonymous-credit-tokens 0.4.2` does not support. Never build the Issuer with nightly Rust. The fuzz targets use nightly and may run the affected backend on an AVX-512 machine, which does not affect deployments. Remove the entry when `anonymous-credit-tokens` supports the fixed version.
- The `pin-utils` crate is unmaintained, as recorded in `RUSTSEC-2026-0441`.

The same day, the lockfile moved to `url` 2.5.9 for `RUSTSEC-2026-0592`, `rustix` 1.1.6 for `RUSTSEC-2026-0486`, and `tokio` 1.54.1 for `RUSTSEC-2026-0386`.
`RUSTSEC-2023-0071` affects the RSA release candidate and does not appear in the audit with stable `rsa 0.10.0`.
An exit code of 0 is not a security waiver and does not establish that the ignored advisory, the warning, or the signing path is harmless.

## Durable state limits each credential to one use

The Origin holds only RSA public keys. An operator-issued invitation permits one signing attempt. The Issuer commits consumption in the admission database before signing, so a lost response can spend the invitation.

The Origin verifies the signature and accepted challenge before committing a unique spend. Store errors deny access. Challenge acceptance windows are local policy, not standardized token expiry.

Each admitted Origin request prunes challenges at `now >= deadline+120`, then prunes expired spends whose challenge row is absent.
Each request deletes at most 256 rows per table. Validation, pruning, redemption or challenge persistence, and high-water advancement share one fail-closed transaction.
Pruning never evicts redeemable spends, retires keys, or removes permanent key tombstones. A frozen clock or high request volume can accumulate unexpired rows because pruning does not impose a storage quota.

The Origin runs SQLite and RSA work in at most two admitted blocking jobs. Saturation returns 429 without a challenge or state change. Worker, store, or clock errors return 503.
Cancelling a request does not stop an admitted job or release its permit early. A lost response can spend a token, and uncertain spends must not be refunded.

Offline installation and rescheduling at the Origin preserve all replay rows. Retirement preserves rows for other keys.
Streamed canonical SHA-256 digests check preservation. The check depends on SHA-256 collision resistance and does not compare rows for literal equality.

## Two supported setups run behind nginx with one process per role

Both supported setups run both roles on one host. nginx terminates TLS for distinct Issuer and Origin names and proxies only the exact routes. Every HTTPS connection, through nginx and from Freebird's own clients, uses TLS 1.3 with a hybrid post-quantum key exchange only, as [post-quantum readiness](docs/post-quantum.md) describes. An Origin can also run on its own host and follow a remote Issuer over HTTPS.

- **systemd on Ubuntu 26.04.** Each role runs one loopback HTTP process under a separate systemd user in a systemd sandbox. The [deployment guide](docs/deployment.md) describes the setup, which CI tests with nginx, TLS, and the real binaries.
- **Docker Compose.** The stack in `deploy/compose/`, described in [Deploy with Docker Compose](docs/compose.md), runs each role in its own container as its own user, with its own volume, a read-only root file system, no capabilities, and `no-new-privileges`. The roles share the nginx container's network namespace, so they listen only on loopback, and only nginx publishes ports. The image is built locally from the checkout on Ubuntu 26.04 with its OpenSSL 3.5. A certbot container obtains certificates over ACME HTTP-01 and writes them to a volume that nginx reads. `config/serving-enabled` plays the role of the systemd serving permission. Maintenance that stops the roles runs from host cron through `docker compose`, so no container receives the Docker socket. Whoever controls the Docker daemon controls every container, volume, and key, so access to it is root access. CI runs the stack end to end against a local ACME server.

The admission, Issuer key, and Origin stores use SQLite WAL/FULL and separate lifetime OS locks.
Configure nginx not to cache or retry these requests and not to log token or invitation headers or bodies. Its error log can record client IP addresses.
Each rendered Freebird server block sets its own `access_log` with a format of host name, method, status, and size. Before this, the file set its log at the `http` level, where it did not replace a distribution's http-level `access_log`, so Freebird's hosts were also logged with client addresses and full request lines.
The services log no per-request lines. They keep in-memory counters of HTTP statuses by route pattern and of Origin token-check outcomes, log one summary line per UTC hour when the counts changed, and serve the counters at `/freebird/metrics` on their loopback listeners, which the rendered nginx file does not proxy. The counters carry no token, code, key material, address, scope, or header value. A local user who can reach the loopback listeners can read them, which the single-tenant host requirement already covers.
`doctor` reads the stores through read-only SQLite connections that never create WAL or shared-memory files, makes one unauthenticated request to each service, and never takes the stores' locks or prints secrets. Its Origin probe records at most one challenge row per hour, like any visitor. Running `doctor` is not a security review.
An operator who runs both roles can correlate network metadata. Neither setup supports replicas, shared hosts, alternative proxies, CDNs, or load balancers.
The separate evaluation stack in `deploy/container/compose.yaml` exists only for local testing. It generates a throwaway CA, publishes only on loopback, and has no serving permission or backups.

## Stopped recovery invalidates restored credentials

Stop the processes and back up committed WAL state with the main SQLite files and their associated generation and context files. Copying only the live main SQLite file can omit committed data.

The [manual recovery procedure](docs/recovery.md) uses an external serving-permission hold to keep both roles stopped.
The procedure checks complete key histories against an operator-held catalog outside the restore scope before rotating the Issuer admission generation and the Origin context.
The procedure rejects stale key histories rather than reconstructing them.

The Origin deletes old challenges and spends in the transaction that updates the context hash. Key tombstones and the clock high-water mark are preserved.
Old tokens and invitations become invalid before either role resumes. A crash between publishing the context and committing the database leaves a hash mismatch that prevents startup.

Local checks cannot detect an unannounced rollback of the data together with the external catalog and serving permission. The procedure does not provide automatic failover or safety for multiple replicas.

## Both roles change keys at the same activation hour

One local instance per role supports candidate staging, public-only SPKI export, activation, and retirement. Each offline operation requires the lifetime lock for its store.
The Issuer's UID-restricted control socket can also stage, schedule, and retire keys while the Issuer serves (`rotate-live` and the `-live` key commands), with the same rules and refusals as the offline commands. A live change cannot check the Origin's state and writes no cold backup or catalog until a stopped `retire`.

For a manual rotation, run `install-origin-key` first and then `activate-issuer-key` with the same whole-hour instant `S`. The Issuer stops using the superseded key for signing at `S`.
An Origin with `follow_issuer = true` skips the manual Origin step. It reads the Issuer directory, installs an announced key whose `not-before` is a whole hour at least `key_notice_hours` away, and retires the superseded key at `S+420`. If the Issuer reschedules a key the follower has already installed, the follower moves it only when the new start time is still at least `key_notice_hours` away, in either direction. Otherwise it keeps the old start time and logs why, because the notice period is what limits a brief takeover of the directory. A runtime test checks that a serving Origin whose Issuer certificate no longer matches its configured CA keeps serving and logs the failed directory check.
Whoever can serve the directory, through the Issuer, its TLS certificate, or DNS for a remote Issuer, can add a key that the Origin accepts. The notice period, the one-pending-key rule, and logging limit a brief takeover but do not prevent it.
`rotate` and `retire` apply the same offline rules with both services stopped, then write a cold backup and catalog under `backup_dir`. The catalog protects a restore only if `backup_dir` lives outside every snapshot that could be restored with the host.

The Issuer publishes every public key that has started signing at `/freebird/key-history`, so that old tokens can be verified offline after rotation. The list contains only public keys and start times. Its hash chain lets anyone who saved an earlier head detect a rewritten or shortened history, but it cannot stop an Issuer from showing different lists to different readers; readers who compare heads detect that. Offline verification proves that a published key signed a token, not which Origin or scope it was for or that it was spent once.

Run `retire-issuer-key` once `now >= S` to remove the superseded private material.
Run `retire-origin-key` once `now >= S+420`, after the 300-second grace period and 120-second margin, to delete that key's challenge and spend rows and mark it retired.
Each retirement advances the clock high-water mark in the same transaction. Permanent public key records prevent retired IDs from being reinstalled.

SQLite `secure_delete=ON` and the Issuer's best-effort `wal_checkpoint(TRUNCATE)` after retirement do not guarantee destruction.
A failed or busy checkpoint neither undoes committed retirement nor changes the reported success. Journal copies, backups, snapshots, and process memory are outside the cleanup guarantee.
Retirement does not guarantee zeroization or forensic erasure.

Freebird does not support HSM-backed keys, multiple instances per role, or zeroization of superseded key memory.

## Experimental options add their own risks

Each of these options follows an Internet-Draft, not an RFC, and stays off unless the config file enables it. None of them is a release gate, but the review covers the cryptography that they add.

- **Generic batches** (`batch_size`) implement draft-ietf-privacypass-batched-tokens-10. With `batch_size` above 1, one admission buys up to that many tokens, which multiplies the effect of every admission policy and app cap. The Issuer sees how many tokens arrive together.
- **Scoped tokens** (type `0xDA7A`, `public_metadata = true`) implement three expired Internet-Drafts. The Issuer sees the scope of every request and the Origin sees it at redemption, so a token is unlinkable only among tokens for the same scope; a scope that few users share, or one that identifies a user, removes that protection. Freebird's scope extension type `0xFB01` is provisional and unregistered. Generating a scoped-token key during `rotate` keeps both services stopped for up to a minute longer.
- **Fetch-ahead scoped tokens** (`max_token_lifetime_hours`) implement draft-ietf-privacypass-expiration-extension-00. Each token's expiry is visible to the Issuer and the Origin, so different expiries within a scope split its users. The Origin keeps spend records until each token expires and keeps a superseded scoped-token key until its tokens can no longer be valid, which delays retirement and the next rotation by the maximum lifetime. Context recovery invalidates every fetched-ahead token. A fixed challenge per scope means a token stays redeemable for its whole lifetime, so its holder must keep it as private as an admission code.
- **Reverse issuance** (`reverse_max_tokens`) implements two individual Internet-Drafts, draft-meunier-privacypass-reverse-flow-07 and its HTTP transport. The Issuer signs new tokens for a redeemed token that an application presents, but it cannot see that the Origin spent that token, so it trusts the application within its daily cap. One redemption can yield up to `reverse_max_tokens` tokens, which multiplies the effect of each admission, and refunded tokens can be refunded again. `reverse.sqlite` stores the issued blind signatures, which cover blinded messages and link nothing.
- **Standing tokens** (`standing_tokens`) let a client buy tokens from the Issuer without an admission code. Each one is spent once, but an application's daily cap is charged when it hands one out, not when it is spent, and a refunded token can be exchanged for a standing token, so the application's policy decides how many tokens a well-behaved user can obtain. The standing scope names the application, so the Issuer learns which application vouched for each such purchase.
- **Exchange between Issuers** (`exchange = true`) is Freebird's own extension, not an Internet-Draft. The Issuer trusts each source's admission policy: a compromised or dishonest source can obtain up to its daily cap times its rate in tokens per day. Trust is non-transitive in configuration but transitive in effect, because a source may itself accept other sources. Exchange cycles with rates whose product exceeds 1 can multiply tokens; the Issuer refuses direct pairs unless overridden and does not detect longer cycles. Whoever can serve a source's directory can add a key that the Issuer accepts, limited by the notice period, the one-pending-key rule, cutoffs, and caps; a source with 0 notice hours has no notice protection. The Issuer learns which source each exchange came from. Source tokens stay exchangeable until the Issuer retires their key, so they are longer-lived bearer secrets. The published trust list is hash-chained but cannot stop the Issuer from showing different lists to different readers, which readers who compare heads detect, and the recovery catalog refuses a rolled-back store.
- **Anonymous credits** (`credit_amount`) are verified only by the Issuer, because their proofs are not publicly verifiable. The Issuer sees each spend's price and, for pay-for-usage routes, the amount the application settled, but not who spent it. A route's price is visible to anyone who sees the challenge, so distinct prices split users into smaller groups. A held spend can be settled only by the application that nginx names in `Freebird-Credit-App` on the route. A credit key rotates at an epoch boundary and keeps its private material for one more day, so that refunds of spends held before the boundary still work. Spend records last until a day after their epoch ends, and a hold that is neither settled nor collected by then stays charged in full. The browser wallet holds credentials and pending refunds, which are as sensitive as admission codes.

## Optional admission paths retain the one-use limit

The optional [proof-of-work admission and browser demo](docs/demo.md) use `altcha` 1.1.0 with PBKDF2/SHA-256 and HMAC-SHA-256 to sign and verify challenges.
Freebird commits a durable record of the spent challenge before provisioning, so one solved challenge yields at most one invitation.
Proof-of-work raises the cost of collecting tokens, but it is not Sybil-proof and does not establish that a solver is a unique person.
The demo ships the same pinned `@cloudflare/privacypass-ts` dependency to browsers, including the dependency with the `sjcl` advisory, and uses only its RSA path.
Proof-of-work and the demo are not release gates.

Optional [admission for application servers](docs/app-admission.md) lets a server obtain one-use codes under a daily cap by proving that it holds a random 256-bit secret key.
The key never crosses the network: each request carries an HMAC-SHA256 proof over the request, its time, and a fresh nonce, which the Issuer accepts once within 60 seconds. The Issuer stores a value derived from the key, so whoever reads its state can act as an application; that state also holds the Issuer's signing keys. The Issuer commits quota use before provisioning. The application can identify which user received each code, but blinding keeps the code unlinkable to the redeemed token.
Recovery revokes every application key. Application admission is not a release gate.

## A scope set on loopback binds tokens to one resource

The Origin combines the optional `Freebird-Scope` header and the hour in the HMAC that derives the redemption context under a separate domain label.
The Origin rejects a token for a different scope. This binding relies on the Origin listening only on loopback, and on nginx, or an application on the same host that calls the Origin itself, setting the header rather than forwarding a client-supplied value.
The [integration guide](docs/integration.md) specifies the nginx configuration.

## Recorded evidence supports the met gates

**Parser fuzzing.** On 2026-11-17, a local libFuzzer campaign ran each of the seven targets then in `fuzz/` for 120 seconds without AddressSanitizer.
The targets covered wire codecs, challenges, the `Authorization` header, SPKI, and PKCS#8. The campaign ran about 520 million executions with no panics, round-trip mismatches, or saved failures.
On 2026-11-29, a second campaign ran all twelve targets, adding the scoped-token, Extensions, scoped SPKI, and credit-token parsers, for 180 seconds each with `cargo-fuzz` 0.13.2 on nightly Rust. It ran about 1.1 billion executions with no failures.
`fuzz/README.md` documents the fuzz targets. CI runs property tests for the codecs on every change. Further fuzzing is recommended but is not a release requirement.

**Backup and recovery.** The [partial and full stopped-restore drills and fault-injection tests](docs/recovery.md) back up and restore all three databases, reject old credentials, and verify that replacement credentials work once.
A test verifies rollback after a real SQLite commit rejection. Subprocess crash tests verify the state before and after admission commit.

**Deployment topology.** CI runs the [single-host template](docs/deployment.md) through an automated TLS proxy round trip with nginx and the real binaries. The same drill checks that both server blocks negotiate hybrid ML-KEM key exchange, prefer the ML-KEM-1024 hybrid, and refuse classical groups, TLS 1.2, and AES-128. On 2026-12-03 the evaluation image on Ubuntu 26.04 (OpenSSL 3.5.5, nginx 1.28.3) negotiated X25519MLKEM768 and completed issuance, redemption, and replay refusal.
Local testing on the macOS development host did not exercise the units under systemd.

**Interoperability.** The [bidirectional harnesses](docs/protocol/interop-test-plan.md) passed locally on 2026-11-17 against independently written implementations, and CI repeats them.
The `@cloudflare/privacypass-ts` 0.9.0 client obtained a token from Freebird. `go.vitalvas.com/kasper` v1.1.0 verified the token, and Freebird accepted redemption and rejected replay.
The independent `pat-go` client at commit `7e6bbd0e4fa84c51ac6a6666d33770a120e68d63` obtained and redeemed a token through Freebird.
A Go client built on CIRCL's partially blind RSA obtains and redeems scoped and fetch-ahead tokens from a live Freebird in `scripts/test-public-metadata.py`.
Interoperability evidence does not substitute for the cryptographic review.

The `sjcl` ECC advisory [GHSA-2w8x-224x-785m](https://github.com/advisories/GHSA-2w8x-224x-785m) applies to the pinned TypeScript test package through its dependencies.
Using only the Type 2 RSA path in the tests does not establish safety for other uses.
