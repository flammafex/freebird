# Independent cryptographic review blocks Freebird's release

Do not deploy Freebird in production. **Independent review of the RSA backend and protocol integration is the sole release blocker.**
Freebird and its integration of the blind-RSA library have not undergone an independent security audit. Passing published RFC vectors does not evaluate side channels, fault resistance, parser safety, operations, or privacy.

## The lockfile pins a third-party RSA compatibility fork

The lockfile pins `blind-rsa-signatures 0.18.0` to [`kixel-ai/rind` commit `13f6c4565d2ac0c7a4488eba35933b2ca85ff317`](https://github.com/kixel-ai/rind/tree/13f6c4565d2ac0c7a4488eba35933b2ca85ff317/thirdparty/blind-rsa-signatures).
This Git-pinned third-party fork adapts [upstream commit `45d0abfa829c3623389daae30bc35e9b2f3b550c`](https://github.com/jedisct1/rust-blind-rsa-signatures/tree/45d0abfa829c3623389daae30bc35e9b2f3b550c) to stable RustCrypto `rsa 0.10.0` and `pkcs1 0.8.0`. It is not an upstream release or evidence of independent review.

The fork retains the upstream MIT license and attribution, and it adds `RIND.md`.
The only changes to code, manifests, or tests are in `Cargo.toml`, `src/lib.rs`, `src/pbrsa.rs`, and `tests/vectors.rs`.
The blinding implementation in `src/brsa.rs`, `src/mgf1.rs`, and the published vector data are byte-identical to upstream.
The fork adapts the derived-key trait types and access to CRT parameters in `src/pbrsa.rs` to the stable RSA API.
Source provenance and passing vectors do not establish cryptographic equivalence, side-channel safety, or fault resistance.
The experimental type `0xDA7A` adapter in `crypto/src/public_metadata.rs` uses the fork's partially blind RSA in `src/pbrsa.rs`, including its safe-prime checks and per-metadata key derivation. The Issuer signs with it only when `public_metadata = true`, from a separate key store (`issuer-metadata-keys.sqlite`) that the type-2 store refuses to open. The Origin verifies scoped tokens only with keys of that series, and no key can belong to both series. The Origin cannot check that a scoped-token key uses safe primes, so it relies on the directory's token type and the Issuer's separate store. It reproduces the draft-irtf-cfrg-partially-blind-rsa-02 vectors, which do not evaluate side channels or fault resistance, so the review must also cover this module.

Maintainers must monitor the pin, review upstream changes and advisories, and replace the fork when a suitable upstream release is available.
Changes to the fork or its resolved backend require a fresh source diff, RFC vector and integration tests, and security review before changing the pin.
There is no accepted upstream compatibility patch.

The lockfile also pins `anonymous-credit-tokens 0.4.2` from crates.io, for experimental anonymous credit tokens (type `0xE5AD`). Its author also wrote the drafts it implements, and it describes itself as experimental and unaudited. It brings in `curve25519-dalek`, `blake3`, and `ciborium`. The Issuer uses it when `credit_amount` is set, and the browser package runs its client half compiled to WebAssembly (`packages/freebird-credit-wasm`, with `wasm-bindgen` pinned). The independent review must cover it, Freebird's wrapper in `crypto/src/credit.rs`, and the WebAssembly build.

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

## One host runs both roles behind nginx

The supported setup uses one Ubuntu 24.04 host. nginx terminates TLS for distinct Issuer and Origin names and proxies only the exact routes.
Each role runs one loopback HTTP process under a separate systemd user. The [deployment guide](docs/deployment.md) describes the setup, which CI tests with nginx, TLS, and the real binaries.

The admission, Issuer key, and Origin stores use SQLite WAL/FULL and separate lifetime OS locks.
Configure nginx not to cache or retry these requests and not to log token or invitation headers or bodies. Its error log can record client IP addresses.
An operator who runs both roles can correlate network metadata. The setup does not support replicas, shared hosts, production containers, alternative proxies, CDNs, or load balancers.
The Docker Compose stack in `deploy/container/` exists only for local evaluation. It keeps each role in its own container and volume but generates a throwaway CA and lacks the systemd hardening, serving permission, and backup procedure.

## Stopped recovery invalidates restored credentials

Stop the processes and back up committed WAL state with the main SQLite files and their associated generation and context files. Copying only the live main SQLite file can omit committed data.

The [manual recovery procedure](docs/recovery.md) uses an external serving-permission hold to keep both roles stopped.
The procedure checks complete key histories against an operator-held catalog outside the restore scope before rotating the Issuer admission generation and the Origin context.
The procedure rejects stale key histories rather than reconstructing them.

The Origin deletes old challenges and spends in the transaction that updates the context hash. Key tombstones and the clock high-water mark are preserved.
Old tokens and invitations become invalid before either role resumes. A crash between publishing the context and committing the database leaves a hash mismatch that prevents startup.

Local checks cannot detect an unannounced rollback of the data together with the external catalog and serving permission. The procedure does not provide automatic failover or safety for multiple replicas.

## Offline rotation requires the same activation hour at both roles

One local instance per role supports offline candidate staging, public-only SPKI export, activation, and retirement. Each operation requires the lifetime lock for its store.
Run `install-origin-key` first and then `activate-issuer-key` with the same whole-hour instant `S`. The Issuer stops using the superseded key for signing at `S`.
An Origin with `follow_issuer = true` skips the manual Origin step. It reads the Issuer directory, installs an announced key whose `not-before` is a whole hour at least `key_notice_hours` away, and retires the superseded key at `S+420`. If the Issuer reschedules a key the follower has already installed, the follower moves it only when the new start time is still at least `key_notice_hours` away, in either direction. Otherwise it keeps the old start time and logs why, because the notice period is what limits a brief takeover of the directory. A runtime test checks that a serving Origin whose Issuer certificate no longer matches its configured CA keeps serving and logs the failed directory check.
Whoever can serve the directory, through the Issuer, its TLS certificate, or DNS for a remote Issuer, can add a key that the Origin accepts. The notice period, the one-pending-key rule, and logging limit a brief takeover but do not prevent it.
`rotate` and `retire` apply the same offline rules with both services stopped, then write a cold backup and catalog under `backup_dir`. The catalog protects a restore only if `backup_dir` lives outside every snapshot that could be restored with the host.
The Issuer publishes every public key that has started signing at `/freebird/key-history`, so that old tokens can be verified offline after rotation. The list contains only public keys and start times. Its hash chain lets anyone who saved an earlier head detect a rewritten or shortened history, but it cannot stop an Issuer from showing different lists to different readers; readers who compare heads detect that. Offline verification proves that a published key signed a token, not which Origin or scope it was for or that it was spent once.
Generic batched issuance implements an Internet-Draft, draft-ietf-privacypass-batched-tokens-10, not an RFC. With `batch_size` above 1, one admission buys up to that many tokens, which multiplies the effect of every admission policy and app cap. The Issuer sees how many tokens arrive together.
Scoped tokens (type `0xDA7A`, `public_metadata = true`) implement three expired Internet-Drafts, not RFCs. The Issuer sees the scope of every request and the Origin sees it at redemption, so a token is unlinkable only among tokens for the same scope; a scope that few users share, or one that identifies a user, removes that protection. Freebird's scope extension type `0xFB01` is provisional and unregistered. Generating a scoped-token key during `rotate` keeps both services stopped for up to a minute longer.
Fetch-ahead scoped tokens (`max_token_lifetime_hours`) implement draft-ietf-privacypass-expiration-extension-00. Each token's expiry is visible to the Issuer and the Origin, so different expiries within a scope split its users. The Origin keeps spend records until each token expires and keeps a superseded scoped-token key until its tokens can no longer be valid, which delays retirement and the next rotation by the maximum lifetime. Context recovery invalidates every fetched-ahead token. A fixed challenge per scope means a token stays redeemable for its whole lifetime, so its holder must keep it as private as an admission code.
Reverse issuance (`reverse_max_tokens`) implements two individual Internet-Drafts, draft-meunier-privacypass-reverse-flow-07 and its HTTP transport. The Issuer signs new tokens for a redeemed token that an application presents, but it cannot see that the Origin spent that token, so it trusts the application within its daily cap. One redemption can yield up to `reverse_max_tokens` tokens, which multiplies the effect of each admission, and refunded tokens can be refunded again. `reverse.sqlite` stores the issued blind signatures, which cover blinded messages and link nothing.
Anonymous credits (`credit_amount`) are verified only by the Issuer, because their proofs are not publicly verifiable. The Issuer sees each spend's price and, for pay-for-usage routes, the amount the application settled, but not who spent it. A route's price is visible to anyone who sees the challenge, so distinct prices split users into smaller groups. A held spend can be settled only by the application that nginx names in `Freebird-Credit-App` on the route. A credit key rotates at an epoch boundary and keeps its private material for one more day, so that refunds of spends held before the boundary still work. Spend records last until a day after their epoch ends, and a hold that is neither settled nor collected by then stays charged in full. The browser wallet holds credentials and pending refunds, which are as sensitive as admission codes.
Standing tokens (`standing_tokens`) let a client buy tokens from the Issuer without an admission code. Each one is spent once, but an application's daily cap is charged when it hands one out, not when it is spent, and a refunded token can be exchanged for a standing token, so the application's policy decides how many tokens a well-behaved user can obtain. The standing scope names the application, so the Issuer learns which application vouched for each such purchase.
Following a remote Issuer puts an HTTPS client (`reqwest` with `rustls` and Web PKI roots) in the Origin, which the independent review must cover.

Run `retire-issuer-key` once `now >= S` to remove the superseded private material.
Run `retire-origin-key` once `now >= S+420`, after the 300-second grace period and 120-second margin, to delete that key's challenge and spend rows and mark it retired.
Each retirement advances the clock high-water mark in the same transaction. Permanent public key records prevent retired IDs from being reinstalled.

SQLite `secure_delete=ON` and the Issuer's best-effort `wal_checkpoint(TRUNCATE)` after retirement do not guarantee destruction.
A failed or busy checkpoint neither undoes committed retirement nor changes the reported success. Journal copies, backups, snapshots, and process memory are outside the cleanup guarantee.
Retirement does not guarantee zeroization or forensic erasure.

The services reject legacy `signing.pk8` state, schema-v1 Issuer key stores, and schema-v1 or schema-v2 Origin stores without migration or reset. Fresh state uses the private `issuer-keys.sqlite` store.
The Issuer's UID-restricted control socket can also stage, schedule, and retire keys while the Issuer serves (`rotate-live` and the `-live` key commands), with the same rules and refusals as the offline commands. A live change cannot check the Origin's state and writes no cold backup or catalog until a stopped `retire`.
Freebird does not support HSM-backed keys, multiple instances per role, or zeroization of superseded key memory.

## Tests meet the other release gates

The [phase-one contract](docs/protocol/privacy-pass-phase1.md) defines the release gates. Release, container, and package publishing are disabled.

On 2026-11-17, the first local libFuzzer campaign met the parser-fuzzing gate by running each of the seven targets in `fuzz/` for 120 seconds without AddressSanitizer.
The targets cover wire codecs, challenges, the `Authorization` header, SPKI, and PKCS#8. The campaign ran about 520 million executions with no panics, round-trip mismatches, or saved failures.
On 2026-11-29, a second campaign ran all twelve targets, adding the scoped-token, Extensions, scoped SPKI, and credit-token parsers, for 180 seconds each with `cargo-fuzz` 0.13.2 on nightly Rust. It ran about 1.1 billion executions with no failures.
`fuzz/README.md` documents the fuzz targets. CI runs property tests for the codecs on every change. Further fuzzing is recommended but is not a release requirement.

The [partial and full stopped-restore drills and fault-injection tests](docs/recovery.md) meet the backup and recovery gate.
The drills back up and restore all three databases, reject old credentials, and verify that replacement credentials work once.
A test verifies rollback after a real SQLite commit rejection. Subprocess crash tests verify the state before and after admission commit.

The [single-host template and automated TLS proxy round trip](docs/deployment.md) meet the deployment-topology gate.
Local testing on the macOS development host did not exercise the units under systemd.

The [bidirectional harnesses](docs/protocol/interop-test-plan.md) meet the interoperability gate, not the cryptographic review gate. Both passed locally on 2026-11-17 against independently written implementations.
The `@cloudflare/privacypass-ts` 0.9.0 client obtained a token from Freebird. `go.vitalvas.com/kasper` v1.1.0 verified the token, and Freebird accepted redemption and rejected replay.
The independent `pat-go` client at commit `7e6bbd0e4fa84c51ac6a6666d33770a120e68d63` obtained and redeemed a token through Freebird.

The `sjcl` ECC advisory [GHSA-2w8x-224x-785m](https://github.com/advisories/GHSA-2w8x-224x-785m) applies to the pinned TypeScript test package through its dependencies.
Using only the Type 2 RSA path in the tests does not establish safety for other uses.

## Optional admission paths retain the one-use limit

The optional [proof-of-work admission and browser demo](docs/demo.md) use `altcha` 1.1.0 with PBKDF2/SHA-256 and HMAC-SHA-256 to sign and verify challenges.
Freebird commits a durable record of the spent challenge before provisioning, so one solved challenge yields at most one invitation.
Proof-of-work raises the cost of collecting tokens, but it is not Sybil-proof and does not establish that a solver is a unique person.
The demo ships the same pinned `@cloudflare/privacypass-ts` dependency to browsers, including the dependency with the `sjcl` advisory, and uses only its RSA path.
Proof-of-work and the demo are not release gates.

Optional [admission for application servers](docs/app-admission.md) lets a server exchange its random 256-bit secret key for one-use codes under a daily cap.
The Issuer stores only the SHA-256 hash of the secret and commits quota use before provisioning. The application can identify which user received each code, but blinding keeps the code unlinkable to the redeemed token.
Recovery revokes every application key. Application admission is not a release gate.

## An nginx-set scope binds tokens to one resource

The Origin combines the optional `Freebird-Scope` header and the hour in the HMAC that derives the redemption context under a separate domain label.
The Origin rejects a token for a different scope. This binding relies on the Origin listening only on loopback and on nginx setting the header rather than forwarding a client-supplied value.
The [integration guide](docs/integration.md) specifies the nginx configuration.

## Report vulnerabilities through a private channel

Use GitHub private vulnerability reporting for this repository if it is available. Otherwise, open a public issue that requests a private security contact.
Do not post exploit details, secrets, logs, or proof-of-concept code publicly. In the private report, include the affected commit, steps to reproduce, and expected and actual behavior.
Identify whether the issue concerns the Issuer, Origin, client flow, persistence, or cryptography.
