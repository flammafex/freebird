# Freebird

Freebird lets a service check that a visitor is allowed in without learning who the visitor is or linking their visits together.

A visitor is first **admitted** in a way that you choose: an invitation from the operator, approval from your application (for a member, a subscriber, or a registered voter), or a solved proof-of-work puzzle. Admission buys a one-time **token**, which the visitor later spends to reach a protected page or API. The token is blinded while it is signed, so nobody can match a spent token to the admission that paid for it. That includes the server that signed it, your application, and both together.

Freebird implements [Privacy Pass](https://www.rfc-editor.org/rfc/rfc9576), the IETF standard (RFC 9576, 9577, and 9578) that Apple's Private Access Tokens also use. It is written in Rust, runs behind nginx, and includes JavaScript packages for browsers and Node.js servers.

> **Freebird is experimental.** It has not had an independent security review and has no release. Do not use it to protect anything real yet. See [Project status](#project-status).

## What you can build with it

- **Anonymous ballots and polls.** Your application gives each eligible voter one code for a ballot. Each vote arrives with a token that cannot be traced to the voter who received the code.
- **Members-only routes without tracking.** A forum, download, or form can admit only members while recording no member identity alongside each request.
- **Abuse limits without accounts.** Give each visitor a few tokens per day or per solved puzzle. A client that runs out of tokens stops getting through.
- **Metered access.** With anonymous credits, a user buys a balance and spends it route by route, and the spends cannot be linked to each other.

## How it works

Four roles take part. The operator runs the Issuer and the Origin, and the application or operator decides who gets admitted:

| Role | What it does | Holds |
| --- | --- | --- |
| **Client** | The visitor's browser, using Freebird's JavaScript package. It obtains tokens and spends them. | Its own tokens |
| **Admission** | The operator, your application server, or a puzzle hands out one-use **admission codes**. Privacy Pass calls this role the *Attester*. | Knowledge of who received each code |
| **Issuer** | Spends one admission code and signs one blinded token. | The private signing key |
| **Origin** | nginx calls it before each protected request. It checks the token with the Issuer's public key and records the token as spent. | Only the public key |

```text
Browser                    nginx + Origin                  Issuer
   |                              |                           |
   | 1. GET /ballot/?ballot=42 -->|                           |
   |<-- 401 + challenge ----------|                           |
   |                              |                           |
   | 2. get an admission code from your app,                  |
   |    an invitation, or a solved puzzle                     |
   |                              |                           |
   | 3. blinded request + code ------------------------------>|
   |<---------------------------------- blind signature ------|
   |    (unblind it into a finished token)                    |
   |                              |                           |
   | 4. GET /ballot/?ballot=42    |                           |
   |    + token ----------------->| check signature,          |
   |                              | record token as spent     |
   |<-- 200 from your app --------|                           |
```

Your application never handles cryptography. nginx forwards a request to it only after the Origin has accepted the token. When a token arrives outside an HTTP route, such as in a WebSocket message or a command-line tool, your application can ask the Origin to check it instead. [Concepts and vocabulary](docs/concepts.md) explains each step and defines the terms that the other guides use.

### What the cryptography does not hide

- **IP addresses and timing** can still link issuance to redemption, especially when one operator runs both servers.
- **Scopes and expiry times are visible.** A token is anonymous only among tokens with the same label, so labels should be shared by many users.
- **Proof-of-work does not prove a unique person.** It only makes collecting many tokens expensive.
- **Your application knows who received each code.** It cannot learn where that code's token was spent.

## Try it on your machine

The [quickstart](docs/quickstart.md) builds Freebird from this checkout and runs an Issuer and an Origin on your machine. It needs only a Rust toolchain and takes about five minutes, most of them compiling. You write a four-line config file, run `setup`, start both services, check them with `doctor`, and then issue, spend, and replay one token. The [evaluation stack](docs/evaluation.md) runs the same pieces, plus nginx and a browser demo, in local containers.

## Where to go next

| If you want to | Read |
| --- | --- |
| See it work in five minutes | [Quickstart](docs/quickstart.md) |
| Run it on a server with HTTPS | [Deploy with Docker Compose](docs/compose.md) or [with systemd](docs/deployment.md) |
| Put a token check in front of a site you already run | [Protect a service](docs/protect-a-service.md) |
| Let your application decide who gets tokens | [Integration guide](docs/integration.md), then [app admission](docs/app-admission.md) |
| Keep it running: rotation, upgrades, monitoring, backups | [Maintain a deployment](docs/maintenance.md) |
| Find out why something fails | [Troubleshooting](docs/troubleshooting.md) |
| Learn the vocabulary and the privacy model | [Concepts](docs/concepts.md) |
| Read the exact wire formats and rules | [Protocol contract](docs/protocol/contract.md) |
| Check the security posture before testing | [SECURITY.md](SECURITY.md) |

The guides in [`docs/`](docs/index.md) also build into a documentation site with MkDocs.

## Features

The core follows published RFCs. The optional features follow IETF Internet-Drafts, which are still work in progress, so their wire formats may change.

| Feature | What it lets you do | Based on |
| --- | --- | --- |
| **Publicly verifiable tokens** | Issue one token per admission and check it with a public key only. | RFC 9576, 9577, 9578 (token type `0x0002`); RFC 9474 blind RSA |
| **Admission** | Choose who gets tokens: operator invitations, codes for your application server under a daily cap, or a proof-of-work puzzle. | Freebird-specific (`Freebird-Admission` header) |
| **Key rotation** | Replace the Issuer's key on a schedule. Origins pick up new keys from the Issuer's directory without a restart. | RFC 9578 `not-before` |
| **Key history** | Verify old tokens offline after a rotation, for example to audit a published voting record. | Freebird-specific |
| **Batches** *(experimental)* | Buy several tokens with one admission. | draft-ietf-privacypass-batched-tokens-10 |
| **Scoped tokens** *(experimental)* | Make a token valid for one resource, such as one ballot, and only for users that your application approved for it. | draft-ietf-privacypass-public-metadata-issuance-03 |
| **Fetch-ahead tokens** *(experimental)* | Obtain a scoped token early and spend it before it expires. | draft-ietf-privacypass-expiration-extension-00 |
| **Refunds** *(experimental)* | Let your application give a token back, or several, after serving a request. | draft-meunier-privacypass-reverse-flow-07 |
| **Standing tokens** *(experimental)* | Let your application vouch for a well-behaved user, who then gets new tokens without a new code. | The reverse flow above |
| **Anonymous credits** *(experimental)* | Let an admission buy a balance that the user spends route by route. | draft-schlesinger-privacypass-act-01 |
| **Communities that accept each other's members** *(experimental)* | Someone admitted by a community you trust can get your tokens without a new invitation, and your site never learns which community they came from. It can also accept Apple's Private Access Tokens, which Safari supplies by itself. Freebird calls this *exchange*. | Freebird-specific |
| **Operator checks** | `doctor` checks the configuration, stored keys, backups, nginx file, and running services, and confirms that the Origin trusts the key the Issuer signs with. Both services count accepted and refused tokens by reason, without recording who sent them. | Freebird-specific |
| **Quantum-resistant connections** | Connections use encryption meant to resist future quantum computers, and application keys never travel over the network. [Post-quantum readiness](docs/post-quantum.md) explains what a quantum computer could and could not do. | TLS 1.3 with hybrid ML-KEM (FIPS 203) |

The [roadmap](docs/roadmap.md) describes each draft in more detail and lists what is planned next.

Freebird does not support HSMs, more than one instance of each server (and therefore failover or load balancing), privately verifiable tokens, token renewal, or checking a token without spending it.

## Project status

Freebird is experimental and unreleased. The only thing that blocks a release is an **independent security review** of its cryptographic code (blind RSA, partially blind RSA, and anonymous credits), its HTTPS client, and how Freebird uses them. [SECURITY.md](SECURITY.md) lists everything that the review must cover and the limits of the current test evidence. Until then, the release workflow refuses to publish anything.

The current evidence includes RFC test vectors, end-to-end tests through nginx, interoperability tests against independent TypeScript and Go implementations (see the [interop test plan](docs/protocol/interop-test-plan.md)), and parser fuzzing. None of these replaces a review.

There are no published binaries, packages, or container images, so build from this checkout. Earlier versions of Freebird used a different, nonstandard token protocol and published `freebird-crypto` and `freebird-common` on crates.io. Those crates do not implement Privacy Pass and are not this code.

## Repository layout

| Path | Contents |
| --- | --- |
| `common/` | `freebird-common`: strict parsing of Privacy Pass wire formats and HTTP headers |
| `crypto/` | `freebird-crypto`: adapters for blind RSA, partially blind RSA, and anonymous credits, tested against published vectors |
| `privacy_pass_service/` | `freebird-privacy-pass-service`: the Issuer and Origin servers and the command-line tool |
| `packages/` | JavaScript packages: the browser client, the Node.js server helper, and the WebAssembly credit client |
| `demo/web/` | The browser demo page |
| `deploy/` | The nginx template and auth snippet, systemd units and timers, an example config file, the server Docker Compose stack (`deploy/compose/`), and the evaluation containers |
| `interop/` | Tests against independent TypeScript and Go implementations |
| `fuzz/` | Parser fuzz targets |
| `scripts/` | End-to-end tests and repository checks |
| `docs/` | The documentation |

## Development

Build with a stable Rust toolchain. Never use nightly Rust, which compiles a dependency backend with a known arithmetic bug, as [SECURITY.md](SECURITY.md) explains. Node.js 26, the version that CI uses, works for every JavaScript part of the repository. The individual packages state lower minimums.

Run these commands to test the workspace, check formatting, lint all targets, and check repository consistency:

```sh
cargo test --locked --workspace
cargo fmt -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
python3 scripts/ci-static-checks.py
```

The end-to-end scripts in `scripts/` need extra tools, such as nginx, Chrome, Node.js, or Go. The nginx drills need nginx, curl, and the `openssl` command built with OpenSSL 3.5 or later, because Freebird accepts only [hybrid post-quantum TLS](docs/post-quantum.md); the curl that ships with macOS lacks it, so put Homebrew's curl first on `PATH`.

## License

Freebird is available under the [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE) license. Read [SECURITY.md](SECURITY.md) before testing or reporting a vulnerability.
