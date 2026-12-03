# Freebird

Freebird lets a service check that a visitor is allowed in without learning who the visitor is or linking their visits together.

A visitor is first admitted in a way that you choose: an operator invitation, approval from your application, or a solved proof-of-work puzzle. Admission buys a one-time token, which the visitor spends later at a protected page or API. Because the token is blinded while it is signed, nobody can match a spent token to the admission that paid for it, apart from side channels such as IP addresses and timing.

Freebird implements Privacy Pass, the IETF standard published as RFC 9576, 9577, and 9578. It runs as two Rust servers behind nginx: an **Issuer** that signs tokens and an **Origin** that accepts each token once. JavaScript packages handle the browser and application-server sides.

> **Freebird is experimental.** It has not had an independent security review and has no release. Do not use it to protect anything real yet. The [security policy](https://github.com/flammafex/freebird/blob/main/SECURITY.md) explains what the review must cover and the limits of the current tests.

## Start here

1. Read [Concepts and vocabulary](concepts.md). It explains the four roles, the token flow, and what each party can learn, and it defines terms such as *admission code*, *scope*, and *key rotation*.
2. Try the [evaluation stack](evaluation.md), which runs everything in local containers with one command and includes a browser demo.
3. Choose a guide below for what you want to do next.

## Guides

**Use Freebird in an application**

- The [integration guide](integration.md) protects your application's routes through nginx and uses the browser and server packages.
- [App admission](app-admission.md) lets your application server request one-use codes for the users it approves.
- The [browser demo](demo.md) gives open admission through a proof-of-work puzzle.

**Run Freebird**

- The [single-host deployment](deployment.md) sets up both servers, nginx, and systemd on one Ubuntu 26.04 host, including key rotation.
- [Backup and recovery](recovery.md) explains how to restore state without reopening spent tokens or invitations.
- The [local runner](quick-start.md) runs both servers from source on loopback and walks through each command-line step.

**Reference**

- The [protocol contract](protocol/contract.md) defines the exact wire formats, state rules, and optional features.
- The [interoperability test plan](protocol/interop-test-plan.md) records the tests against independent implementations and their results.
- The [roadmap](roadmap.md) lists the Internet-Drafts that Freebird implements and what may come next.
- [Post-quantum readiness](post-quantum.md) lists Freebird's public-key cryptography, what a quantum computer could do to it, and the hybrid post-quantum TLS that every connection uses.
- The [RFC fixture provenance](https://github.com/flammafex/freebird/blob/main/common/test-fixtures/privacy-pass/README.md) identifies the sources and hashes of the test vectors.
