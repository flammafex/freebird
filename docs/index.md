# Freebird

Freebird lets a service check that a visitor is allowed in without learning who the visitor is or linking their visits together.

A visitor first gets *admitted*, meaning they pass a check that you choose: an operator invitation, approval from your application, or a solved proof-of-work puzzle. Admission buys a one-time token, which the visitor spends later at a protected page or API. The token is scrambled (*blinded*) while the Issuer signs it, so nobody can match a spent token to the admission that paid for it from the token itself. IP addresses and timing can still link them; see [Choose where each role runs](topologies.md#what-sharing-roles-reveals).

Freebird implements Privacy Pass, the IETF standard published as RFC 9576, 9577, and 9578. It runs as two Rust servers behind nginx: an **Issuer** that signs tokens and an **Origin** that accepts each token once. JavaScript packages handle the browser and application-server sides.

> **Freebird is experimental.** It has not had an independent security review and has no release. Do not use it to protect anything real yet. The [security policy](https://github.com/flammafex/freebird/blob/main/SECURITY.md) explains what the review must cover and the limits of the current tests. A working setup and passing `doctor` checks do not replace that review.

## What do you want to do?

| Goal | Start with |
| --- | --- |
| **See it work** on your own machine in five minutes | [Quickstart](quickstart.md) |
| **Deploy an Issuer and Origin** on a server with HTTPS | [Deploy with Docker Compose](compose.md) or [deploy with systemd](deployment.md) |
| **Protect a service you already run** with a token check in nginx | [Protect a service](protect-a-service.md) |
| **Decide where each role runs**, on one server or several, and what that reveals | [Choose where each role runs](topologies.md) |
| **Integrate an application** that hands out admission codes or spends tokens in code | [Integrating an application](integration.md) and [app admission](app-admission.md) |
| **Keep a deployment healthy**: rotation, upgrades, monitoring, backups | [Maintain a deployment](maintenance.md) and [backup and recovery](recovery.md) |
| **Find out why something fails** | [Troubleshooting](troubleshooting.md) |
| **Understand the protocol** and Freebird's exact rules | [Concepts](concepts.md) and the [protocol contract](protocol/contract.md) |

You do not need to read the protocol reference to deploy Freebird. [Concepts](concepts.md) explains the vocabulary that the guides use in plain terms.

## More guides

- The [evaluation stack](evaluation.md) runs the Issuer, the Origin, nginx, and the browser demo in local containers with one command.
- The [browser demo](demo.md) gives open admission through a proof-of-work puzzle.
- [Manual key procedures](quick-start.md) run each initialization and key step by hand, for Origins that do not follow their Issuer and for understanding what `setup` and `rotate` do.

## Reference

- The [protocol contract](protocol/contract.md) defines the exact wire formats, state rules, and optional features.
- The [interoperability test plan](protocol/interop-test-plan.md) records the tests against independent implementations and their results.
- The [roadmap](roadmap.md) lists the Internet-Drafts that Freebird implements and what may come next.
- [Post-quantum readiness](post-quantum.md) lists Freebird's public-key cryptography, what a quantum computer could do to it, and the hybrid post-quantum TLS that every connection uses.
- The [operator experience audit](operator-audit.md) records how deployment and maintenance were measured and simplified, and what remains hard.
- The [RFC fixture provenance](https://github.com/flammafex/freebird/blob/main/common/test-fixtures/privacy-pass/README.md) identifies the sources and hashes of the test vectors.
