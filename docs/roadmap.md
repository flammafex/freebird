# What comes next for Freebird

Freebird hands out one-time tokens that a site can check without learning who
received them. It already offers several ways to decide who gets tokens, and
several optional extras, which the
[README](https://github.com/flammafex/freebird#features) lists. This page
covers what must happen before anyone should rely on Freebird, what is planned,
and what is deliberately left out.

## An independent security review comes first

Nobody outside the project has reviewed Freebird's cryptography yet. Until
someone does, Freebird publishes nothing: no binaries, no packages, and no
container images. You can still build it from source and try it. After the
review, the plan is to publish release binaries with checksums, a container
image, and the browser and server packages.
[SECURITY.md](https://github.com/flammafex/freebird/blob/main/SECURITY.md)
lists what the review must cover.

## Real applications decide what gets built next

The next step is moving a few existing applications onto Freebird. Each one is
likely to expose something missing or awkward, and fixing those gaps comes
before adding features.

## Some optional features follow drafts that may still change

Several optional features follow IETF Internet-Drafts: proposals that are still
being revised before they become standards. When a draft changes, Freebird
moves to the new revision, and tokens made under the old one may stop working.
Each of these features is separate from the standard tokens, so a change to one
leaves the others alone.

| Feature | Draft | Checked against another implementation |
| --- | --- | --- |
| Batches: several tokens for one admission | [batched-tokens-10](https://datatracker.ietf.org/doc/draft-ietf-privacypass-batched-tokens/) | Yes, Cloudflare's `privacypass-ts` |
| Scoped tokens: a token that works for one resource only, such as one ballot | [public-metadata-issuance-03](https://datatracker.ietf.org/doc/draft-ietf-privacypass-public-metadata-issuance/), with [partially-blind-rsa-02](https://datatracker.ietf.org/doc/draft-irtf-cfrg-partially-blind-rsa/) | Yes, `privacypass-ts` and a Go client |
| Fetch-ahead tokens: a scoped token obtained early and spent before it expires | [expiration-extension-00](https://datatracker.ietf.org/doc/draft-ietf-privacypass-expiration-extension/) | No other implementation exists yet |
| Refunds: an application gives a token back, or several, after serving a request | [reverse-flow-07](https://datatracker.ietf.org/doc/draft-meunier-privacypass-reverse-flow/) | No other implementation exists yet |
| Prepaid balances, called anonymous credits | [act-01](https://datatracker.ietf.org/doc/draft-schlesinger-privacypass-act/) | No: both sides use the same library, which has not been audited |

Letting communities accept each other's members is Freebird's own design, not
a draft, so no other software supports it. One gap is known: the batch format
has no fuzz tests yet.

## Some things are watched rather than built

- **Tokens that survive quantum computers.** Connections to and from Freebird
  already use encryption meant to resist future quantum computers, and
  application keys never travel over the network. The tokens themselves still
  use RSA. A large quantum computer could forge them, though it still could not
  tell who received which token. Freebird will add a quantum-resistant token
  once a standard exists for one that keeps that guarantee.
  [Post-quantum readiness](post-quantum.md) explains the details.
- **Signed releases.** When releases begin, they will be signed with signatures
  that a quantum computer cannot forge.
- **A harder puzzle.** A fast graphics card solves the proof-of-work puzzle far
  faster than a phone does. A memory-hard puzzle would narrow that gap, but it
  needs WebAssembly and a looser browser security policy. It waits for evidence
  that it is needed: something worth farming behind an open puzzle, puzzle
  statistics that show machine-speed solving, or phones that take longer than
  about ten seconds. The [demo guide](demo.md#the-issuer-counts-how-fast-puzzles-are-solved)
  explains how to read the statistics.

## One idea is not planned

**Sites that accept tokens from several issuers.** Each extra issuer that a
site accepts reveals a little more about each visitor, as
[RFC 9576, Section 6.2](https://www.rfc-editor.org/rfc/rfc9576#section-6.2)
explains. Letting communities accept each other's members gives the same
benefit without that leak. Freebird will add this only if an application needs
several large, interchangeable issuers.
