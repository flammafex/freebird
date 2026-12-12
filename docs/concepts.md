# Concepts and vocabulary

This page explains what Freebird does and defines the terms that the other guides use without explanation. You do not need to know Privacy Pass to read it.

## The problem Freebird solves

Many services need to restrict who gets in: members only, one vote per eligible voter, a few requests per visitor, paying users only. The usual answer is an account or a cookie, which tells the service who made every request and lets it link those requests together.

Privacy Pass separates the two questions "is this visitor allowed?" and "what is this visitor doing?" A visitor proves once that they are allowed and receives a one-time **token**. Later, the visitor spends the token to make a request. The token shows that the request is allowed, but it carries nothing that identifies the visitor or connects the request to the moment they were approved.

Freebird is an implementation of Privacy Pass for your own services. It runs as two small servers behind nginx and comes with JavaScript packages for browsers and Node.js servers. Privacy Pass is an IETF standard published as RFC 9576 (architecture), RFC 9577 (HTTP headers), and RFC 9578 (token issuance). Apple's Private Access Tokens use the same standard.

## Four roles take part in every exchange

Privacy Pass names four roles. In Freebird, an operator usually runs the Issuer and the Origin, and an application decides who is admitted.

| Role | Job | In Freebird |
| --- | --- | --- |
| **Client** | Obtains tokens and spends them. | The visitor's browser or app, using Freebird's [browser package](https://github.com/flammafex/freebird/tree/main/packages/freebird-client). Browsers do not implement Privacy Pass natively. |
| **Attester** | Decides who deserves a token. | **Admission** (see below). The operator, your application server, or a proof-of-work puzzle hands out one-use admission codes. |
| **Issuer** | Signs tokens for admitted clients. Holds the private signing key. | `serve-issuer`. It spends one admission code for each token, or for each batch of tokens, that it signs. |
| **Origin** | Protects a resource and accepts each token once. | `serve-origin`. nginx asks it to check the token before passing a protected request to your application. It holds only the Issuer's public key. |

> **"Origin" and "origin" mean different things.** Capitalized, *Origin* is the Privacy Pass role above. Lowercase, *origin* is the web term for a scheme, host, and port such as `https://app.example.org`, as in CORS and the `browser_origin` setting.

## One token, step by step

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

1. **Challenge.** The browser requests a protected page. nginx asks the Origin, which answers `401` with a `WWW-Authenticate: PrivateToken` **challenge**. The challenge names the Issuer, the Origin, and the Issuer's current public key.
2. **Admission.** The browser obtains an **admission code**. Your application, the operator, or a proof-of-work puzzle decides who gets one.
3. **Issuance.** The browser builds a token for that challenge and **blinds** it, scrambling it with a random value that only the browser knows. It sends the blinded request and the admission code to the Issuer. The Issuer spends the code and signs the blinded request without being able to see what it signs. The browser removes the blinding and is left with a valid signature on a token that the Issuer has never seen.
4. **Redemption.** The browser repeats the request with `Authorization: PrivateToken token="…"`. The Origin checks the signature with the Issuer's public key, records the token as spent, and lets the request through. A second attempt with the same token is refused. This is called **replay** protection.

## What each party can and cannot learn

Blinding prevents anyone from matching a spent token to the admission code that paid for it. That includes the Origin, the Issuer, and your application, separately or together.

| Party | Learns | Does not learn |
| --- | --- | --- |
| Your application server | Which user received each admission code. | Which token that user later spent, or where. |
| Issuer | Which application requested codes, how many, and when. When each code was spent. | The token that it signed. |
| Origin | That a valid, unspent token arrived with a request. | Who obtained the token or when. |

The cryptography does not hide everything:

- **Network addresses and timing** can link issuance and redemption. nginx on each host sees visitors' IP addresses. A visitor who obtains a token and spends it a second later from the same address is easy to correlate, especially when one operator runs both the Issuer and the Origin.
- **Scopes and expiry times are visible.** A token is anonymous only among the tokens that share its scope and expiry. Use labels that many users share.
- **Proof-of-work does not prove a unique person.** It makes collecting many tokens expensive. A well-equipped attacker can still solve many puzzles.

Freebird stores no user accounts and receives no end-user identities. Any knowledge of who someone is stays with your application.

## Glossary

### Admission

- **Admission code** (also *invitation* or *code*): A random one-use secret that lets a client obtain one token, one batch of tokens, or one credit credential. It is 43 characters long, expires after 24 hours, and is sent to the Issuer in the nonstandard `Freebird-Admission` header. Treat it like a password. All the ways of obtaining one produce the same kind of code, which can also be limited to one scope.

- **Invitation**: An admission code that the Issuer creates for the operator, with `provision` while the Issuer is stopped or `provision-live` while it serves. A solved proof-of-work puzzle is also exchanged for an invitation.

- **App admission**: Your application server asks the Issuer for codes and gives them to users who meet its own rules, such as members, subscribers, or registered voters. The server authenticates with an **app key** (`fba_…`), and the operator sets a **daily cap** on how many codes each application can receive. See [app admission](app-admission.md).

- **Proof-of-work puzzle**: An optional public route where anyone can solve an [ALTCHA](https://altcha.org/) puzzle in the browser to receive one invitation. See the [browser demo](demo.md).

### Tokens

- **Token**: A one-time pass. It is bound to one challenge and is accepted once.

- **Challenge**: What the Origin sends with a `401` response to say which Issuer and key it accepts. An ordinary challenge belongs to one UTC hour, and tokens for it are accepted until five minutes after that hour ends.

- **Blind signature**: A signature made without the signer seeing what it signs. Freebird uses blind RSA (RFC 9474).

- **Publicly verifiable**: Anyone with the Issuer's public key can check a token. The Origin therefore never holds a key that can create tokens, and it can run on another host. Freebird does not support privately verifiable tokens, which would give the Origin the Issuer's secret key.

- **Token type**: A number that identifies a kind of token. The guides name them by their hexadecimal codes, and JSON documents use the same numbers in decimal:

| Name in these docs | Code | Decimal | Status |
| --- | --- | --- | --- |
| Ordinary token ("type 2") | `0x0002` | 2 | Standard, RFC 9578 |
| Scoped token | `0xDA7A` | 55930 | Experimental, Internet-Draft |
| Anonymous credit | `0xE5AD` | 58797 | Experimental, Internet-Draft |

- **Scope**: A label that nginx attaches to a protected route, such as `ballot:42`. A token obtained for one scope does not work at another. With **scoped tokens** (`public_metadata = true`), the Issuer also signs the scope into the token and only with a code issued for that scope, so your application controls who can obtain tokens for each scope. See [integration](integration.md#set-a-scope-to-bind-a-token-to-one-resource).

- **Fetch-ahead token**: A scoped token with an expiry time, so that a user can obtain it early and spend it later. For example, a user can get it when they become eligible to vote and spend it when they vote. Set `max_token_lifetime_hours` to enable it.

- **Batch**: Several tokens bought with one admission code in one request. Set `batch_size` to enable batches.

- **Reverse flow** (refund): After serving a request, your application gives the user's token back, or gives several new tokens, in the same response. Set `reverse_max_tokens` to enable it.

- **Exchange between Issuers** (experimental): Lets communities accept each other's members. Your Issuer accepts a token from another Issuer that you trust in place of an admission code, and gives its own token in return. Your Origin still sees only your Issuer's tokens, so it never learns which community a user came from. The other Issuer can also be one that browsers already trust, such as Cloudflare's Issuer for Apple's Private Access Tokens; Safari then supplies the token by itself. Set `exchange = true` to enable it, and see the [deployment guide](deployment.md#accept-tokens-from-other-issuers).

- **Standing token**: A token that your application gives a well-behaved user through the reverse flow. The user later presents it to the Issuer in place of an admission code, which keeps that user supplied without another code. Set `standing_tokens` to enable it.

- **Anonymous credits**: An admission code buys a **credential** that holds a balance of credits. The user spends part of the balance at each route that has a price and receives a new credential for the rest. Spends cannot be linked to each other or to the purchase. Only the Issuer can check a spend, so credit routes need nginx on the Issuer's host. Credentials expire after one **epoch** of `credit_epoch_days`. Set `credit_amount` to enable credits.

### Keys and rotation

- **Directory**: The Issuer's public JSON document at `/.well-known/private-token-issuer-directory`. It lists the Issuer's current public key, any key that is scheduled to replace it, and the URL for token requests.

- **SPKI** and **key ID**: SPKI (SubjectPublicKeyInfo) is the standard binary encoding of a public key. A key ID is the SHA-256 hash of that encoding. Commands and status output identify keys by their key IDs.

- **Genesis key**: The first Issuer key, which `setup` or `init-issuer` creates. It is active from the start.

- **Key rotation**: Replacing the Issuer's signing key. A new key is **staged** (generated), then **scheduled** to start at a whole UTC hour called **`S`**. At `S`, the Issuer stops signing with the old key and can **retire** it, deleting its private key. The Origin keeps accepting the old key's ordinary tokens until `S+300` seconds and retires the key from `S+420`, which adds a two-minute margin. Fetch-ahead tokens keep their key in use until they expire. A retired key ID can never be reused. See [deployment](deployment.md#rotate-keys-with-one-command).

- **`not-before`**: The time in the directory when a scheduled key starts, which is `S` in Unix seconds. It comes from RFC 9578.

- **Following**: An Origin with `follow_issuer = true`, the default, reads the Issuer's directory every five minutes. It installs each newly announced key before that key starts and retires the old key, without a restart.

- **Key history**: The Issuer's list at `/freebird/key-history` of every key that has ever signed, linked in a hash chain. It lets anyone verify an old token offline after a rotation, for example to audit a published voting record. It is specific to Freebird.

### Operation

- **Config file**: `/etc/freebird/freebird.conf`. It configures both servers and the generated nginx file. `setup` asks eight questions, writes it, initializes both roles, and takes the first backup. `doctor` checks it and everything that depends on it.

- **State directory**: Each role's private directory of SQLite databases and secrets. The Issuer's directory holds the signing keys and admission records. The Origin's directory holds public keys and the record of spent tokens.

- **Offline and live commands**: Most maintenance commands open a state directory directly and require its server to be stopped. Commands ending in `-live`, such as `provision-live` and `rotate-live`, make the same changes through the running Issuer's **control socket**. That socket is a Unix socket in the Issuer's state directory, and only the Issuer's service user can connect to it.

- **Checking tokens from application code**: Normally nginx asks the Origin to check a token before a request reaches your application. An application on the same host can also ask the Origin itself, with `redeemToken` from the server package. This suits tokens that arrive outside an nginx-protected route, such as in a command-line tool or a WebSocket message. See [integration](integration.md#check-tokens-in-application-code-when-nginx-cannot).

- **Lifetime lock**: An exclusive lock that a server holds on its state directory while it runs. An offline command fails with `already owned` if the server is still running.

- **High-water mark**: The latest time that a role has recorded. If the system clock falls behind it, the role refuses to serve until the clock catches up. A clock change therefore cannot reopen a challenge that has closed.

- **Recovery**: The supported restore procedure invalidates every outstanding invitation, admission code, token, and app key, so that a restored database cannot accept anything a second time. See [backup and recovery](recovery.md).

### Standards

- **RFC** and **Internet-Draft**: An RFC is a published standard. An Internet-Draft is a work in progress that can still change. Freebird's core follows RFCs. Its optional features follow specific Internet-Draft revisions, which the [roadmap](roadmap.md) lists, and a later revision may change their wire format.
