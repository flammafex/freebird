# Experimental WebAssembly client for Freebird anonymous credits

This crate compiles the client side of `freebird-crypto::credit` to WebAssembly for the browser
package `freebird-client`. It implements anonymous credit tokens (type `0xE5AD`, from
`draft-schlesinger-privacypass-act-01`) over the unaudited `anonymous-credit-tokens` crate, pinned to
`=0.4.2`. **It is experimental and has not been audited, and the format may change.** Do not rely on it
for anything that needs real protection until it has been reviewed.

The module exports the client only: it blinds a request, finalizes a credential, spends it, and
finalizes a refund. It has no secret-key functions, so the Issuer's key never reaches a browser.

## Build

Install `wasm-pack` and run the build script, or the command it runs:

```sh
./build.sh
# equivalently: wasm-pack build --release --target web
```

The output goes to `pkg/`, which is gitignored and must never be committed. The crate is outside
the Cargo workspace, so it has its own `Cargo.lock`. The build needs network access for the first
`wasm-bindgen` CLI download.

Size of the release build at the time of writing: `freebird_credit_wasm_bg.wasm` is 240,110 bytes,
or 116,895 bytes gzipped.

## Content Security Policy

A page that loads this module must allow WebAssembly compilation: add `'wasm-unsafe-eval'` to
`script-src`, and nothing broader. The demo's policy in `deploy/nginx/freebird.conf` does not yet
allow it, so that change belongs with the page that uses the module.

## API

Binary values are `Uint8Array`s. Errors are thrown as `Error`s with fixed messages.

| Export | Purpose |
| --- | --- |
| `requestContext(issuerName, originInfo, credentialContext, issuerKeyId)` | The 32-byte request context that binds a credential to a challenge. |
| `creditRequest(...same)` | Returns `{ state, request }`: the blinded request, and the state that finalizes it. |
| `finalizeCredential(state, publicKey, response)` | Returns `{ credential, balance }`. |
| `creditBalance(credential)` | The credits that a stored credential holds. |
| `proveSpend(issuerName, credential, cost)` | Returns `{ proof, pending }`: the spend proof, and the state that finishes the refund. |
| `pendingToBytes(pending)` / `pendingFromBytes(bytes)` | Store and restore the refund state. It holds secrets. |
| `finalizeRefund(issuerName, pending, publicKey, proof, refund)` | Returns `{ credential, balance }` for the refunded credential. |
| `spendNullifier(proof)` | The nullifier of a spend proof, for matching Issuer records. |
| `creditKeyId(publicKey)` | The issuer key ID: the SHA-256 of the canonical public key. |

## Tests

`freebird-client` tests this module with the real build, and they run the issuer side through the
Rust example `credit_test_issuer` in `freebird-crypto`. That example holds a key on the command line,
so it is built only as an example and is never part of this module.

## Files

- `src/lib.rs`: the exports.
- `build.sh`: the build command.
- `Cargo.toml`, `Cargo.lock`: the crate and its pinned dependencies.
