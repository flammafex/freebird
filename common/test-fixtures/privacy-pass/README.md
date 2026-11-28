# RFC and draft vectors provide independent expectations for Privacy Pass tests

The JSON fixtures copy hexadecimal fields from RFCs and Internet-Drafts so
that tests can check Freebird's output against independent expected values.
Each field is stored as continuous lowercase hex with line wrapping removed.

| Fixture | Source | SHA-256 of downloaded source text | SHA-256 of fixture |
| --- | --- | --- | --- |
| `rfc9577-a1.json` | [RFC 9577 Appendix A.1](https://www.rfc-editor.org/rfc/rfc9577#appendix-A.1) | `cbd637959c3ed5b260fb38db525f39c3d228c90ff48af46b80dc1dbc9b3707b4` | `1c4c53541963640352dbf941ed913fad46a488b2ef62d9011233902e80cfe492` |
| `rfc9578-a2.json` | [RFC 9578 Appendix A.2](https://www.rfc-editor.org/rfc/rfc9578#appendix-A.2) | `bc3cb0d503f6998813ea6c9815031865beb255e00cb194d725a5c4012c3f2c83` | `94e26faf369c979f0aa5997784318c51318f1e23b0c874a9a2d183ff47f7e3ef` |
| `batched-tokens-10-a4.json` | [draft-ietf-privacypass-batched-tokens-10 Appendix A.4](https://www.ietf.org/archive/id/draft-ietf-privacypass-batched-tokens-10.txt) | `8074420c610653ef6bbf53d3a8d8845a3d2ff11a30e204ca88a9155310c4e82a` | `e9cc95f53f0f3ad770d36d4b144153f0e27515370d9409b889193da8ecac9324` |
| `partially-blind-rsa-02-b.json` | [draft-irtf-cfrg-partially-blind-rsa-02 Appendix B](https://www.ietf.org/archive/id/draft-irtf-cfrg-partially-blind-rsa-02.txt) | `fcbd44aed6afa8d51394f555739c930917e9c214c5211559921fac114c1e1c5c` | `c9c58ddea0e967ee233b7d4c47c02fbe996cfbad6cec896e341293ebb95a3b95` |
| `partially-blind-rsa-02-test-key.pk8` | [Canonical PKCS#8 DER of the key in `partially-blind-rsa-02-b.json`](partially-blind-rsa-02-b.json) | n/a | `2bb5de7c236aa8130da31b6f9bf5fc34c4d9ac3981cc80b9bed664f59b2a3fdc` |
| `public-metadata-03-privacypass-ts.json` | [One type `0xDA7A` exchange recorded with `@cloudflare/privacypass-ts` 0.9.0](../../../interop/ts/public-metadata.mjs) | n/a | `1ed4c2a52f8efbf4b8d40ce3a620f5200d463f82708f0b57b14269fa4e3e4eec` |

Use the published private keys in the RFC 9578 fixture only for
**conformance tests**. Never use them in a deployment. Use the reserved
greasing vector in the RFC 9577 fixture to test that the parser handles an
unsupported type. It is not a valid type-2 token.

The batched-tokens fixture comes from an Internet-Draft, not an RFC, and its
wire format may change in a later revision. Its extraction checked every
vector's length prefixes and the type-2 token sizes.

The partially blind RSA fixture also comes from an expired Internet-Draft.
Its four RSAPBSSA-SHA384-PSS-Deterministic vectors share one key. The
extraction checked that `p` and `q` multiply to the 2048-bit `n`, that both
pass a Fermat test as safe primes, that `d` inverts `e`, that `blind_sig` is
`blind_msg` raised to the inverse of `eprime`, and that `sig` is `blind_sig`
times the inverse of `r`. The `.pk8` file stores that published key for
**conformance tests**. Never use it in a deployment.

The `privacypass-ts` fixture is a compatibility recording, not an
independent vector: `interop/ts/public-metadata.mjs` ran a client, Issuer,
and Origin from that library once with the published key and the provisional
Freebird scope extension. Blinding is randomized, so rerunning the script
produces different bytes. Replace the recording only when the library
version or a draft revision changes, and update its hash here.

The automated extraction checked five type-2 vectors for requests of 259
bytes, responses of 256 bytes, and tokens of 354 bytes. It also checked the
nonce and the bindings to the challenge and key through SHA-256. Compare
implementation output with the fixtures, and do not regenerate the expected
values from Freebird.

Copyright (c) 2024 IETF Trust and the persons identified as the document
authors. All rights reserved.

The extracted code components are distributed under the Revised BSD License
in the [IETF Trust Legal Provisions](https://trustee.ietf.org/license-info/).

> Redistribution and use in source and binary forms, with or without
> modification, are permitted provided that the following conditions are met:
>
> 1. Redistributions of source code must retain the above copyright notice,
>    this list of conditions and the following disclaimer.
> 2. Redistributions in binary form must reproduce the above copyright notice,
>    this list of conditions and the following disclaimer in the documentation
>    and/or other materials provided with the distribution.
> 3. Neither the name of the IETF Trust nor the names of its contributors may
>    be used to endorse or promote products derived from this software without
>    specific prior written permission.
>
> THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
> AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
> IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
> ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
> LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
> CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
> SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
> INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
> CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
> ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
> POSSIBILITY OF SUCH DAMAGE.
