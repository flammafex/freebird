// Shared helpers for type 0xDA7A compatibility checks with @cloudflare/privacypass-ts 0.9.0.
// Run `node public-metadata.mjs` to write a fresh fixture. Blinding is randomized, so each run
// produces different bytes; the committed fixture records one run.
import { readFile, writeFile } from 'node:fs/promises';
import { webcrypto as crypto } from 'node:crypto';
import { Extension, Extensions, TokenChallenge, publicVerif } from '@cloudflare/privacypass-ts';

export const FREEBIRD_SCOPE = 0xfb01;
export const fixtureUrl = new URL('../../common/test-fixtures/privacy-pass/public-metadata-03-privacypass-ts.json', import.meta.url);
const keyUrl = new URL('../../common/test-fixtures/privacy-pass/partially-blind-rsa-02-test-key.pk8', import.meta.url);
const mode = publicVerif.PartiallyBlindRSAMode.PSS;
const rsaParams = { name: 'RSA-PSS', hash: 'SHA-384' };

export const hex = bytes => Buffer.from(bytes).toString('hex');
export const unhex = text => Uint8Array.from(Buffer.from(text, 'hex'));

// Loads the published CFRG test key. Never use it in a deployment.
export async function testKeys() {
  const privateKey = await crypto.subtle.importKey('pkcs8', await readFile(keyUrl), rsaParams, true, ['sign']);
  const { n, e } = await crypto.subtle.exportKey('jwk', privateKey);
  const publicKey = await crypto.subtle.importKey('jwk', { kty: 'RSA', n, e, alg: 'PS384', ext: true }, rsaParams, true, ['verify']);
  return { privateKey, publicKey, spki: await publicVerif.getPublicKeyBytes(publicKey) };
}

export function scopeExtensions(scope) {
  return new Extensions([new Extension(FREEBIRD_SCOPE, new TextEncoder().encode(scope))]);
}

export const issuer = keys => new publicVerif.IssuerWithMetadata(mode, 'issuer.example', keys.privateKey, keys.publicKey);
export const origin = extensions => new publicVerif.OriginWithMetadata(mode, extensions, ['origin.example']);

// Runs one privacypass-ts client, issuer, and origin exchange for `scope`.
export async function exchange(keys, scope) {
  const extensions = scopeExtensions(scope);
  const challenge = new TokenChallenge(0xda7a, 'issuer.example', new Uint8Array(32).fill(7), ['origin.example']);
  const client = new publicVerif.ClientWithMetadata(mode, extensions);
  const request = await client.createTokenRequest(challenge, keys.spki);
  const response = await issuer(keys).issue(request);
  const token = await client.finalize(response);
  if (!await origin(extensions).verify(token, keys.publicKey)) throw new Error('privacypass-ts did not verify its own token');
  return {
    scope,
    token_key: hex(keys.spki),
    token_challenge: hex(challenge.serialize()),
    extensions: hex(extensions.serialize()),
    extended_token_request: hex(request.serialize()),
    token_response: hex(response.serialize()),
    token: hex(token.serialize()),
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const fixture = {
    source: '@cloudflare/privacypass-ts 0.9.0 (ClientWithMetadata, IssuerWithMetadata, PSS mode)',
    drafts: ['draft-ietf-privacypass-public-metadata-issuance-03', 'draft-ietf-privacypass-auth-scheme-extensions-03', 'draft-irtf-cfrg-partially-blind-rsa-02'],
    key: 'partially-blind-rsa-02-test-key.pk8',
    extension_type: FREEBIRD_SCOPE,
    exchange: await exchange(await testKeys(), 'ballot:42'),
  };
  await writeFile(fixtureUrl, `${JSON.stringify(fixture, null, 2)}\n`);
}
