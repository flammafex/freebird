import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import { webcrypto } from 'node:crypto';
import { installPeer } from '../test-support/peer.mjs';
import { parsePrivateTokenChallenge, checkDirectory, checkChallenge } from '../src/protocol.mjs';

const peer = await installPeer();
const skip = peer.available ? false : 'privacypass-ts peer unavailable';
const padded = value => Buffer.from(value).toString('base64').replaceAll('+', '-').replaceAll('/', '_');
const fixture = JSON.parse(await readFile(new URL('../../../common/test-fixtures/privacy-pass/public-metadata-03-privacypass-ts.json', import.meta.url))).exchange;
const header = extensions => `PrivateToken challenge="${padded(Buffer.from(fixture.token_challenge, 'hex'))}", token-key="${padded(Buffer.from(fixture.token_key, 'hex'))}"${extensions === undefined ? '' : `, extensions="${padded(extensions)}"`}`;
const extensions = Buffer.from(fixture.extensions, 'hex');

test('metadata challenge requires exactly one Freebird scope', () => {
  assert.deepEqual(parsePrivateTokenChallenge(header(extensions)).extensions, Uint8Array.from(extensions));
  for (const ext of [undefined, Buffer.from('0005aaaa000178', 'hex'),
    Buffer.from('000afb01000178fb01000179', 'hex')]) {
    assert.throws(() => parsePrivateTokenChallenge(header(ext)));
  }
});

test('directory selection keeps the type-2 and metadata series separate', () => {
  const json = {
    'issuer-request-uri': 'https://issuer.example/private-token/issue',
    'token-keys': [
      { 'token-type': 2, 'token-key': 'AA==' },
      { 'token-type': 55930, 'token-key': 'AQ==', 'not-before': 2000 },
      { 'token-type': 55930, 'token-key': 'Ag==' },
    ],
  };
  const directory = checkDirectory(json, 'https://issuer.example/directory', { now: 1000 });
  const challenge = { tokenType: 55930, issuerName: 'issuer.example' };
  checkChallenge(challenge, Uint8Array.of(2), directory);
  assert.throws(() => checkChallenge(challenge, Uint8Array.of(0), directory));
  assert.throws(() => checkChallenge(challenge, Uint8Array.of(1), directory));
});

test('scoped obtainToken and fetchWithToken use metadata blinding and authorization', { skip }, async () => {
  const pp = await import('@cloudflare/privacypass-ts');
  const client = await import('../src/index.mjs');
  const params = { name: 'RSA-PSS', hash: 'SHA-384' };
  const pk8 = await readFile(new URL('../../../common/test-fixtures/privacy-pass/partially-blind-rsa-02-test-key.pk8', import.meta.url));
  const privateKey = await webcrypto.subtle.importKey('pkcs8', pk8, params, true, ['sign']);
  const { n, e } = await webcrypto.subtle.exportKey('jwk', privateKey);
  const publicKey = await webcrypto.subtle.importKey('jwk', { kty: 'RSA', n, e }, params, true, ['verify']);
  const mode = pp.publicVerif.PartiallyBlindRSAMode.PSS;
  const issuer = new pp.publicVerif.IssuerWithMetadata(mode, 'issuer.example', privateKey, publicKey);
  const ext = pp.Extensions.deserialize(Uint8Array.from(extensions));
  const origin = new pp.publicVerif.OriginWithMetadata(mode, ext, ['origin.example']);
  let spent = false;
  const fetch = async (url, init) => {
    const path = new URL(url).pathname;
    if (path.includes('directory')) return Response.json({
      'issuer-request-uri': 'https://issuer.example/private-token/issue',
      'token-keys': [{ 'token-type': 55930, 'token-key': padded(Buffer.from(fixture.token_key, 'hex')) }],
    });
    if (path.endsWith('/issue')) {
      assert.equal(init.headers['Freebird-Admission'] ?? new Headers(init.headers).get('Freebird-Admission'), 'A'.repeat(43));
      const response = await issuer.issue(pp.publicVerif.ExtendedTokenRequest.deserialize(Uint8Array.from(init.body)));
      return new Response(response.serialize());
    }
    const auth = new Headers(init.headers).get('Authorization');
    if (!auth || spent) return new Response(null, { status: 401, headers: { 'WWW-Authenticate': header(extensions) } });
    assert.ok(auth.endsWith(`extensions="${padded(extensions)}"`));
    const encoded = /token="([^"]+)"/.exec(auth)[1];
    const token = pp.Token.deserialize(pp.TOKEN_TYPES.PARTIALLY_BLIND_RSA,
      Uint8Array.from(Buffer.from(encoded, 'base64url')));
    assert.ok(await origin.verify(token, publicKey));
    spent = true;
    return new Response('ok');
  };
  const options = { issuer: 'https://issuer.example', admission: 'A'.repeat(43), fetch };
  assert.equal((await client.fetchWithToken('https://origin.example/scoped', options)).status, 200);
  await assert.rejects(client.obtainTokens(header(extensions), { ...options, count: 2 }), /Batching metadata/);
  for (const status of [400, 403]) {
    await assert.rejects(client.obtainToken(header(extensions), {
      ...options, fetch: async (url, init) => new URL(url).pathname.endsWith('/issue')
        ? new Response(null, { status }) : fetch(url, init),
    }), error => error.status === status && error.stage === 'issuance');
  }
});
