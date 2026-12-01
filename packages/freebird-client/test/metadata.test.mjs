import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import { webcrypto } from 'node:crypto';
import { installPeer } from '../test-support/peer.mjs';
import { parsePrivateTokenChallenge, checkDirectory, checkChallenge, expirationExtensions } from '../src/protocol.mjs';

const peer = await installPeer();
const skip = peer.available ? false : 'privacypass-ts peer unavailable';
const padded = value => Buffer.from(value).toString('base64').replaceAll('+', '-').replaceAll('/', '_');
const fixture = JSON.parse(await readFile(new URL('../../../common/test-fixtures/privacy-pass/public-metadata-03-privacypass-ts.json', import.meta.url))).exchange;
const header = extensions => `PrivateToken challenge="${padded(Buffer.from(fixture.token_challenge, 'hex'))}", token-key="${padded(Buffer.from(fixture.token_key, 'hex'))}"${extensions === undefined ? '' : `, extensions="${padded(extensions)}"`}`;
const extensions = Buffer.from(fixture.extensions, 'hex');

test('expiration wire vector and five-minute local-clock tolerance', () => {
  const scope = Buffer.from('000afb010006706f6f6c3a37', 'hex');
  assert.equal(Buffer.from(expirationExtensions(scope, 86400, 0)).toString('hex'),
    '001e000100100000000000000e100000000000015180fb010006706f6f6c3a37');
  assert.doesNotThrow(() => expirationExtensions(scope, 86400, 86699));
  assert.throws(() => expirationExtensions(scope, 86400, 86700));
});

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
  let expectedExtensions = extensions;
  let spent = false;
  const fetch = async (url, init) => {
    const path = new URL(url).pathname;
    if (path.includes('directory')) return Response.json({
      'issuer-request-uri': 'https://issuer.example/private-token/issue',
      'token-keys': [{ 'token-type': 55930, 'token-key': padded(Buffer.from(fixture.token_key, 'hex')) }],
    });
    if (path.endsWith('/issue')) {
      assert.equal(init.headers['Freebird-Admission'] ?? new Headers(init.headers).get('Freebird-Admission'), 'A'.repeat(43));
      const request = pp.publicVerif.ExtendedTokenRequest.deserialize(Uint8Array.from(init.body));
      expectedExtensions = request.extensions.serialize();
      const response = await issuer.issue(request);
      return new Response(response.serialize());
    }
    const auth = new Headers(init.headers).get('Authorization');
    if (!auth || spent) return new Response(null, { status: 401, headers: { 'WWW-Authenticate': header(extensions) } });
    assert.ok(auth.endsWith(`extensions="${padded(expectedExtensions)}"`));
    const encoded = /token="([^"]+)"/.exec(auth)[1];
    const token = pp.Token.deserialize(pp.TOKEN_TYPES.PARTIALLY_BLIND_RSA,
      Uint8Array.from(Buffer.from(encoded, 'base64url')));
    const origin = new pp.publicVerif.OriginWithMetadata(mode,
      pp.Extensions.deserialize(Uint8Array.from(expectedExtensions)), ['origin.example']);
    assert.ok(await origin.verify(token, publicKey));
    spent = true;
    return new Response('ok');
  };
  const options = { issuer: 'https://issuer.example', admission: 'A'.repeat(43), fetch };
  assert.equal((await client.fetchWithToken('https://origin.example/scoped', options)).status, 200);
  spent = false;
  const expires = (Math.floor(Date.now() / 3600000) + 2) * 3600;
  const explicit = await client.obtainToken(header(extensions), { ...options, expires });
  assert.equal(explicit.expires, expires);
  assert.equal(explicit.extensions, padded(expirationExtensions(extensions, expires)));
  let admissions = 0;
  const store = new client.MemoryTokenStore();
  const summary = await client.fetchToken('https://origin.example/scoped', {
    ...options, store, admission: async () => { admissions++; return { admission: 'A'.repeat(43), expires }; },
  });
  assert.deepEqual(summary, {
    kind: 'scoped', issuer: options.issuer, origin: 'https://origin.example', scope: 'ballot:42', notAfter: expires,
  });
  assert.deepEqual(await store.list(), [summary]);
  assert.equal((await client.fetchWithToken('https://origin.example/scoped', { issuer: options.issuer, fetch, store })).status, 200);
  assert.equal(await store.count(), 0);
  assert.equal(admissions, 1);
  spent = false;
  const stored = await client.fetchToken('https://origin.example/scoped', {
    ...options, admission: async () => { admissions++; return { admission: 'A'.repeat(43), expires }; },
  });
  assert.equal(admissions, 2);
  assert.equal(stored.expires, expires);
  assert.equal(spent, false);
  assert.equal(client.authorizationHeader(stored), client.authorizationHeader(JSON.parse(JSON.stringify(stored))));
  assert.equal((await client.fetchWithToken('https://origin.example/scoped', {
    issuer: options.issuer, fetch: async (url, init) => {
      assert.equal(new Headers(init.headers).get('Authorization'), client.authorizationHeader(stored));
      return fetch(url, init);
    }, token: stored,
  })).status, 200);
  for (const invalid of [3600, expires + 1]) {
    await assert.rejects(client.obtainToken(header(extensions), {
      ...options, expires: invalid, admission: () => { throw new Error('must not request admission'); },
    }), /Expiry/);
  }
  await assert.rejects(client.obtainTokens(header(extensions), { ...options, count: 2 }), /Batching metadata/);
  for (const status of [400, 403]) {
    await assert.rejects(client.obtainToken(header(extensions), {
      ...options, fetch: async (url, init) => new URL(url).pathname.endsWith('/issue')
        ? new Response(null, { status }) : fetch(url, init),
    }), error => error.status === status && error.stage === 'issuance');
  }
});
