// Reverse-flow tests: the client redeems a token with a `PrivacyPass-Reverse` request, and a mock
// application signs it with an in-memory `@cloudflare/privacypass-ts` Issuer, as Freebird's
// `/freebird/app/reverse` would, and returns the response in the same header.
import assert from 'node:assert/strict';
import { randomBytes, webcrypto } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { installPeer } from '../test-support/peer.mjs';
import { batchPayload, frameBatch } from '../src/batch.mjs';

const peer = await installPeer();
const skip = peer.available ? false : 'privacypass-ts peer unavailable';
const pp = peer.available ? await import('@cloudflare/privacypass-ts') : undefined;
const freebird = peer.available ? await import('../src/index.mjs') : undefined;

const ISSUER = 'https://issuer.example';
const PROTECTED = 'https://origin.example/app';
const b64url = bytes => Buffer.from(bytes).toString('base64').replaceAll('+', '-').replaceAll('/', '_');
const code = () => randomBytes(32).toString('base64url');

async function blindKeys() {
  const PSS = pp.publicVerif.BlindRSAMode.PSS;
  const keys = await pp.publicVerif.Issuer.generateKey(PSS, {
    modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]),
  });
  return {
    issuer: new pp.publicVerif.Issuer(PSS, 'issuer.example', keys.privateKey, keys.publicKey),
    origin: new pp.publicVerif.Origin(PSS),
    publicKey: keys.publicKey,
    spki: await pp.publicVerif.getPublicKeyBytes(keys.publicKey),
  };
}

const blind = peer.available ? await blindKeys() : undefined;

// A mock Issuer directory and issuance endpoint plus a protected route that verifies each token once
// and, if `refund` allows, signs the client's reverse request.
function world({ refund = () => true, reverseHeader, context = 0 } = {}) {
  const challenge = new pp.TokenChallenge(2, 'issuer.example', new Uint8Array(32).fill(context), ['origin.example']);
  const challengeHeader = `PrivateToken challenge="${b64url(challenge.serialize())}", token-key="${b64url(blind.spki)}", max-age=300`;
  const log = { reverse: [], spent: new Set() };
  const fetch = async (input, init = {}) => {
    const url = new URL(input);
    const headers = new Headers(init.headers);
    if (url.pathname.endsWith('issuer-directory')) {
      return Response.json({
        'issuer-request-uri': `${ISSUER}/private-token/issue`,
        'token-keys': [{ 'token-type': 2, 'token-key': b64url(blind.spki) }],
      });
    }
    if (url.pathname === '/private-token/issue') {
      const request = pp.publicVerif.TokenRequest.deserialize(pp.TOKEN_TYPES.BLIND_RSA, Uint8Array.from(init.body));
      return new Response((await blind.issuer.issue(request)).serialize());
    }
    const auth = headers.get('Authorization');
    if (!auth) return new Response(null, { status: 401, headers: { 'WWW-Authenticate': challengeHeader } });
    const encoded = /token="([^"]+)"/.exec(auth)[1];
    const token = pp.Token.deserialize(pp.TOKEN_TYPES.BLIND_RSA, Uint8Array.from(Buffer.from(encoded, 'base64url')));
    if (log.spent.has(encoded) || !await blind.origin.verify(token, blind.publicKey)) {
      return new Response(null, { status: 401, headers: { 'WWW-Authenticate': challengeHeader } });
    }
    log.spent.add(encoded);
    const reverse = headers.get('PrivacyPass-Reverse');
    log.reverse.push(reverse);
    if (reverseHeader !== undefined) return new Response('ok', { headers: { 'PrivacyPass-Reverse': reverseHeader } });
    if (!reverse || !refund()) return new Response('ok');
    const bytes = Uint8Array.from(Buffer.from(/^"(.*)"$/.exec(reverse)[1], 'base64url'));
    let response;
    if (bytes[0] === 0 && bytes[1] === 2 && bytes.length === 259) {
      const request = pp.publicVerif.TokenRequest.deserialize(pp.TOKEN_TYPES.BLIND_RSA, bytes);
      response = (await blind.issuer.issue(request)).serialize();
    } else {
      const payload = batchPayload(bytes);
      const entries = [];
      for (let offset = 0; offset < payload.length; offset += 259) {
        const request = pp.publicVerif.TokenRequest.deserialize(pp.TOKEN_TYPES.BLIND_RSA,
          payload.slice(offset, offset + 259));
        entries.push(1, 0, 2, ...(await blind.issuer.issue(request)).serialize());
      }
      response = frameBatch(Uint8Array.from(entries));
    }
    return new Response('ok', { headers: { 'PrivacyPass-Reverse': `"${b64url(response)}"` } });
  };
  return { fetch, log, challengeHeader };
}

test('a refunded type-2 token is finalized and redeems', { skip }, async () => {
  const w = world();
  const options = { issuer: ISSUER, admission: code(), fetch: w.fetch };
  const { response, tokens } = await freebird.fetchWithReverse(PROTECTED, options);
  assert.equal(response.status, 200);
  assert.equal(tokens.length, 1);
  assert.match(w.log.reverse[0], /^"[A-Za-z0-9_-]+={0,2}"$/);
  assert.equal(Buffer.from(w.log.reverse[0].slice(1, -1), 'base64url').length, 259);
  // The refund redeems like any other token for the same challenge, and can itself be refunded.
  const again = await freebird.fetchWithReverse(PROTECTED, {
    ...options, token: tokens[0], challenge: w.challengeHeader,
  });
  assert.equal(again.response.status, 200);
  assert.equal(again.tokens.length, 1);
  assert.notEqual(again.tokens[0], tokens[0]);
});

test('one redemption can return several tokens in a generic batch', { skip }, async () => {
  const w = world();
  const { tokens } = await freebird.fetchWithReverse(PROTECTED, {
    issuer: ISSUER, admission: code(), fetch: w.fetch, reverse: { count: 3 },
  });
  assert.equal(tokens.length, 3);
  assert.equal(new Set(tokens).size, 3);
  for (const token of tokens) {
    const { response } = await freebird.fetchWithReverse(PROTECTED, {
      issuer: ISSUER, token, challenge: w.challengeHeader, fetch: w.fetch,
    });
    assert.equal(response.status, 200);
  }
});

test('store-backed reverse returns only the count, keeps its bound challenge and preserves the deadline', { skip }, async () => {
  const w = world();
  const store = new freebird.MemoryTokenStore();
  const options = { issuer: ISSUER, fetch: w.fetch, store };
  const receipt = Math.floor(Date.now() / 1000) - 100;
  const original = await freebird.obtainToken(w.challengeHeader, { ...options, admission: code() });
  await assert.rejects(freebird.fetchWithReverse(PROTECTED, {
    ...options, token: original, challenge: w.challengeHeader,
  }), { stage: 'challenge' });
  const first = await freebird.fetchWithReverse(PROTECTED, {
    ...options, token: original, challenge: w.challengeHeader, challengeReceivedAt: receipt,
  });
  assert.deepEqual(Object.keys(first).sort(), ['response', 'stored']);
  assert.equal(first.stored, 1);
  const match = { issuer: ISSUER, origin: new URL(PROTECTED).origin, scope: undefined };
  assert.deepEqual(await store.list(), [{ ...match, kind: 'refund', notAfter: receipt + 270 }]);
  const taken = await store.take({ ...match, kinds: ['refund'] });
  assert.equal(taken.challenge, w.challengeHeader);
  const newerChallenge = world({ context: 1 });
  assert.notEqual(newerChallenge.challengeHeader, taken.challenge);
  await assert.rejects(freebird.fetchWithReverse(PROTECTED, {
    ...options, token: taken, challenge: newerChallenge.challengeHeader,
  }), { stage: 'challenge', message: 'The token is bound to another challenge.' });
  const again = await freebird.fetchWithReverse(PROTECTED, { ...options, token: taken });
  assert.equal(again.stored, 1);
  assert.equal((await store.list())[0].notAfter, taken.notAfter);

  const response = await freebird.fetchWithToken(PROTECTED, { ...options, fetch: newerChallenge.fetch });
  assert.equal(response.status, 200); // Do not require the current challenge bytes to match.
  assert.equal(await store.count(), 0);
});

test('no reverse header means no tokens, and a malformed one is an error', { skip }, async () => {
  const declined = world({ refund: () => false });
  const { response, tokens } = await freebird.fetchWithReverse(PROTECTED, {
    issuer: ISSUER, admission: code(), fetch: declined.fetch,
  });
  assert.equal(response.status, 200);
  assert.deepEqual(tokens, []);
  const stored = await freebird.fetchWithReverse(PROTECTED, {
    issuer: ISSUER, admission: code(), fetch: declined.fetch, store: new freebird.MemoryTokenStore(),
  });
  assert.deepEqual(Object.keys(stored).sort(), ['response', 'stored']);
  assert.equal(stored.stored, 0);
  for (const reverseHeader of ['"not base64!"', `"${b64url(new Uint8Array(10))}"`]) {
    const bad = world({ reverseHeader });
    await assert.rejects(freebird.fetchWithReverse(PROTECTED, {
      issuer: ISSUER, admission: code(), fetch: bad.fetch,
    }), error => error instanceof freebird.FreebirdError && error.stage === 'reverse');
  }
});

test('reverse options are validated before any request', { skip }, async () => {
  const w = world();
  for (const reverse of [{ count: 0 }, { count: 65 }, { count: 1.5 }]) {
    await assert.rejects(freebird.fetchWithReverse(PROTECTED, {
      issuer: ISSUER, admission: code(), fetch: w.fetch, reverse,
    }), TypeError);
  }
  await assert.rejects(freebird.fetchWithReverse(PROTECTED, {
    issuer: ISSUER, token: 'A'.repeat(472), fetch: w.fetch,
  }), /challenge header/);
});

test('a scoped token is exchanged for one token with identical extensions', { skip }, async () => {
  const fixture = JSON.parse(await readFile(new URL('../../../common/test-fixtures/privacy-pass/public-metadata-03-privacypass-ts.json', import.meta.url))).exchange;
  const params = { name: 'RSA-PSS', hash: 'SHA-384' };
  const pk8 = await readFile(new URL('../../../common/test-fixtures/privacy-pass/partially-blind-rsa-02-test-key.pk8', import.meta.url));
  const privateKey = await webcrypto.subtle.importKey('pkcs8', pk8, params, true, ['sign']);
  const { n, e } = await webcrypto.subtle.exportKey('jwk', privateKey);
  const publicKey = await webcrypto.subtle.importKey('jwk', { kty: 'RSA', n, e }, params, true, ['verify']);
  const mode = pp.publicVerif.PartiallyBlindRSAMode.PSS;
  const issuer = new pp.publicVerif.IssuerWithMetadata(mode, 'issuer.example', privateKey, publicKey);
  const extensions = Buffer.from(fixture.extensions, 'hex');
  const challengeHeader = `PrivateToken challenge="${b64url(Buffer.from(fixture.token_challenge, 'hex'))}", `
    + `token-key="${b64url(Buffer.from(fixture.token_key, 'hex'))}", extensions="${b64url(extensions)}"`;
  const reverseRequests = [];
  const fetch = async (input, init = {}) => {
    const url = new URL(input);
    const headers = new Headers(init.headers);
    if (url.pathname.endsWith('issuer-directory')) {
      return Response.json({
        'issuer-request-uri': `${ISSUER}/private-token/issue`,
        'token-keys': [{ 'token-type': 55930, 'token-key': b64url(Buffer.from(fixture.token_key, 'hex')) }],
      });
    }
    if (url.pathname === '/private-token/issue') {
      const request = pp.publicVerif.ExtendedTokenRequest.deserialize(Uint8Array.from(init.body));
      return new Response((await issuer.issue(request)).serialize());
    }
    if (!headers.get('Authorization')) {
      return new Response(null, { status: 401, headers: { 'WWW-Authenticate': challengeHeader } });
    }
    const reverse = headers.get('PrivacyPass-Reverse');
    const request = pp.publicVerif.ExtendedTokenRequest.deserialize(
      Uint8Array.from(Buffer.from(reverse.slice(1, -1), 'base64url')));
    reverseRequests.push(request);
    const response = (await issuer.issue(request)).serialize();
    return new Response('ok', { headers: { 'PrivacyPass-Reverse': `"${b64url(response)}"` } });
  };
  const options = { issuer: ISSUER, admission: code(), fetch };
  const { tokens } = await freebird.fetchWithReverse(PROTECTED, options);
  assert.equal(tokens.length, 1);
  assert.deepEqual(Buffer.from(reverseRequests[0].extensions.serialize()), extensions);
  assert.equal(tokens[0].extensions, b64url(extensions));
  // The new token verifies for the same scope.
  const token = pp.Token.deserialize(pp.TOKEN_TYPES.PARTIALLY_BLIND_RSA,
    Uint8Array.from(Buffer.from(tokens[0].token, 'base64url')));
  const origin = new pp.publicVerif.OriginWithMetadata(mode, pp.Extensions.deserialize(Uint8Array.from(extensions)),
    ['origin.example']);
  assert.ok(await origin.verify(token, publicKey));
  const store = new freebird.MemoryTokenStore();
  const expires = (Math.floor(Date.now() / 3_600_000) + 2) * 3600;
  const stored = await freebird.fetchWithReverse(PROTECTED, { ...options, expires, store });
  assert.equal(stored.stored, 1);
  const match = { issuer: ISSUER, origin: new URL(PROTECTED).origin, scope: 'ballot:42' };
  assert.deepEqual(await store.list(), [{ ...match, kind: 'refund', notAfter: expires }]);
  const expiring = await store.take({ ...match, kinds: ['refund'] });
  assert.equal(expiring.challenge, challengeHeader);
  const renewed = await freebird.fetchWithReverse(PROTECTED, { ...options, token: expiring, store });
  assert.equal(renewed.stored, 1);
  assert.equal((await store.list())[0].notAfter, expires);
  await assert.rejects(freebird.fetchWithReverse(PROTECTED, { ...options, admission: code(), reverse: { count: 2 } }),
    error => error.stage === 'reverse');
});
