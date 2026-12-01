// Standing-token tests. The client fetches the Issuer's standing challenge, sends a standing request
// as its reverse request, and later spends the resulting token in place of an admission code.
// Mock transports only: the Issuer and Origin are in-memory `@cloudflare/privacypass-ts` objects.
import assert from 'node:assert/strict';
import { createHash, randomBytes, webcrypto } from 'node:crypto';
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
const PSS = peer.available ? pp.publicVerif.BlindRSAMode.PSS : undefined;
const MODE = peer.available ? pp.publicVerif.PartiallyBlindRSAMode.PSS : undefined;
const b64url = bytes => Buffer.from(bytes).toString('base64').replaceAll('+', '-').replaceAll('/', '_');
const code = () => randomBytes(32).toString('base64url');
const fixture = JSON.parse(await readFile(new URL('../../../common/test-fixtures/privacy-pass/public-metadata-03-privacypass-ts.json', import.meta.url))).exchange;
const metaSpki = Buffer.from(fixture.token_key, 'hex');
const scopeBytes = scope => new pp.Extensions([new pp.Extension(0xfb01, new TextEncoder().encode(scope))]).serialize();

// The published CFRG test key is used only as a fixed metadata key in these tests.
async function metadataKey() {
  const params = { name: 'RSA-PSS', hash: 'SHA-384' };
  const pk8 = await readFile(new URL('../../../common/test-fixtures/privacy-pass/partially-blind-rsa-02-test-key.pk8', import.meta.url));
  const privateKey = await webcrypto.subtle.importKey('pkcs8', pk8, params, true, ['sign']);
  const { n, e } = await webcrypto.subtle.exportKey('jwk', privateKey);
  const publicKey = await webcrypto.subtle.importKey('jwk', { kty: 'RSA', n, e }, params, true, ['verify']);
  return { publicKey, issuer: new pp.publicVerif.IssuerWithMetadata(MODE, 'issuer.example', privateKey, publicKey) };
}

async function blindKeys() {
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

const meta = peer.available ? await metadataKey() : undefined;
const blind = peer.available ? await blindKeys() : undefined;

// A mock Issuer and Origin. The Origin's challenge is type 2; the standing challenge is 0xDA7A with
// `standing:pool`. Options vary the standing challenge so that each rejection can be tested alone.
function world({ challengeIssuer = 'issuer.example', standingKey = metaSpki, scope = 'standing:pool' } = {}) {
  const originChallenge = blind.origin.createTokenChallenge('issuer.example', new Uint8Array(32));
  const originHeader = `PrivateToken challenge="${b64url(originChallenge.serialize())}", token-key="${b64url(blind.spki)}"`;
  const standingChallenge = new pp.TokenChallenge(0xda7a, challengeIssuer, new Uint8Array(32).fill(5), ['issuer.example']);
  const standingHeader = `PrivateToken challenge="${b64url(standingChallenge.serialize())}", `
    + `token-key="${b64url(standingKey)}", extensions="${b64url(scopeBytes(scope))}", max-age=3600`;
  const log = { reverse: [], redemptions: 0, issuance: [], spent: new Set(), standingFetches: 0 };

  const fetch = async (input, init = {}) => {
    const url = new URL(input);
    const headers = new Headers(init.headers);
    if (url.host === 'issuer.example' && url.pathname.endsWith('issuer-directory')) {
      return Response.json({
        'issuer-request-uri': `${ISSUER}/private-token/issue`,
        'token-keys': [
          { 'token-type': 2, 'token-key': b64url(blind.spki) },
          { 'token-type': 55930, 'token-key': b64url(metaSpki) },
        ],
      });
    }
    if (url.host === 'issuer.example' && url.pathname === '/freebird/standing/pool') {
      log.standingFetches++;
      return new Response(null, { status: 401, headers: { 'WWW-Authenticate': standingHeader } });
    }
    if (url.host === 'issuer.example' && url.pathname === '/private-token/issue') {
      log.issuance.push({
        admission: headers.get('freebird-admission'),
        authorization: headers.get('authorization'),
        contentType: headers.get('content-type'),
      });
      const auth = headers.get('authorization');
      if (auth !== null) {
        // A standing spend: the token must verify against the metadata key and be unspent.
        const match = /^PrivateToken token="([^"]+)", extensions="([^"]+)"$/.exec(auth);
        if (!match || log.spent.has(match[1])) return new Response(null, { status: 403 });
        const token = pp.Token.deserialize(pp.TOKEN_TYPES.PARTIALLY_BLIND_RSA,
          Uint8Array.from(Buffer.from(match[1], 'base64url')));
        const extensions = pp.Extensions.deserialize(Uint8Array.from(Buffer.from(match[2], 'base64url')));
        const verifier = new pp.publicVerif.OriginWithMetadata(MODE, extensions, ['issuer.example']);
        if (!await verifier.verify(token, meta.publicKey)) return new Response(null, { status: 403 });
        log.spent.add(match[1]);
      }
      const body = Uint8Array.from(init.body);
      if (headers.get('content-type') === 'application/private-token-generic-batch-request') {
        const payload = batchPayload(body);
        const entries = [];
        for (let offset = 0; offset < payload.length; offset += 259) {
          const request = pp.publicVerif.TokenRequest.deserialize(pp.TOKEN_TYPES.BLIND_RSA,
            payload.slice(offset, offset + 259));
          entries.push(1, 0, 2, ...(await blind.issuer.issue(request)).serialize());
        }
        return new Response(frameBatch(Uint8Array.from(entries)),
          { headers: { 'content-type': 'application/private-token-generic-batch-response' } });
      }
      const request = pp.publicVerif.TokenRequest.deserialize(pp.TOKEN_TYPES.BLIND_RSA, body);
      return new Response((await blind.issuer.issue(request)).serialize());
    }

    // The Origin: a token must verify once. A reverse request is answered by the metadata issuer,
    // as the application would through `/freebird/app/reverse`.
    const auth = headers.get('Authorization');
    if (!auth) return new Response(null, { status: 401, headers: { 'WWW-Authenticate': originHeader } });
    const encoded = /token="([^"]+)"/.exec(auth)[1];
    const token = pp.Token.deserialize(pp.TOKEN_TYPES.BLIND_RSA, Uint8Array.from(Buffer.from(encoded, 'base64url')));
    if (log.spent.has(encoded) || !await blind.origin.verify(token, blind.publicKey)) {
      return new Response(null, { status: 401, headers: { 'WWW-Authenticate': originHeader } });
    }
    log.spent.add(encoded);
    log.redemptions++;
    const reverse = headers.get('PrivacyPass-Reverse');
    if (!reverse) return new Response('ok');
    log.reverse.push(reverse);
    const request = pp.publicVerif.ExtendedTokenRequest.deserialize(
      Uint8Array.from(Buffer.from(/^"(.*)"$/.exec(reverse)[1], 'base64url')));
    const response = (await meta.issuer.issue(request)).serialize();
    return new Response('ok', { headers: { 'PrivacyPass-Reverse': `"${b64url(response)}"` } });
  };
  return { fetch, log, originHeader, standingChallenge };
}

// Obtains one standing token through a reverse exchange and returns it with the world.
async function standingToken(w, options = {}) {
  const { tokens } = await freebird.fetchWithReverse(PROTECTED, {
    issuer: ISSUER, admission: code(), fetch: w.fetch, reverse: { standing: 'pool' }, ...options,
  });
  assert.equal(tokens.length, 1);
  return tokens[0];
}

test('standing challenge is checked, then a standing request is the reverse request', { skip }, async () => {
  const w = world();
  const { response, tokens } = await freebird.fetchWithReverse(PROTECTED, {
    issuer: ISSUER, admission: code(), fetch: w.fetch, reverse: { standing: 'pool' },
  });
  assert.equal(response.status, 200);
  assert.equal(w.log.standingFetches, 1);
  assert.equal(tokens.length, 1);
  assert.equal(tokens[0].extensions, b64url(scopeBytes('standing:pool')));
  assert.equal(tokens[0].expires, undefined);
  // The reverse request is an ExtendedTokenRequest whose extensions are exactly the standing scope.
  const reverse = Buffer.from(w.log.reverse[0].slice(1, -1), 'base64url');
  assert.equal(reverse.length, 259 + scopeBytes('standing:pool').length);
  const request = pp.publicVerif.ExtendedTokenRequest.deserialize(Uint8Array.from(reverse));
  assert.deepEqual(Buffer.from(request.extensions.serialize()), Buffer.from(scopeBytes('standing:pool')));
  // The token binds the standing challenge, not the redeemed Origin challenge, and verifies.
  const token = Buffer.from(tokens[0].token, 'base64url');
  assert.deepEqual(token.subarray(34, 66), createHash('sha256').update(w.standingChallenge.serialize()).digest());
  const verifier = new pp.publicVerif.OriginWithMetadata(MODE,
    pp.Extensions.deserialize(Uint8Array.from(scopeBytes('standing:pool'))), ['issuer.example']);
  assert.ok(await verifier.verify(pp.Token.deserialize(pp.TOKEN_TYPES.PARTIALLY_BLIND_RSA,
    Uint8Array.from(token)), meta.publicKey));
});

test('store-backed standing exchange returns only the count and stores the token key ID', { skip }, async () => {
  const w = world();
  const store = new freebird.MemoryTokenStore({ fetch: async () => new Response(null, { status: 503 }) });
  const result = await freebird.fetchWithReverse(PROTECTED, {
    issuer: ISSUER, admission: code(), fetch: w.fetch, reverse: { standing: 'pool' }, store,
  });
  assert.deepEqual(Object.keys(result).sort(), ['response', 'stored']);
  assert.equal(result.stored, 1);
  const match = { issuer: ISSUER, origin: ISSUER, scope: 'standing:pool' };
  assert.deepEqual(await store.list(), [{ ...match, kind: 'standing', notAfter: null }]);
  const standing = await store.take({ ...match, kinds: ['standing'] });
  assert.equal(standing.keyId, createHash('sha256').update(metaSpki).digest('hex'));
  assert.equal(await store.count(), 0);
  assert.equal(typeof await freebird.obtainToken(w.originHeader, { issuer: ISSUER, standing, fetch: w.fetch }), 'string');
});

test('a standing challenge naming another issuer, an unknown key, or another scope stops before redemption', { skip }, async () => {
  for (const options of [
    { challengeIssuer: 'other.example' },
    { standingKey: Uint8Array.of(1, 2, 3) },
    { scope: 'ballot:42' },
  ]) {
    const w = world(options);
    await assert.rejects(freebird.fetchWithReverse(PROTECTED, {
      issuer: ISSUER, admission: () => { throw new Error('admission must not be requested'); },
      fetch: w.fetch, reverse: { standing: 'pool' },
    }), error => error instanceof freebird.FreebirdError && error.stage === 'challenge');
    assert.equal(w.log.redemptions, 0);
    assert.equal(w.log.reverse.length, 0);
  }
});

test('a standing token buys type-2 tokens once, single or batch, and cannot be reused', { skip }, async () => {
  const w = world();
  const standing = await standingToken(w);
  const one = await freebird.obtainToken(w.originHeader, { issuer: ISSUER, standing, fetch: w.fetch });
  assert.equal(typeof one, 'string');
  const single = w.log.issuance.at(-1);
  assert.equal(single.admission, null);
  assert.equal(single.authorization, freebird.authorizationHeader(standing));
  assert.equal(single.contentType, 'application/private-token-request');
  assert.equal((await freebird.fetchWithToken(PROTECTED, { issuer: ISSUER, token: one, fetch: w.fetch })).status, 200);

  const second = await standingToken(w);
  const batch = await freebird.obtainTokens(w.originHeader, {
    issuer: ISSUER, standing: second, count: 3, fetch: w.fetch,
  });
  assert.equal(batch.length, 3);
  assert.equal(new Set(batch).size, 3);
  const spentBatch = w.log.issuance.at(-1);
  assert.equal(spentBatch.admission, null);
  assert.equal(spentBatch.contentType, 'application/private-token-generic-batch-request');

  await assert.rejects(freebird.obtainToken(w.originHeader, { issuer: ISSUER, standing, fetch: w.fetch }),
    error => error instanceof freebird.FreebirdError && error.stage === 'issuance' && error.status === 403);
});

test('fetchWithToken spends a standing token in place of an admission code', { skip }, async () => {
  const w = world();
  const standing = await standingToken(w);
  const response = await freebird.fetchWithToken(PROTECTED, { issuer: ISSUER, standing, fetch: w.fetch });
  assert.equal(response.status, 200);
  assert.equal(w.log.issuance.at(-1).admission, null);
});

test('a stored token can exchange for a standing token without a new admission', { skip }, async () => {
  const w = world();
  const stored = await freebird.obtainToken(w.originHeader, { issuer: ISSUER, admission: code(), fetch: w.fetch });
  const { tokens } = await freebird.fetchWithReverse(PROTECTED, {
    issuer: ISSUER, token: stored, challenge: w.originHeader, fetch: w.fetch, reverse: { standing: 'pool' },
  });
  assert.equal(tokens.length, 1);
  assert.equal(tokens[0].extensions, b64url(scopeBytes('standing:pool')));
});

test('standing options are validated before any request', { skip }, async () => {
  const w = world();
  const plausible = { token: 'A'.repeat(472), extensions: b64url(scopeBytes('standing:pool')) };
  const attempts = [
    { admission: code(), standing: plausible },
    {},
    { standing: 'A'.repeat(472) },
    { standing: { token: 'A'.repeat(472), extensions: b64url(scopeBytes('ballot:42')) } },
    { standing: plausible, expires: 3600 },
  ];
  for (const extra of attempts) {
    await assert.rejects(freebird.obtainToken(w.originHeader, { issuer: ISSUER, fetch: w.fetch, ...extra }),
      TypeError);
  }
  for (const reverse of [{ standing: 'pool', count: 2 }, { standing: 'Pool' }, { standing: '' }, { standing: 'a'.repeat(65) }]) {
    await assert.rejects(freebird.fetchWithReverse(PROTECTED, {
      issuer: ISSUER, admission: code(), fetch: w.fetch, reverse,
    }), TypeError);
  }
  assert.equal(w.log.standingFetches, 0);
  assert.equal(w.log.issuance.length, 0);
});
