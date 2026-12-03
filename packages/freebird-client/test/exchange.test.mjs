import assert from 'node:assert/strict';
import { createHash, randomBytes, webcrypto } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { batchPayload, frameBatch } from '../src/batch.mjs';
import { authorizationExtensions } from '../src/protocol.mjs';
import { installPeer } from '../test-support/peer.mjs';

const peer = await installPeer();
const skip = peer.available ? false : 'privacypass-ts 0.9.0 peer unavailable';
const pp = peer.available ? await import('@cloudflare/privacypass-ts') : undefined;
const sdk = peer.available ? await import('../src/index.mjs') : undefined;
const aName = 'issuer-a.test:9443';
const bName = 'issuer-b.test:8443';
const originName = 'origin-b.test';
const a = `https://${aName}`;
const b = `https://${bName}`;
const target = `https://${originName}/protected`;
const directory = '/.well-known/private-token-issuer-directory';
const issue = '/private-token/issue';
const exchangePath = '/freebird/exchange/alpha';
const creditPath = '/freebird/credit/challenge';
const type2Media = 'application/private-token-request';
const batchMedia = 'application/private-token-generic-batch-request';
const creditMedia = 'application/private-credential-request';
const b64 = value => Buffer.from(value).toString('base64').replaceAll('+', '-').replaceAll('/', '_');
const sha256 = value => createHash('sha256').update(value).digest();
const code = randomBytes(32).toString('base64url');
const mode = pp?.publicVerif.BlindRSAMode.PSS;

async function ordinary(name) {
  const { publicKey, privateKey } = await pp.publicVerif.Issuer.generateKey(mode, {
    modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1),
  });
  return {
    publicKey, spki: await pp.publicVerif.getPublicKeyBytes(publicKey),
    signer: new pp.publicVerif.Issuer(mode, name, privateKey, publicKey),
  };
}
const [source, destination] = peer.available ? await Promise.all([ordinary(aName), ordinary(bName)]) : [];

function scopeBytes(scope) {
  const bytes = Buffer.from(scope, 'ascii');
  return Buffer.concat([Buffer.from([0, bytes.length + 4, 0xfb, 1, 0, bytes.length]), bytes]);
}

function challenge(type, issuer, origins, seed) {
  return new pp.TokenChallenge(type, issuer, new Uint8Array(32).fill(seed), origins).serialize();
}

function challengeHeader(bytes, key, extra = '') {
  return `PrivateToken challenge="${b64(bytes)}", token-key="${b64(key)}"${extra}`;
}

function challenged(header) {
  return new Response(null, { status: 401, headers: { 'WWW-Authenticate': header } });
}

function tokenFromAuthorization(header, tokenType = pp.TOKEN_TYPES.BLIND_RSA) {
  const encoded = /^PrivateToken token="([^"]+)"/.exec(header)?.[1];
  assert.ok(encoded);
  return pp.Token.deserialize(tokenType, Uint8Array.from(Buffer.from(encoded, 'base64url')));
}

async function signOrdinary(issuer, body) {
  const request = pp.publicVerif.TokenRequest.deserialize(pp.TOKEN_TYPES.BLIND_RSA, Uint8Array.from(body));
  return (await issuer.signer.issue(request)).serialize();
}

function world({
  sourceIssuer = aName, sourceOrigin = [bName], sourceType = 2, exchangeKey = source.spki,
  sourceKeys = [{ 'token-type': 2, 'token-key': b64(source.spki) }], badHeader,
  targetIssuer = bName, outputType = 2, targetKey = destination.spki, scope, status, targetPost, credit,
  nativeUnanswered = false,
} = {}) {
  const sourceBytes = challenge(sourceType, sourceIssuer, sourceOrigin, 7);
  const targetBytes = credit?.bytes ?? challenge(outputType, targetIssuer, [originName], 11);
  const exchangeHeader = badHeader ?? challengeHeader(sourceBytes, exchangeKey);
  const targetHeader = challengeHeader(targetBytes, targetKey,
    scope ? `, extensions="${b64(scope)}"` : ', max-age=300');
  const trace = [];
  const posts = [];
  async function signAtB(media, body) {
    if (targetPost) return targetPost(body);
    if (media === batchMedia) {
      const batch = batchPayload(body);
      const responses = [];
      for (let offset = 0; offset < batch.length; offset += 259) {
        responses.push(1, 0, 2, ...await signOrdinary(destination, batch.slice(offset, offset + 259)));
      }
      return new Response(frameBatch(Uint8Array.from(responses)), {
        headers: { 'content-type': 'application/private-token-generic-batch-response' },
      });
    }
    return new Response(await signOrdinary(destination, body));
  }
  const fetch = async (input, init) => {
    const url = new URL(input);
    const headers = new Headers(init.headers);
    trace.push(`${init.method ?? 'GET'} ${url.href}`);
    assert.equal(init.redirect, 'error');
    assert.equal(init.credentials, 'omit');
    if (url.pathname === directory) {
      assert.equal(headers.get('authorization'), null);
      assert.equal(headers.get('freebird-admission'), null);
      return Response.json({
        'issuer-request-uri': `${url.origin}${issue}`,
        'token-keys': url.origin === a ? sourceKeys : [{ 'token-type': outputType, 'token-key': b64(targetKey) }],
      });
    }
    if (url.href === `${b}${exchangePath}` && init.method === 'POST') {
      // A native exchange: a browser with Private Access Tokens answers the 401 on its own retry,
      // so the page sees either B's signed response or, without a browser token, the 401.
      const media = headers.get('content-type');
      posts.push({ url: 'native', auth: headers.get('authorization'),
        admission: headers.get('freebird-admission'), media, body: init.body });
      if (nativeUnanswered) return challenged(exchangeHeader);
      return signAtB(media, init.body);
    }
    if (url.href === `${b}${exchangePath}`) return challenged(exchangeHeader);
    if (credit && url.href === `${b}${creditPath}`) return challenged(targetHeader);
    if (url.pathname === issue) {
      const auth = headers.get('authorization');
      const admission = headers.get('freebird-admission');
      const media = headers.get('content-type');
      posts.push({ url: url.origin, auth, admission, media, body: init.body });
      if (url.origin === a) return new Response(await signOrdinary(source, init.body));
      assert.equal(url.origin, b);
      const token = tokenFromAuthorization(auth);
      assert.ok(await new pp.publicVerif.Origin(mode).verify(token, source.publicKey));
      assert.deepEqual(Buffer.from(token.serialize().slice(34, 66)), sha256(sourceBytes));
      if (status) {
        return new Response(`${auth} ${code}`, { status, headers: { 'retry-after': '22' } });
      }
      return signAtB(media, init.body);
    }
    if (url.href === target) {
      const auth = headers.get('authorization');
      if (!auth) return challenged(credit ? `${targetHeader}, cost=2` : targetHeader);
      if (credit) return new Response('protected', { headers: { 'PrivacyPass-Reverse': '"AQ=="' } });
      const token = tokenFromAuthorization(auth);
      assert.ok(await new pp.publicVerif.Origin(mode).verify(token, destination.publicKey));
      assert.deepEqual(Buffer.from(token.serialize().slice(34, 66)), sha256(targetBytes));
      return new Response('protected');
    }
    assert.fail('unexpected network request');
  };
  const exchange = { name: 'alpha', source: { issuer: a, admission: () => { trace.push('callback'); return code; } } };
  return { trace, posts, targetHeader, options: { issuer: b, fetch, exchange } };
}

const unusedWasm = () => {
  const names = [
    'requestContext', 'creditRequest', 'finalizeCredential', 'creditBalance', 'proveSpend',
    'pendingToBytes', 'pendingFromBytes', 'finalizeRefund', 'spendNullifier', 'creditKeyId',
  ];
  return Object.fromEntries(names.map(name => [name, () => assert.fail('unexpected WASM call')]));
};

test('admission options are exclusive, including the nested source, before a network request', { skip }, async () => {
  const exchange = { name: 'alpha', source: { issuer: a, admission: code } };
  const base = { issuer: b, count: 2, wasm: unusedWasm(), wallet: new sdk.CreditWallet() };
  for (const options of [{}, { exchange, admission: code }, { exchange, standing: {} },
    { admission: code, standing: {} }, { admission: code, standing: {}, exchange },
    { exchange: { ...exchange, source: { issuer: a } } },
    { exchange: { ...exchange, source: { issuer: a, admission: code, standing: {} } } },
    { exchange: { ...exchange, name: '../alpha' } },
    { exchange: { ...exchange, source: { issuer: `${a}/path`, admission: code } } },
  ]) {
    let fetches = 0;
    const opt = { ...base, ...options, fetch: async () => { fetches++; assert.fail('unexpected network request'); } };
    for (const call of [
      () => sdk.obtainToken(null, opt), () => sdk.obtainTokens(null, opt),
      () => sdk.fetchWithToken(target, opt), () => sdk.obtainCredential(opt), () => sdk.fetchWithCredits(target, opt),
    ]) await assert.rejects(call, TypeError);
    assert.equal(fetches, 0);
  }
});

test('a rejected destination challenge never triggers exchange', { skip }, async () => {
  const w = world({ targetIssuer: 'wrong.test' });
  await assert.rejects(sdk.obtainToken(w.targetHeader, w.options), { stage: 'challenge' });
  assert.deepEqual(w.trace, [`GET ${b}${directory}`]);
});

test('the exchange challenge pins type, both hosts with port, and a usable source key', { skip }, async () => {
  for (const invalid of [
    { sourceIssuer: 'issuer-a.test' }, { sourceOrigin: ['issuer-b.test'] }, { sourceOrigin: [bName, 'other.test'] },
    { sourceType: 1 }, { badHeader: 'PrivateToken challenge="***"' },
    { exchangeKey: destination.spki },
    { sourceKeys: [{ 'token-type': 2, 'token-key': b64(source.spki), 'not-before': 9_999_999_999 }] },
    { sourceKeys: [{ 'token-type': 55930, 'token-key': b64(source.spki) }] },
  ]) {
    const w = world(invalid);
    await assert.rejects(sdk.obtainToken(w.targetHeader, w.options), { stage: 'exchange', reason: 'protocol' });
    assert.deepEqual(w.posts, []);
    assert.ok(!w.trace.includes('callback'));
  }
});

test('fetchWithToken validates both directories and challenges before buying the source token', { skip }, async () => {
  const w = world();
  assert.equal((await sdk.fetchWithToken(target, w.options)).status, 200);
  assert.deepEqual(w.trace, [
    `GET ${target}`, `GET ${b}${directory}`, `GET ${b}${exchangePath}`, `GET ${a}${directory}`,
    'callback', `POST ${a}${issue}`, `POST ${b}${issue}`, `GET ${target}`,
  ]);
  const [sourcePost, targetPost] = w.posts;
  assert.equal(sourcePost.admission, code);
  assert.equal(sourcePost.auth, null);
  assert.equal(sourcePost.media, type2Media);
  assert.equal(targetPost.admission, null);
  assert.match(targetPost.auth, /^PrivateToken token="[A-Za-z0-9_-]+"$/);
  assert.equal(targetPost.media, type2Media);
});

test('a source standing token is sent only to A; batch issuance buys count tokens at B', { skip }, async () => {
  const w = world();
  const bytes = Buffer.alloc(354);
  bytes.writeUInt16BE(0xda7a);
  const standing = { token: b64(bytes), extensions: b64(scopeBytes('standing:pool')) };
  const exchange = { name: 'alpha', source: { issuer: a, standing } };
  const result = await sdk.obtainTokens(w.targetHeader, { ...w.options, exchange, count: 3 });
  assert.equal(result.length, 3);
  assert.equal(new Set(result).size, 3);
  const [sourcePost, targetPost] = w.posts;
  assert.equal(sourcePost.auth, sdk.authorizationHeader(standing));
  assert.equal(sourcePost.admission, null);
  assert.equal(targetPost.admission, null);
  assert.notEqual(targetPost.auth, sourcePost.auth);
  assert.equal(targetPost.media, batchMedia);
  assert.equal(batchPayload(targetPost.body).length, 3 * 259);
});

test('scoped exchange applies the scope from B and the requested hour expiry', { skip }, async () => {
  const params = { name: 'RSA-PSS', hash: 'SHA-384' };
  const fixture = new URL('../../../common/test-fixtures/privacy-pass/partially-blind-rsa-02-test-key.pk8', import.meta.url);
  const privateKey = await webcrypto.subtle.importKey('pkcs8', await readFile(fixture), params, true, ['sign']);
  const { n, e } = await webcrypto.subtle.exportKey('jwk', privateKey);
  const publicKey = await webcrypto.subtle.importKey('jwk', { kty: 'RSA', n, e }, params, true, ['verify']);
  const scoped = new pp.publicVerif.IssuerWithMetadata(pp.publicVerif.PartiallyBlindRSAMode.PSS, bName,
    privateKey, publicKey);
  const scope = 'ballot:42';
  const expires = (Math.floor(Date.now() / 3600_000) + 3) * 3600;
  let sentExtensions;
  const w = world({
    outputType: 55930, targetKey: await pp.publicVerif.getPublicKeyBytes(publicKey), scope: scopeBytes(scope),
    targetPost: async body => {
      const parsed = pp.publicVerif.ExtendedTokenRequest.deserialize(Uint8Array.from(body));
      sentExtensions = parsed.extensions.serialize();
      return new Response((await scoped.issue(parsed)).serialize());
    },
  });
  const token = await sdk.obtainToken(w.targetHeader, { ...w.options, exchange: { ...w.options.exchange, expires } });
  assert.equal(w.posts[1].admission, null);
  assert.deepEqual(authorizationExtensions(sentExtensions), { scope, expires });
  assert.equal(token.extensions, b64(sentExtensions));
  assert.equal(token.expires, expires);
});

test('a token taken from the store skips the exchange entirely', { skip }, async () => {
  const w = world();
  const store = new sdk.MemoryTokenStore();
  await sdk.obtainTokens(w.targetHeader, { ...w.options, count: 2, store });
  w.trace.length = 0;
  assert.equal((await sdk.fetchWithToken(target, { ...w.options, store })).status, 200);
  assert.deepEqual(w.trace, [`GET ${target}`, `GET ${target}`]);
  assert.equal(await store.count(), 1);
});

test('B refusals use stage exchange and never echo a source token or admission code', { skip }, async () => {
  for (const status of [400, 403, 429, 422]) {
    const w = world({ status });
    await assert.rejects(sdk.obtainToken(w.targetHeader, w.options), error => {
      assert.ok(error instanceof sdk.FreebirdError);
      assert.equal(error.status, status);
      assert.equal(error.stage, status === 422 ? 'issuance' : 'exchange');
      assert.equal(error.retryAfter, status === 429 ? 22 : undefined);
      assert.ok(!error.stack.includes(code));
      assert.ok(!error.stack.includes(/token="([^"]+)"/.exec(w.posts[1].auth)[1]));
      assert.equal(error.cause, undefined);
      return true;
    });
    assert.equal(w.trace.filter(step => step === 'callback').length, 1);
  }
  const w = world();
  w.options.exchange.source.admission = () => { throw new Error(code); };
  await assert.rejects(sdk.obtainToken(w.targetHeader, w.options), error =>
    error.stage === 'admission' && !error.stack.includes(code) && error.cause === undefined);
});

function creditWorld(finalizeCredential, extra = {}) {
  const host = Buffer.from(bName);
  const origin = Buffer.from(originName);
  const bytes = Buffer.concat([
    Buffer.from([0xe5, 0xad, 0, host.length]), host, Buffer.from([0, 0, origin.length]), origin,
    Buffer.from([32]), Buffer.alloc(32, 13),
  ]);
  const key = Uint8Array.of(27);
  const w = world({
    ...extra, outputType: 58797, targetKey: key, credit: { bytes },
    targetPost: body => {
      assert.deepEqual(body, Uint8Array.of(0xe5, 0xad, 5, 3));
      return new Response(Uint8Array.of(4), { headers: { 'content-type': 'application/private-credential-response' } });
    },
  });
  const wasm = Object.assign(unusedWasm(), {
    creditKeyId: () => new Uint8Array(32).fill(5),
    creditRequest: () => ({ state: 1, request: Uint8Array.of(3) }),
    finalizeCredential: finalizeCredential ?? (() => ({ credential: Uint8Array.of(6), balance: 10 })),
    proveSpend: () => ({ pending: 2, proof: Uint8Array.of(0x42) }),
    pendingToBytes: () => Uint8Array.of(7),
    pendingFromBytes: () => 2,
    finalizeRefund: () => ({ credential: Uint8Array.of(8), balance: 8 }),
  });
  return { ...w, options: { ...w.options, wasm, wallet: new sdk.CreditWallet() } };
}

test('obtainCredential and fetchWithCredits issue credits at B with only source Authorization', { skip }, async () => {
  for (const viaOrigin of [false, true]) {
    const w = creditWorld();
    if (viaOrigin) {
      const result = await sdk.fetchWithCredits(target, w.options);
      assert.equal(result.response.status, 200);
      assert.equal(result.refund, 'refunded');
      assert.equal(result.wallet.balance, 8);
    } else {
      assert.equal((await sdk.obtainCredential(w.options)).balance, 10);
    }
    assert.deepEqual(w.trace.slice(viaOrigin ? 2 : 0, viaOrigin ? -1 : undefined), [
      `GET ${b}${directory}`, `GET ${b}${creditPath}`, `GET ${b}${exchangePath}`, `GET ${a}${directory}`,
      'callback', `POST ${a}${issue}`, `POST ${b}${issue}`,
    ]);
    assert.equal(w.posts[0].admission, code);
    assert.equal(w.posts[1].media, creditMedia);
    assert.equal(w.posts[1].admission, null);
    assert.match(w.posts[1].auth, /^PrivateToken token="/);
  }
});

test('an exchange credential issuance never retries a spent admission after an epoch change', { skip }, async () => {
  const w = creditWorld(() => { throw new Error('credit context does not match the challenge'); });
  await assert.rejects(sdk.obtainCredential(w.options), { stage: 'issuance', reason: 'protocol' });
  assert.equal(w.trace.filter(step => step === 'callback').length, 1);
  assert.equal(w.posts.length, 2);
});

const native = { name: 'alpha', native: true };

test('a native exchange posts the issuance body to the exchange route without credentials', { skip }, async () => {
  const w = world();
  assert.equal((await sdk.fetchWithToken(target, { ...w.options, exchange: native })).status, 200);
  assert.deepEqual(w.trace, [`GET ${target}`, `GET ${b}${directory}`, `POST ${b}${exchangePath}`, `GET ${target}`]);
  assert.deepEqual(w.posts.map(({ url, auth, admission, media }) => ({ url, auth, admission, media })),
    [{ url: 'native', auth: null, admission: null, media: type2Media }]);

  const batch = world();
  const tokens = await sdk.obtainTokens(batch.targetHeader, { ...batch.options, exchange: native, count: 3 });
  assert.equal(new Set(tokens).size, 3);
  assert.equal(batch.posts[0].media, batchMedia);
  assert.equal(batchPayload(batch.posts[0].body).length, 3 * 259);
});

test('without a browser token, a native exchange fails at stage exchange with status 401', { skip }, async () => {
  const w = world({ nativeUnanswered: true });
  await assert.rejects(sdk.obtainToken(w.targetHeader, { ...w.options, exchange: native }),
    error => error instanceof sdk.FreebirdError && error.stage === 'exchange' && error.status === 401);
  const c = creditWorld(undefined, { nativeUnanswered: true });
  await assert.rejects(sdk.obtainCredential({ ...c.options, exchange: native }),
    error => error.stage === 'exchange' && error.status === 401);
});

test('a native credit exchange posts the credential request to the exchange route', { skip }, async () => {
  const w = creditWorld();
  assert.equal((await sdk.obtainCredential({ ...w.options, exchange: native })).balance, 10);
  assert.deepEqual(w.trace, [`GET ${b}${directory}`, `GET ${b}${creditPath}`, `POST ${b}${exchangePath}`]);
  assert.equal(w.posts[0].url, 'native');
  assert.equal(w.posts[0].media, creditMedia);
  assert.equal(w.posts[0].auth, null);
  assert.equal(w.posts[0].admission, null);
});

test('native and source are exclusive, and native must be true', { skip }, async () => {
  for (const exchange of [{ ...native, source: { issuer: a, admission: code } }, { name: 'alpha', native: 'yes' },
    { name: 'alpha', native: false }]) {
    const opt = { issuer: b, exchange, fetch: async () => assert.fail('unexpected network request') };
    await assert.rejects(sdk.obtainToken(null, opt), TypeError);
    await assert.rejects(sdk.fetchWithToken(target, opt), TypeError);
  }
});
