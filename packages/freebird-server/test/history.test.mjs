import assert from 'node:assert/strict';
import test from 'node:test';
import { generateKeyPairSync, createHash, sign, constants } from 'node:crypto';
import { fetchKeyHistory, verifyKeyHistory, verifyTokenOffline } from '../src/index.mjs';
import { historyChain } from '../src/history.mjs';
import { verifyPartiallyBlind } from '../src/history.mjs';
import { readFile } from 'node:fs/promises';
import { createPublicKey } from 'node:crypto';
import { createPrivateKey, hkdfSync } from 'node:crypto';

test('expiring metadata tokens bind both extensions and enforce expiry', async () => {
  const load = async name => JSON.parse(await readFile(new URL(`../../../common/test-fixtures/privacy-pass/${name}`, import.meta.url)));
  const { vectors: [v] } = await load('partially-blind-rsa-02-b.json');
  const { exchange: x } = await load('public-metadata-03-privacypass-ts.json');
  const info = Buffer.from('001e000100100000000000000e100000000000015180fb010006706f6f6c3a37', 'hex');
  const expanded = Buffer.from(hkdfSync('sha384', Buffer.concat([Buffer.from('key'), info, Buffer.of(0)]),
    Buffer.from(v.n, 'hex'), Buffer.from('PBRSA'), 144));
  expanded[0] &= 63;
  expanded[127] |= 1;
  const exponent = BigInt(`0x${expanded.subarray(0, 128).toString('hex')}`);
  const p = BigInt(`0x${v.p}`);
  const q = BigInt(`0x${v.q}`);
  const inverse = (a, m) => {
    let [r, next, s, t] = [m, a % m, 0n, 1n];
    while (next) {
      const quotient = r / next;
      [r, next, s, t] = [next, r - quotient * next, t, s - quotient * t];
    }
    return (s % m + m) % m;
  };
  const d = inverse(exponent, (p - 1n) * (q - 1n));
  const b64 = value => {
    let hex = value.toString(16);
    if (hex.length % 2) hex = `0${hex}`;
    return Buffer.from(hex, 'hex').toString('base64url');
  };
  const privateKey = createPrivateKey({ format: 'jwk', key: {
    kty: 'RSA', n: b64(p * q), e: b64(exponent), d: b64(d), p: b64(p), q: b64(q),
    dp: b64(d % (p - 1n)), dq: b64(d % (q - 1n)), qi: b64(inverse(q, p)),
  } });
  const spki = Buffer.from(x.token_key, 'hex');
  const input = Buffer.alloc(98);
  input.writeUInt16BE(55930);
  createHash('sha256').update(spki).digest().copy(input, 66);
  const length = Buffer.alloc(4);
  length.writeUInt32BE(info.length);
  const sig = sign('sha384', Buffer.concat([Buffer.from('msg'), length, info, input]),
    { key: privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 48 });
  const token = Buffer.concat([input, sig]);
  const chain = historyChain('issuer.test', [{ spki, notBefore: 0, tokenType: 55930 }])[0];
  const history = verifyKeyHistory({
    format: 'freebird-key-history-v1', 'issuer-name': 'issuer.test', head: chain,
    keys: [{ 'token-type': 55930, 'token-key': padded(spki), 'not-before': 0, chain }],
  }, { issuerName: 'issuer.test' });
  assert.equal(verifyTokenOffline(token, history, { extensions: info, at: 86399 }).expires, 86400);
  const retired = { ...history, keys: history.keys.map(key => ({ ...key, issuanceEnd: 3600 })) };
  assert.equal(verifyTokenOffline(token, retired, { extensions: info, at: 86399 }).expires, 86400);
  for (const at of [86400, 90000]) {
    assert.throws(() => verifyTokenOffline(token, history, { extensions: info, at }));
  }
  const changed = Buffer.from(info);
  changed[21] ^= 1;
  assert.throws(() => verifyTokenOffline(token, history, { extensions: changed }));
});

test('mixed chain vector shared with Rust', () => {
  assert.deepEqual(historyChain('issuer.test', [
    { spki: Buffer.from('a'), notBefore: 0, tokenType: 2 },
    { spki: Buffer.from('b'), notBefore: 3600, tokenType: 55930 },
  ]), [
    'ac8aa195d27e89b43cc352a6c0717d6a8e038dcf602d7e047bb90c4900127609',
    'f2d20633b0760ca2331ae57c73d79a3ee20e238cfb8cca221b0bec5e9e70b3eb',
  ]);
});

test('CFRG partially blind signature vectors and recorded metadata token', async () => {
  const load = async name => JSON.parse(await readFile(new URL(`../../../common/test-fixtures/privacy-pass/${name}`, import.meta.url)));
  const unhex = value => Buffer.from(value, 'hex');
  const fixture = await load('partially-blind-rsa-02-b.json');
  for (const v of fixture.vectors) {
    const publicKey = createPublicKey({ format: 'jwk', key: {
      kty: 'RSA', n: unhex(v.n).toString('base64url'), e: unhex(v.e).toString('base64url'),
    } });
    assert.ok(verifyPartiallyBlind(publicKey, unhex(v.msg), unhex(v.info), unhex(v.sig)));
    assert.equal(verifyPartiallyBlind(publicKey, unhex(v.msg), Buffer.from('wrong'), unhex(v.sig)), false);
  }
  const { exchange: v } = await load('public-metadata-03-privacypass-ts.json');
  const spki = unhex(v.token_key);
  const entries = [{ spki, tokenType: 2, notBefore: 0 }, { spki, tokenType: 55930, notBefore: 0 }];
  const chains = historyChain('issuer.example', entries);
  const doc = {
    format: 'freebird-key-history-v1', 'issuer-name': 'issuer.example', head: chains.at(-1),
    keys: entries.map((entry, i) => ({
      'token-type': entry.tokenType, 'not-before': entry.notBefore, 'token-key': padded(spki), chain: chains[i],
    })),
  };
  const history = verifyKeyHistory(doc, { issuerName: 'issuer.example' });
  assert.equal(verifyTokenOffline(unhex(v.token), history, { extensions: unhex(v.extensions), at: 0 }).issuanceEnd, null);
  assert.throws(() => verifyTokenOffline(unhex(v.token), history));
  const wrong = unhex(v.extensions);
  wrong[wrong.length - 1] ^= 1;
  assert.throws(() => verifyTokenOffline(unhex(v.token), history, { extensions: wrong }));
});

const issuerName = 'issuer.test';
const pair = () => generateKeyPairSync('rsa-pss', {
  modulusLength: 2048, hashAlgorithm: 'sha384', mgf1HashAlgorithm: 'sha384', saltLength: 48,
});
const first = pair();
const second = pair();
const spkis = [first, second].map(({ publicKey }) => publicKey.export({ format: 'der', type: 'spki' }));
const padded = bytes => Buffer.from(bytes).toString('base64').replaceAll('+', '-').replaceAll('/', '_');
function document() {
  const chains = historyChain(issuerName, spkis.map((spki, i) => ({ spki, notBefore: i * 3600 })));
  return {
    format: 'freebird-key-history-v1', 'issuer-name': issuerName,
    keys: spkis.map((spki, i) => ({
      'token-type': 2, 'token-key': padded(spki), 'not-before': i * 3600, chain: chains[i],
    })),
    head: chains.at(-1),
  };
}
function token() {
  const input = Buffer.alloc(98);
  input.writeUInt16BE(2);
  createHash('sha256').update(spkis[0]).digest().copy(input, 66);
  return Buffer.concat([input, sign('sha384', input, {
    key: first.privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 48,
  })]);
}

test('published chain vector', () => {
  assert.deepEqual(historyChain(issuerName, [
    { spki: Buffer.from('a'), notBefore: 0 }, { spki: Buffer.from('b'), notBefore: 3600 },
  ]), [
    'ac8aa195d27e89b43cc352a6c0717d6a8e038dcf602d7e047bb90c4900127609',
    'b024e9cd7c41213242228f1c7bc8bcf61696a65cc135ae63ba4520f084e0142d',
  ]);
});

test('history and offline signatures, prefix continuity and redemption window', () => {
  const doc = document();
  const history = verifyKeyHistory(doc, { issuerName, previousHead: doc.keys[0].chain });
  const bytes = token();
  for (const at of [0, 3600, 3899.9]) {
    assert.equal(verifyTokenOffline(bytes, history, { at }).issuanceEnd, 3600);
  }
  assert.equal(verifyTokenOffline(padded(bytes), history).keyId, history.keys[0].keyId);
  for (const at of [-1, 3900, NaN]) {
    assert.throws(() => verifyTokenOffline(bytes, history, { at }));
  }
  const unknown = Buffer.from(bytes);
  unknown[66] ^= 1;
  assert.throws(() => verifyTokenOffline(unknown, history));
  const badSignature = Buffer.from(bytes);
  badSignature[353] ^= 1;
  assert.throws(() => verifyTokenOffline(badSignature, history));
  assert.throws(() => verifyKeyHistory(doc, { issuerName: 'wrong' }));
  assert.throws(() => verifyKeyHistory(doc, { issuerName, previousHead: '0'.repeat(64) }));
  for (const mutate of [
    d => { d.keys[0].chain = '0'.repeat(64); },
    d => { d.keys[1]['not-before'] = 0; },
    d => { d.keys[1]['not-before'] = 3601; },
    d => { d.head = null; },
    d => { d.keys[0]['token-key'] = 'YQ=='; },
  ]) {
    const modified = document();
    mutate(modified);
    assert.throws(() => verifyKeyHistory(modified, { issuerName }));
  }
});

test('fetch history enforces transport, status, media type and streaming size cap', async () => {
  const doc = document();
  const fetch = async (url, options) => {
    assert.equal(url.href, 'https://issuer.test/freebird/key-history');
    assert.equal(options.redirect, 'error');
    return Response.json(doc);
  };
  assert.deepEqual(await fetchKeyHistory({ issuer: 'https://issuer.test', fetch }), doc);
  await assert.rejects(fetchKeyHistory({ issuer: 'http://issuer.test', fetch }));
  for (const response of [
    new Response('{}', { status: 403 }),
    new Response('{}'),
    new Response(' '.repeat(1024 * 1024 + 1), { headers: { 'content-type': 'application/json' } }),
  ]) {
    await assert.rejects(fetchKeyHistory({ issuer: 'https://issuer.test', fetch: async () => response }));
  }
});
