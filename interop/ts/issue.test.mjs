import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import { genericBatched } from '@cloudflare/privacypass-ts';
import { encodeBatchRequests, batchPayload, parseBatchResponse } from '../../packages/freebird-client/src/batch.mjs';

test('privacypass-ts generic batching equals draft -10 type-2 vectors 2 and 4', async () => {
  const fixture = JSON.parse(await readFile(new URL('../../common/test-fixtures/privacy-pass/batched-tokens-10-a4.json', import.meta.url)));
  for (const v of fixture.vectors.filter(v => [2, 4].includes(v.vector))) {
    const request = Uint8Array.from(Buffer.from(v.token_request, 'hex'));
    const parsed = genericBatched.BatchedTokenRequest.deserialize(request);
    assert.deepEqual(parsed.serialize(), request);
    const payload = batchPayload(request);
    assert.deepEqual(encodeBatchRequests(Array.from({ length: payload.length / 259 },
      (_, i) => payload.slice(i * 259, (i + 1) * 259))), request);
    const response = Uint8Array.from(Buffer.from(v.token_response, 'hex'));
    const responses = genericBatched.GenericBatchTokenResponse.deserialize(response);
    assert.deepEqual(responses.serialize(), response);
    assert.equal(parseBatchResponse(response, parsed.tokenRequests.length).length, responses.tokenResponses.length);
  }
});
import { TokenChallenge, publicVerif } from '@cloudflare/privacypass-ts';
import { decode, loopbackBase, parseChallenge, usableKeys } from './issue.mjs';

test('library challenge and response byte roundtrips without an issuer', () => {
  const challenge = new TokenChallenge(2, 'issuer.test', new Uint8Array(32), ['origin.test']);
  const bytes = challenge.serialize();
  assert.deepEqual(TokenChallenge.deserialize(bytes).serialize(), bytes);
  // Copy into a standalone buffer so that the test reads only the bytes in the Node `Buffer` view.
  const slab = Buffer.concat([Buffer.alloc(13), Buffer.from(bytes), Buffer.alloc(17)]);
  const view = slab.subarray(13, 13 + bytes.length);
  assert.deepEqual(TokenChallenge.deserialize(Uint8Array.from(view)).serialize(), bytes);
  const response = new publicVerif.TokenResponse(new Uint8Array(256).fill(42));
  assert.deepEqual(publicVerif.TokenResponse.deserialize(response.serialize()).serialize(), response.serialize());
});

test('canonical padded base64url preserves original bytes', () => {
  assert.deepEqual(decode('_w=='), Buffer.from([255]));
  for (const bad of ['_w', '/w==', '_x==', 'a', '']) assert.throws(() => decode(bad));
  const parsed = parseChallenge('PrivateToken challenge="_w==", token-key="AA=="');
  assert.deepEqual(parsed.bytes, Buffer.from([255]));
});

test('only explicitly numeric loopback HTTP bases accepted', () => {
  for (const good of ['http://127.0.0.1:1234', 'http://[::1]:1234/', 'http://127.2.3.4']) loopbackBase(good);
  for (const bad of ['https://127.0.0.1', 'http://localhost', 'http://127.1', 'http://2130706433',
    'http://0x7f000001', 'http://127.0.0.1@evil.test', 'http://127.0.0.1/path',
    'http://128.0.0.1', 'http://127.999.0.1', 'http://127.0.0.1?x']) {
    assert.throws(() => loopbackBase(bad));
  }
});

test('directory keys: one current key, or a scheduled key with not-before followed by the current key', () => {
  const scheduled = { 'token-type': 2, 'token-key': 'AAECAw==', 'not-before': 2000 };
  const current = { 'token-type': 2, 'token-key': 'BAUG' };
  assert.deepEqual(usableKeys([current], 1000), [Buffer.from([4, 5, 6])]);
  assert.deepEqual(usableKeys([scheduled, current], 1000), [Buffer.from([4, 5, 6])]);
  assert.deepEqual(usableKeys([{ ...scheduled, 'not-before': 1000 }, current], 1000),
    [Buffer.from([0, 1, 2, 3]), Buffer.from([4, 5, 6])]);
  assert.throws(() => usableKeys([scheduled], 1000));
  assert.throws(() => usableKeys([], 1000));
  assert.throws(() => usableKeys([current, current, current], 1000));
  assert.throws(() => usableKeys([{ ...current, 'token-type': 1 }], 1000));
  // Type 0xDA7A keys are skipped for type 2 and selected on request.
  const metadata = { ...current, 'token-type': 55930, 'token-key': 'BwgJ' };
  assert.deepEqual(usableKeys([scheduled, current, metadata], 1000), [Buffer.from([4, 5, 6])]);
  assert.deepEqual(usableKeys([current, metadata], 1000, 55930), [Buffer.from([7, 8, 9])]);
  assert.throws(() => usableKeys([metadata], 1000));
  for (const notBefore of ['1000', -1, 1.5, null]) {
    assert.throws(() => usableKeys([{ ...scheduled, 'not-before': notBefore }, current], 1000));
  }
});
