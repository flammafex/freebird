import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import { batchPayload, frameBatch, encodeBatchRequests, parseBatchResponse } from '../src/batch.mjs';

const fixture = JSON.parse(await readFile(new URL('../../../common/test-fixtures/privacy-pass/batched-tokens-10-a4.json', import.meta.url)));
for (const vector of fixture.vectors.filter(v => [2, 4].includes(v.vector))) {
  test(`draft -10 vector ${vector.vector} framing and responses`, () => {
    const request = Uint8Array.from(Buffer.from(vector.token_request, 'hex'));
    const payload = batchPayload(request);
    const requests = Array.from({ length: payload.length / 259 },
      (_, i) => payload.slice(i * 259, (i + 1) * 259));
    assert.deepEqual(encodeBatchRequests(requests), request);
    const response = Uint8Array.from(Buffer.from(vector.token_response, 'hex'));
    const parsed = parseBatchResponse(response, requests.length);
    const rebuilt = new Uint8Array(parsed.length * 259);
    parsed.forEach((sig, i) => {
      rebuilt.set([1, 0, 2], i * 259);
      rebuilt.set(sig, i * 259 + 3);
    });
    assert.deepEqual(frameBatch(rebuilt), response);
  });
}
test('absent entries and malformed framing', () => {
  assert.deepEqual(parseBatchResponse(Uint8Array.of(2, 0, 0), 2), [null, null]);
  for (const bytes of [[], [64], [128, 0], [192], [1], [0, 0], [1, 2], [1, 1]]) {
    assert.throws(() => parseBatchResponse(Uint8Array.from(bytes), 1));
  }
});
