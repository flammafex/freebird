// Anonymous-credit settlement tests. The Issuer is a recording fake `fetch`: the requests and responses
// follow the Issuer's settlement endpoint, and no network is used.
import assert from 'node:assert/strict';
import test from 'node:test';
import { FreebirdError, creditSpendFromHeaders, settleCredit } from '../src/index.mjs';
import { assertProof, newKey } from './proof.mjs';

const ISSUER = 'https://issuer.example';
const KEY = newKey();
const SPEND = 'ab'.repeat(32);
const REFUND = Buffer.from([1, 2, 3, 4]).toString('base64url').padEnd(8, '=');

function fakeFetch(...responses) {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    const next = responses.shift();
    if (next instanceof Error) throw next;
    return next;
  };
  return { fetch, calls };
}

const json = (status, body, headers = {}) => new Response(JSON.stringify(body), {
  status, headers: { 'content-type': 'application/json', ...headers },
});

test('settleCredit posts the spend and returns the quoted PrivacyPass-Reverse value', async () => {
  const { fetch, calls } = fakeFetch(json(200, { refund: REFUND }));
  const header = await settleCredit({ issuer: ISSUER, key: KEY, spend: SPEND, used: 3, fetch });
  assert.equal(header, `"${REFUND}"`);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, `${ISSUER}/freebird/app/credit/settle`);
  assert.equal(calls[0].init.method, 'POST');
  assertProof(calls[0].init.headers.Authorization, KEY,
    { path: '/freebird/app/credit/settle', body: calls[0].init.body });
  assert.deepEqual(JSON.parse(calls[0].init.body), { spend: SPEND, used: 3 });
});

test('settleCredit maps each refusal to a credit-stage error without its body', async () => {
  const cases = [
    [400, 'The settlement is malformed or uses more credits than the spend (HTTP 400).'],
    [401, 'The application key was rejected (HTTP 401).'],
    [404, 'The credit spend is unknown (HTTP 404).'],
    [409, 'The spend was already settled with a different amount (HTTP 409).'],
    [503, 'The settlement was refused (HTTP 503).'],
  ];
  for (const [status, message] of cases) {
    const { fetch } = fakeFetch(new Response('secret body', { status }));
    await assert.rejects(
      settleCredit({ issuer: ISSUER, key: KEY, spend: SPEND, used: 1, fetch }),
      error => error instanceof FreebirdError && error.stage === 'credit' && error.status === status
        && error.reason === 'http' && error.message === message && !error.message.includes('secret'),
      `status ${status}`,
    );
  }
  const { fetch } = fakeFetch(new Response(null, { status: 429, headers: { 'retry-after': '7' } }));
  await assert.rejects(
    settleCredit({ issuer: ISSUER, key: KEY, spend: SPEND, used: 1, fetch }),
    error => error.status === 429 && error.retryAfter === 7,
  );
});

test('settleCredit reports network failures and malformed responses as credit errors', async () => {
  const network = fakeFetch(new TypeError('socket closed'));
  await assert.rejects(
    settleCredit({ issuer: ISSUER, key: KEY, spend: SPEND, used: 1, fetch: network.fetch }),
    error => error.stage === 'credit' && error.reason === 'network',
  );
  for (const body of [{ refund: 'not base64!' }, { refund: REFUND.slice(0, -1) }, { other: 1 }]) {
    const { fetch } = fakeFetch(json(200, body));
    await assert.rejects(
      settleCredit({ issuer: ISSUER, key: KEY, spend: SPEND, used: 1, fetch }),
      error => error.stage === 'credit' && error.reason === 'protocol',
    );
  }
});

test('settleCredit validates its inputs before any request is sent', async () => {
  const { fetch, calls } = fakeFetch(json(200, { refund: REFUND }));
  const base = { issuer: ISSUER, key: KEY, spend: SPEND, used: 1, fetch };
  for (const bad of [
    { ...base, key: 'not-a-key' },
    { ...base, spend: 'AB'.repeat(32) },
    { ...base, spend: 'ab'.repeat(31) },
    { ...base, used: -1 },
    { ...base, used: 16_777_216 },
    { ...base, used: 1.5 },
    { ...base, issuer: 'http://issuer.example' },
  ]) {
    await assert.rejects(settleCredit(bad), TypeError);
  }
  assert.equal(calls.length, 0);
});

test('creditSpendFromHeaders reads the spend ID from Headers or a plain object', () => {
  assert.equal(creditSpendFromHeaders(new Headers({ 'Freebird-Credit-Spend': SPEND })), SPEND);
  assert.equal(creditSpendFromHeaders({ 'freebird-credit-spend': SPEND }), SPEND);
  assert.equal(creditSpendFromHeaders(new Headers()), null);
  assert.equal(creditSpendFromHeaders({ 'Freebird-Credit-Spend': 'xyz' }), null);
  assert.equal(creditSpendFromHeaders({ 'Freebird-Credit-Spend': 'AB'.repeat(32) }), null);
});
