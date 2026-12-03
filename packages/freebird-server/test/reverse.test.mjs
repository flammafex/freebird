// A mock `fetch` checks `reverseIssue` and `reverseFromHeaders` without a network connection.
import assert from 'node:assert/strict';
import test from 'node:test';
import { FreebirdError, reverseFromHeaders, reverseIssue } from '../src/index.mjs';
import { assertProof, newKey } from './proof.mjs';

const ISSUER = 'https://issuer.example:8443';
const KEY = newKey();
const AUTHORIZATION = `PrivateToken token="${Buffer.alloc(354, 1).toString('base64url')}"`;
const REQUEST = `"${Buffer.alloc(259, 2).toString('base64url')}"`;
// The Issuer returns padded base64url.
const RESPONSE = Buffer.alloc(256, 3).toString('base64').replaceAll('+', '-').replaceAll('/', '_');

test('reverseFromHeaders reads the forwarded token and reverse request', () => {
  const headers = new Headers({ 'Freebird-Redeemed': AUTHORIZATION, 'PrivacyPass-Reverse': REQUEST });
  assert.deepEqual(reverseFromHeaders(headers), { authorization: AUTHORIZATION, request: REQUEST });
  // Node's `IncomingMessage.headers` uses lower-case names.
  assert.deepEqual(reverseFromHeaders({ 'freebird-redeemed': AUTHORIZATION, 'privacypass-reverse': REQUEST }),
    { authorization: AUTHORIZATION, request: REQUEST });
  assert.equal(reverseFromHeaders(new Headers({ 'PrivacyPass-Reverse': REQUEST })), null);
  assert.equal(reverseFromHeaders({ 'freebird-redeemed': AUTHORIZATION }), null);
  assert.equal(reverseFromHeaders(undefined), null);
});

test('reverseIssue posts the token and request and returns the header value', async () => {
  const fetch = async (url, init) => {
    assert.equal(url.href, `${ISSUER}/freebird/app/reverse`);
    assert.equal(init.method, 'POST');
    assertProof(init.headers.Authorization, KEY, { path: '/freebird/app/reverse', body: init.body });
    assert.equal(init.redirect, 'error');
    assert.deepEqual(JSON.parse(init.body), { authorization: AUTHORIZATION, request: REQUEST });
    return Response.json({ response: RESPONSE });
  };
  assert.equal(await reverseIssue({ issuer: ISSUER, key: KEY, authorization: AUTHORIZATION, request: REQUEST, fetch }),
    `"${RESPONSE}"`);
});

test('reverseIssue maps refusals and rejects malformed input and responses', async () => {
  const options = { issuer: ISSUER, key: KEY, authorization: AUTHORIZATION, request: REQUEST };
  for (const status of [400, 401, 403, 409, 429, 503]) {
    await assert.rejects(reverseIssue({ ...options, fetch: async () => new Response(null, { status }) }),
      error => error instanceof FreebirdError && error.stage === 'reverse' && error.status === status);
  }
  for (const body of [{}, { response: 'not base64!' }, { response: 'AA' }, { response: 3 }]) {
    await assert.rejects(reverseIssue({ ...options, fetch: async () => Response.json(body) }),
      error => error.reason === 'protocol');
  }
  for (const bad of [{ key: 'fba_short' }, { authorization: 'Bearer x' }, { request: '"a b"' },
    { issuer: 'http://issuer.example' }]) {
    await assert.rejects(reverseIssue({ ...options, ...bad, fetch: async () => Response.json({}) }), TypeError);
  }
});
