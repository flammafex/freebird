// Recording fetch tests plus one loopback HTTP round trip with Node's default fetch.
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { setTimeout } from 'node:timers/promises';
import test from 'node:test';
import { FreebirdError, fetchChallenge, redeemToken } from '../src/index.mjs';

const ORIGIN = 'http://127.0.0.1:8443';
const PATH = '/private-token/protected';
const SCOPE = 'private-ballot:42';
const TOKEN = 'a-private-test-token';
const AUTHORIZATION = `pRiVaTeToKeN  token="${TOKEN}",  extensions="AAAA"`;
const CHALLENGE = 'pRiVaTeToKeN challenge="AAAA", token-key="BBBB", max-age=300';
const requests = [['challenge', fetchChallenge], ['redemption', redeemToken]];

function recorder(reply) {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    return typeof reply === 'function' ? reply(url, init) : reply;
  };
  return { calls, fetch };
}

function requestOnce(calls, origin, headers) {
  assert.equal(calls.length, 1);
  const { url, init } = calls[0];
  assert.equal(url, origin + PATH);
  assert.equal(init.method, 'GET');
  assert.equal(init.body, undefined);
  assert.deepEqual(init.headers, { Accept: '*/*', ...headers });
  assert.equal(init.redirect, 'error');
  assert.ok(init.signal instanceof AbortSignal);
}

function noSecrets(error) {
  for (const value of Object.values(Object.getOwnPropertyDescriptors(error)).map(d => d.value)) {
    for (const secret of [TOKEN, AUTHORIZATION, SCOPE]) {
      assert.equal(String(value).includes(secret), false);
    }
  }
  assert.equal(error.cause, undefined);
  return true;
}

function failure(stage, reason, status, retryAfter) {
  return error => {
    assert.ok(error instanceof FreebirdError);
    assert.equal(error.stage, stage);
    assert.equal(error.reason, reason);
    assert.equal(error.status, status);
    assert.equal(error.retryAfter, retryAfter);
    return noSecrets(error);
  };
}

test('fetchChallenge gets the exact PrivateToken header without sending authorization', async () => {
  for (const [origin, scope] of [[ORIGIN, SCOPE], ['http://127.255.10.5', undefined],
    ['http://[::1]:8443', undefined]]) {
    const response = new Response('unused', { status: 401, headers: { 'WWW-Authenticate': CHALLENGE } });
    const { calls, fetch } = recorder(response);
    assert.equal(await fetchChallenge({ origin: `${origin}/`, scope, authorization: AUTHORIZATION, fetch }),
      CHALLENGE);
    requestOnce(calls, origin, scope === undefined ? {} : { 'Freebird-Scope': scope });
    assert.ok(response.bodyUsed);
  }
});

test('redeemToken forwards authorization unchanged and distinguishes spent from refused', async () => {
  for (const [status, scope] of [[200, SCOPE], [401, undefined]]) {
    const response = new Response('unused', { status });
    const { calls, fetch } = recorder(response);
    assert.equal(await redeemToken({ origin: ORIGIN, authorization: AUTHORIZATION, scope, fetch }), status === 200);
    requestOnce(calls, ORIGIN, {
      Authorization: AUTHORIZATION, ...(scope === undefined ? {} : { 'Freebird-Scope': scope }),
    });
    assert.ok(response.bodyUsed);
  }
});

test('fetchChallenge rejects a 200 or an unusable 401 challenge as a protocol error', async () => {
  for (const [status, value] of [[200, CHALLENGE], [401, null], [401, 'Bearer abc'],
    [401, 'PrivateToken'], [401, `PrivateToken ${SCOPE}\r\n${AUTHORIZATION}`]]) {
    const response = new Response('unused', { status });
    // Native Headers rejects CR/LF; simulate a fetch implementation that passes them through.
    const { calls, fetch } = recorder({ status, body: response.body, headers: { get: () => value } });
    await assert.rejects(fetchChallenge({ origin: ORIGIN, scope: SCOPE, fetch }), failure('challenge', 'protocol', status));
    assert.equal(calls.length, 1);
    assert.ok(response.bodyUsed);
  }
});

test('HTTP failures keep status and only 429/503 carry a valid Retry-After', async () => {
  for (const [stage, request] of requests) {
    for (const [status, header, retryAfter] of [
      [400, '30', undefined], [429, '30', 30], [503, '45', 45], [503, SCOPE, undefined],
      [503, 'Thu, 01 Jan 1970 00:00:00 GMT', 0], [403, '30', undefined],
    ]) {
      const response = new Response(`${SCOPE} ${AUTHORIZATION}`, { status, headers: { 'Retry-After': header } });
      const { calls, fetch } = recorder(response);
      await assert.rejects(request({ origin: ORIGIN, scope: SCOPE, authorization: AUTHORIZATION, fetch }),
        failure(stage, 'http', status, retryAfter));
      assert.equal(calls.length, 1);
      assert.ok(response.bodyUsed);
    }
  }
});

test('network failures and timeouts are typed, secret-free and never retried', async () => {
  for (const [stage, request] of requests) {
    const network = recorder(async () => { throw new TypeError(`${SCOPE} ${AUTHORIZATION}`); });
    const options = { origin: ORIGIN, scope: SCOPE, authorization: AUTHORIZATION };
    await assert.rejects(request({ ...options, fetch: network.fetch }), failure(stage, 'network'));
    assert.equal(network.calls.length, 1);

    const timeout = recorder(async (url, { signal }) => setTimeout(10_000, undefined, { signal }));
    await assert.rejects(request({ ...options, fetch: timeout.fetch, timeout: 10 }), failure(stage, 'timeout'));
    assert.equal(timeout.calls.length, 1);
    assert.ok(timeout.calls[0].init.signal.aborted);
  }
});

test('both requests validate origin, scope, fetch and timeout before calling fetch', async () => {
  for (const [, request] of requests) {
    const { calls, fetch } = recorder(new Response(null, { status: 200 }));
    const options = { origin: ORIGIN, scope: SCOPE, authorization: AUTHORIZATION, fetch };
    for (const origin of [
      'https://127.0.0.1', 'http://localhost', 'http://10.0.0.1', 'http://127.1', 'http://2130706433',
      'http://0x7f.0.0.1', 'http://127.0.0.01', 'http://127.0.256.1', 'http://[::2]', 'http://[::0001]',
      'http://127.0.0.1:65536', `${ORIGIN}/path`, `${ORIGIN}/.`, `${ORIGIN}/?query`, `${ORIGIN}?`,
      `${ORIGIN}/#fragment`, `${ORIGIN}#`, 'http://user:pass@127.0.0.1', 'http://@127.0.0.1',
      `${ORIGIN}\n`, ` ${ORIGIN}`, new URL(ORIGIN), undefined, 42,
    ]) {
      await assert.rejects(request({ ...options, origin }), TypeError);
    }
    for (const scope of ['', ' ', 'has space', `${SCOPE}\n`, `${SCOPE}\r`, '\t', 'é', '\x7f', 'x'.repeat(129), null, 42]) {
      await assert.rejects(request({ ...options, scope }), error => error instanceof TypeError && noSecrets(error));
    }
    for (const timeout of [null, '10', 0, -1, 1.5, NaN, Infinity, 2_147_483_648]) {
      await assert.rejects(request({ ...options, timeout }), TypeError);
    }
    await assert.rejects(request({ ...options, fetch: null }), TypeError);
    assert.equal(calls.length, 0);
  }
});

test('redeemToken rejects unsafe authorization locally without leaking its contents', async () => {
  const { calls, fetch } = recorder(new Response(null, { status: 200 }));
  for (const authorization of [
    undefined, null, 42, `Bearer ${TOKEN}`, 'PrivateToken', `${AUTHORIZATION}\r`, `${AUTHORIZATION}\n`,
    `PrivateToken\t${TOKEN}`, `${AUTHORIZATION}\x00`, `${AUTHORIZATION}\x7f`, `${AUTHORIZATION}é`,
    AUTHORIZATION.padEnd(8193, 'x'),
  ]) {
    await assert.rejects(redeemToken({ origin: ORIGIN, scope: SCOPE, authorization, fetch }),
      error => error instanceof TypeError && noSecrets(error));
  }
  assert.equal(calls.length, 0);
});

test('default fetch retrieves a challenge and redeems only once over numeric loopback', async () => {
  const seen = [];
  let spent = false;
  const server = createServer((request, response) => {
    const auth = request.headers.authorization;
    seen.push([request.method, request.url, request.headers['freebird-scope'], auth]);
    if (auth === AUTHORIZATION && !spent) {
      spent = true;
      response.writeHead(200);
    } else {
      response.writeHead(401, { 'WWW-Authenticate': CHALLENGE });
    }
    response.end();
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    const origin = `http://127.0.0.1:${server.address().port}`;
    assert.equal(await fetchChallenge({ origin }), CHALLENGE);
    assert.equal(await redeemToken({ origin, scope: SCOPE, authorization: AUTHORIZATION }), true);
    assert.equal(await redeemToken({ origin, scope: SCOPE, authorization: AUTHORIZATION }), false);
    assert.deepEqual(seen, [
      ['GET', PATH, undefined, undefined], ['GET', PATH, SCOPE, AUTHORIZATION], ['GET', PATH, SCOPE, AUTHORIZATION],
    ]);
  } finally {
    await new Promise(done => server.close(done));
  }
});
