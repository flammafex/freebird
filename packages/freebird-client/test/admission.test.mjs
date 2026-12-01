// A mock `fetch` lets these tests check proof-of-work admission and transport rules without
// a live Issuer or the Privacy Pass library.
import assert from 'node:assert/strict';
import test from 'node:test';
import { randomBytes } from 'node:crypto';
import { admissionFromPow, admissionFromPuzzle } from '../src/admission.mjs';
import { FreebirdError } from '../src/errors.mjs';
import { configure, send } from '../src/transport.mjs';

const ISSUER = 'https://issuer.example:8443';
const code = randomBytes(32).toString('base64url');
assert.equal(code.length, 43);

function recorder(reply) {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    return typeof reply === 'function' ? reply(url, init) : reply;
  };
  return { calls, fetch };
}

test('admissionFromPow: posts the payload once with safe fetch options and returns the code', async () => {
  const { calls, fetch } = recorder(Response.json({ admission: code }));
  assert.equal(await admissionFromPow(ISSUER, 'solved-payload', { fetch }), code);
  assert.equal(calls.length, 1);
  const { url, init } = calls[0];
  assert.equal(url, `${ISSUER}/freebird/pow/admission`);
  assert.equal(init.method, 'POST');
  assert.equal(init.body, JSON.stringify({ payload: 'solved-payload' }));
  assert.equal(init.headers['Content-Type'], 'application/json');
  assert.equal(init.credentials, 'omit');
  assert.equal(init.cache, 'no-store');
  assert.equal(init.redirect, 'error');
  assert.equal(init.referrerPolicy, 'no-referrer');
  assert.ok(init.signal instanceof AbortSignal);
});

test('admissionFromPow: refusal statuses are typed and never echo the response body', async () => {
  const leaked = `secret-${code}`;
  for (const [status, headers] of [
    [403, {}], [422, {}], [429, { 'Retry-After': '42' }], [503, { 'Retry-After': '42' }],
  ]) {
    const { fetch } = recorder(new Response(leaked, { status, headers }));
    await assert.rejects(admissionFromPow(ISSUER, 'p', { fetch }), error => {
      assert.ok(error instanceof FreebirdError);
      assert.equal(error.stage, 'admission');
      assert.equal(error.status, status);
      assert.equal(error.reason, 'http');
      assert.equal(error.message.includes(code), false);
      assert.equal(error.message.includes('secret'), false);
      assert.equal(error.retryAfter, status === 429 || status === 503 ? 42 : undefined);
      return true;
    });
  }
});

test('admissionFromPow: malformed success bodies are protocol errors and echo nothing', async () => {
  for (const body of ['not json', '{}', JSON.stringify({ admission: 'short' }),
    JSON.stringify({ admission: `${code.slice(0, 42)}B` }), 'x'.repeat(2000)]) {
    const { fetch } = recorder(new Response(body, { status: 200 }));
    await assert.rejects(admissionFromPow(ISSUER, 'p', { fetch }), error => {
      assert.ok(error instanceof FreebirdError);
      assert.equal(error.reason, 'protocol');
      assert.equal(error.message.includes(body.slice(0, 20)), false);
      return true;
    });
  }
});

test('admissionFromPow: network failure and timeout are typed without upstream text', async () => {
  const network = recorder(async () => { throw new TypeError('connect ECONNREFUSED 10.0.0.1 secret'); });
  await assert.rejects(admissionFromPow(ISSUER, 'p', { fetch: network.fetch }), error => {
    assert.equal(error.reason, 'network');
    assert.equal(error.message.includes('secret'), false);
    return true;
  });
  const slow = (url, init) => new Promise((_, reject) => {
    init.signal.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
  });
  await assert.rejects(admissionFromPow(ISSUER, 'p', { fetch: slow, timeout: 20 }), error => {
    assert.equal(error.reason, 'timeout');
    assert.equal(error.stage, 'admission');
    return true;
  });
});

test('admissionFromPow: rejects a missing payload before any request', async () => {
  const { calls, fetch } = recorder(Response.json({ admission: code }));
  for (const payload of ['', undefined, 7]) {
    await assert.rejects(admissionFromPow(ISSUER, payload, { fetch }), TypeError);
  }
  assert.equal(calls.length, 0);
});

test('configuration: refuses non-HTTPS issuers, bad timeouts and missing fetch before any request', async () => {
  const { calls, fetch } = recorder(Response.json({ admission: code }));
  for (const options of [
    { issuer: 'http://issuer.example:8443', fetch },
    { issuer: 'https://issuer.example/path', fetch },
    { issuer: ISSUER, fetch, timeout: 0 },
    { issuer: ISSUER, fetch, timeout: 1.5 },
    { issuer: ISSUER, fetch, timeout: 999_999 },
    { issuer: ISSUER, fetch, onStage: 'nope' },
    { issuer: ISSUER, fetch: 'nope' },
  ]) {
    await assert.rejects(admissionFromPow(options.issuer, 'p', options), TypeError);
  }
  assert.equal(calls.length, 0);
});

test('configuration: plain HTTP is accepted only for 127.0.0.1 with allowInsecureLoopback', () => {
  assert.equal(configure({ issuer: 'http://127.0.0.1:8081', allowInsecureLoopback: true }).origin,
    'http://127.0.0.1:8081');
  assert.throws(() => configure({ issuer: 'http://127.0.0.1:8081' }), TypeError);
  assert.throws(() => configure({ issuer: 'http://localhost:8081', allowInsecureLoopback: true }), TypeError);
});

test('send: a caller abort surfaces as aborted, not as a timeout', async () => {
  const controller = new AbortController();
  const fetch = (url, init) => new Promise((_, reject) => {
    init.signal.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
    controller.abort();
  });
  const config = configure({ issuer: ISSUER, fetch });
  await assert.rejects(send('access', new URL(`${ISSUER}/x`), { signal: controller.signal }, config),
    error => error.reason === 'aborted');
});

// A solved payload with the given puzzle `data`, encoded as the Issuer's standard base64 JSON.
const solvedPayload = data => Buffer.from(JSON.stringify({
  challenge: { parameters: data === undefined ? {} : { data } },
  solution: {},
})).toString('base64');
const scoped = scope => solvedPayload({ scope });

test('admissionFromPow with a scope: returns the scoped code, its scope, and its expiry when it has one', async () => {
  const { calls, fetch } = recorder(Response.json({ admission: code, scope: 'ballot:42', expires: 7200 }));
  const payload = scoped('ballot:42');
  assert.deepEqual(await admissionFromPow(ISSUER, payload, { fetch, scope: 'ballot:42' }),
    { admission: code, scope: 'ballot:42', expires: 7200 });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].init.body, JSON.stringify({ payload }));
});

test('admissionFromPow with a scope: a code without an expiry has no expires member', async () => {
  const { fetch } = recorder(Response.json({ admission: code, scope: 'ballot:42' }));
  const result = await admissionFromPow(ISSUER, scoped('ballot:42'), { fetch, scope: 'ballot:42' });
  assert.deepEqual(result, { admission: code, scope: 'ballot:42' });
  assert.equal('expires' in result, false);
});

test('admissionFromPow with a scope: a reply for another scope or a malformed expiry is a protocol error', async () => {
  for (const body of [
    { admission: code },
    { admission: code, scope: 'ballot:43' },
    { admission: code, scope: 'ballot:42', expires: 3601 },
    { admission: code, scope: 'ballot:42', expires: 0 },
    { admission: code, scope: 'ballot:42', expires: '7200' },
  ]) {
    const { fetch } = recorder(Response.json(body));
    await assert.rejects(admissionFromPow(ISSUER, scoped('ballot:42'), { fetch, scope: 'ballot:42' }), error => {
      assert.ok(error instanceof FreebirdError);
      assert.equal(error.reason, 'protocol');
      assert.equal(error.message.includes(code), false);
      return true;
    });
  }
});

test('admissionFromPow with a scope: a payload solved for another scope is refused before any request', async () => {
  const { calls, fetch } = recorder(Response.json({ admission: code, scope: 'ballot:42' }));
  for (const payload of [
    scoped('ballot:43'),
    solvedPayload(undefined),
    solvedPayload({ scope: 'ballot:42', extra: 1 }),
    solvedPayload({ scope: 42 }),
    'not base64 json!',
    Buffer.from('null').toString('base64'),
  ]) {
    await assert.rejects(admissionFromPow(ISSUER, payload, { fetch, scope: 'ballot:42' }), TypeError);
  }
  assert.equal(calls.length, 0);
});

test('admissionFromPow with a scope: a malformed scope option is refused before any request', async () => {
  const { calls, fetch } = recorder(Response.json({ admission: code, scope: 'ballot:42' }));
  for (const scope of ['', 'bad scope', 'ü', 'x'.repeat(129), 42]) {
    await assert.rejects(admissionFromPow(ISSUER, scoped(scope), { fetch, scope }), TypeError);
  }
  assert.equal(calls.length, 0);
});

test('admissionFromPow without a scope: an unscoped payload still returns the code string', async () => {
  const { calls, fetch } = recorder(Response.json({ admission: code }));
  assert.equal(await admissionFromPow(ISSUER, solvedPayload(undefined), { fetch }), code);
  assert.equal(calls.length, 1);
});

const scope = 'ballot:42';
const puzzle = data => ({
  parameters: {
    algorithm: 'PBKDF2/SHA-256', nonce: 'aabb', salt: 'ccdd', keyPrefix: '00',
    cost: 20_000, keyLength: 32, expiresAt: 1_800_000_000,
    ...(data === undefined ? {} : { data }),
  },
  signature: 'ab'.repeat(32),
});
const solution = { counter: 0, derivedKey: '0023', time: 10.2 };
const solve = async () => solution;

test('admissionFromPuzzle: GET then POST sends standard base64 JSON in widget format', async () => {
  const challenge = puzzle();
  const { calls, fetch } = recorder((_url, init) => init.method === 'GET'
    ? Response.json({ ...challenge, ignoredByWidget: true }) : Response.json({ admission: code }));
  const result = await admissionFromPuzzle({
    issuer: ISSUER, fetch, solve: async (received, { signal }) => {
      assert.deepEqual(received, challenge);
      assert.ok(signal instanceof AbortSignal);
      received.parameters.salt = 'changed';
      return solution;
    },
  });
  assert.equal(result, code);
  assert.deepEqual(calls.map(({ url, init }) => [url, init.method]), [
    [`${ISSUER}/freebird/pow/challenge`, 'GET'], [`${ISSUER}/freebird/pow/admission`, 'POST'],
  ]);
  assert.deepEqual(calls[0].init.headers, { Accept: 'application/json' });
  const expected = Buffer.from(JSON.stringify({ challenge, solution }), 'utf8').toString('base64');
  assert.equal(calls[1].init.body, JSON.stringify({ payload: expected }));
});

test('admissionFromPuzzle: sends the requested scope on GET and returns a scoped code', async () => {
  for (const expires of [undefined, 7200]) {
    const admission = { admission: code, scope, ...(expires === undefined ? {} : { expires }) };
    const { calls, fetch } = recorder((_url, init) => init.method === 'GET'
      ? Response.json(puzzle({ scope })) : Response.json(admission));
    assert.deepEqual(await admissionFromPuzzle({ issuer: ISSUER, solve, scope, fetch }), admission);
    assert.deepEqual(calls[0].init.headers, { Accept: 'application/json', 'Freebird-Scope': scope });
    assert.equal(calls[1].init.headers['Freebird-Scope'], undefined);
  }
  const { calls, fetch } = recorder(Response.json(puzzle()));
  await assert.rejects(admissionFromPuzzle({ issuer: ISSUER, solve, scope: 'bad scope', fetch }), TypeError);
  assert.equal(calls.length, 0);
});

test('admissionFromPuzzle: preserves GET and POST refusals without exposing credentials', async () => {
  for (const method of ['GET', 'POST']) {
    for (const status of [403, 429, 404]) {
      let secretPayload;
      const { calls, fetch } = recorder((_url, init) => {
        if (init.method !== method) return Response.json(puzzle());
        secretPayload = init.body ? JSON.parse(init.body).payload : 'secret-payload';
        return new Response(`${code} ${secretPayload}`, { status, headers: { 'Retry-After': '42' } });
      });
      await assert.rejects(admissionFromPuzzle({ issuer: ISSUER, solve, fetch }), error => {
        assert.ok(error instanceof FreebirdError);
        assert.equal(error.stage, 'admission');
        assert.equal(error.reason, 'http');
        assert.equal(error.status, status);
        assert.equal(error.retryAfter, status === 429 ? 42 : undefined);
        assert.ok(!error.message.includes(code) && !error.message.includes(secretPayload));
        return true;
      });
      assert.equal(calls.length, method === 'GET' ? 1 : 2);
    }
  }
});

test('admissionFromPuzzle: refuses malformed or mismatched challenges before calling the solver', async () => {
  const { parameters } = puzzle({ scope });
  const badBodies = [
    'not json', 'null', '{}', 'x'.repeat(8193),
    JSON.stringify({ ...puzzle({ scope }), signature: null }),
    ...['algorithm', 'nonce', 'salt', 'keyPrefix', 'cost', 'keyLength', 'expiresAt']
      .map(key => JSON.stringify({ ...puzzle(), parameters: { ...parameters, [key]: null } })),
    ...[undefined, null, ['ballot:42'], { scope: 'ballot:43' }, { scope, extra: true }]
      .map(data => JSON.stringify(puzzle(data))),
  ];
  for (const body of badBodies) {
    const { calls, fetch } = recorder(new Response(body));
    let solveCalls = 0;
    await assert.rejects(admissionFromPuzzle({
      issuer: ISSUER, scope, fetch, solve: () => { solveCalls += 1; return solution; },
    }), { name: 'FreebirdError', stage: 'admission', reason: 'protocol' });
    assert.equal(calls.length, 1);
    assert.equal(solveCalls, 0);
  }
});

test('admissionFromPuzzle: cuts off an oversized challenge stream without waiting for EOF', { timeout: 1000 }, async () => {
  let cancelled = false;
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array(4096));
      controller.enqueue(new Uint8Array(4097));
    },
    cancel() { cancelled = true; },
  });
  const { fetch } = recorder(new Response(stream));
  await assert.rejects(admissionFromPuzzle({ issuer: ISSUER, fetch, solve }), {
    name: 'FreebirdError', stage: 'admission', reason: 'protocol',
  });
  assert.ok(cancelled);
});

test('admissionFromPuzzle: null, invalid solutions and solver exceptions never cause a POST', async () => {
  const secret = `secret-payload-${code}`;
  for (const fakeSolver of [
    async () => null,
    async () => { throw new Error(secret); },
    async () => ({ ...solution, counter: -1 }),
    async () => ({ ...solution, counter: 0.5 }),
    async () => ({ ...solution, counter: Number.MAX_SAFE_INTEGER + 1 }),
    async () => ({ ...solution, derivedKey: secret }),
  ]) {
    const { calls, fetch } = recorder(Response.json(puzzle()));
    await assert.rejects(admissionFromPuzzle({ issuer: ISSUER, fetch, solve: fakeSolver }), error => {
      assert.ok(error instanceof FreebirdError);
      assert.equal(error.stage, 'admission');
      assert.equal(error.reason, 'protocol');
      assert.ok(!error.message.includes(code) && !error.message.includes(secret));
      return true;
    });
    assert.equal(calls.length, 1);
  }
});

test('admissionFromPuzzle: abort stops waiting for the solver and ignores a late solution', { timeout: 1000 }, async () => {
  const controller = new AbortController();
  const { calls, fetch } = recorder(Response.json(puzzle()));
  let finish;
  let solverSignal;
  await assert.rejects(admissionFromPuzzle({
    issuer: ISSUER, fetch, signal: controller.signal, solve: (_challenge, { signal }) => {
      solverSignal = signal;
      controller.abort(code);
      return new Promise(resolve => { finish = resolve; });
    },
  }), { name: 'FreebirdError', stage: 'admission', reason: 'aborted', message: 'The admission puzzle failed (aborted).' });
  assert.ok(solverSignal.aborted);
  finish(solution);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(calls.length, 1);
});

test('admissionFromPuzzle: timeout releases a stalled GET, solver, or POST', { timeout: 1000 }, async () => {
  for (const stallAt of ['GET', 'solver', 'POST']) {
    const stalled = new Promise(() => {});
    const { calls, fetch } = recorder((_url, init) => init.method === stallAt
      ? stalled : Response.json(puzzle()));
    await assert.rejects(admissionFromPuzzle({
      issuer: ISSUER, timeout: 20, fetch, solve: stallAt === 'solver' ? () => stalled : solve,
    }), { name: 'FreebirdError', stage: 'admission', reason: 'timeout' });
    assert.deepEqual(calls.map(({ init }) => init.method), stallAt === 'POST' ? ['GET', 'POST'] : ['GET']);
    assert.ok(calls.every(({ init }) => init.signal.aborted));
  }
});

test('admissionFromPuzzle: a synchronous solver cannot submit a solution after the deadline', async () => {
  const { calls, fetch } = recorder(Response.json(puzzle()));
  await assert.rejects(admissionFromPuzzle({
    issuer: ISSUER, timeout: 30, fetch, solve: () => {
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 60);
      return solution;
    },
  }), { name: 'FreebirdError', stage: 'admission', reason: 'timeout' });
  assert.equal(calls.length, 1);
});
