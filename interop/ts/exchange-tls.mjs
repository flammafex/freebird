// Node client for scripts/test-exchange-tls.py; only fixed pass/fail statuses leave this process.
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import https from 'node:https';
import * as nodeModule from 'node:module';
import { isIP } from 'node:net';
import { Readable } from 'node:stream';
import { promisify } from 'node:util';
import * as hook from '../../packages/freebird-client/test-support/peer-hook.mjs';
import { fetchTrustList, requestAdmission, verifyTrustList } from '../../packages/freebird-server/src/index.mjs';

const ISSUE = '/private-token/issue';
const EXCHANGE = '/freebird/exchange/alpha';
const PROTECTED = '/private-token/protected';
const DIRECTORY = '/.well-known/private-token-issuer-directory';
let stage = 'peer';

function tlsFetch(ca, allowed) {
  return (input, init = {}) => {
    const url = new URL(input);
    assert.ok(allowed.includes(url.origin));
    return new Promise((resolve, reject) => {
      // Equivalent to curl --resolve: keep Host and SNI while dialing numeric loopback.
      // A already uses the numeric name, which is verified against the IP SAN.
      const request = https.request({
        host: '127.0.0.1', port: Number(url.port), servername: isIP(url.hostname) ? '' : url.hostname,
        path: `${url.pathname}${url.search}`, ca, signal: init.signal, method: init.method ?? 'GET',
        headers: { ...Object.fromEntries(new Headers(init.headers)), host: url.host },
      }, response => {
        const { statusCode: status, headers } = response;
        if (init.redirect === 'error' && status >= 300 && status < 400) {
          response.resume();
          reject(new Error('Redirect refused.'));
          return;
        }
        const noBody = [204, 205, 304].includes(status);
        if (noBody) response.resume();
        resolve(new Response(noBody ? null : Readable.toWeb(response), { status, headers }));
      });
      request.on('error', reject);
      request.end(init.body);
    });
  };
}

async function main([aName, bName, aOriginName, originName, caFile, keyFile, binary, state, sourceId]) {
  const entry = nodeModule.createRequire(import.meta.url).resolve('@cloudflare/privacypass-ts');
  if (typeof nodeModule.registerHooks === 'function') {
    hook.setPeerEntry(entry);
    nodeModule.registerHooks({ resolve: hook.resolve });
  } else {
    nodeModule.register('../../packages/freebird-client/test-support/peer-hook.mjs', import.meta.url, { data: { entry } });
  }
  const {
    authorizationHeader, fetchWithToken, FreebirdError, obtainToken,
  } = await import('../../packages/freebird-client/src/index.mjs');
  const a = `https://${aName}`;
  const b = `https://${bName}`;
  const origin = `https://${originName}`;
  const fetch = tlsFetch(await readFile(caFile), [a, b, origin]);
  const key = (await readFile(keyFile, 'utf8')).trim();
  const direct = (base, path, init = {}) => fetch(new URL(path, base), {
    ...init, redirect: 'error', signal: AbortSignal.timeout(10_000),
  });
  async function status(response, expected) {
    const { status } = response;
    await response.body?.cancel();
    assert.equal(status, expected);
  }
  const permits = (response, header, name) => response.headers.get(header)?.toLowerCase()
    .split(',').map(value => value.trim()).includes(name);

  stage = 'CORS';
  for (const page of [`https://${aOriginName}`, origin, 'https://unconfigured.test']) {
    const response = await direct(a, DIRECTORY, { headers: { Origin: page } });
    assert.equal(response.headers.get('access-control-allow-origin'),
      page === 'https://unconfigured.test' ? null : page);
    assert.ok(permits(response, 'vary', 'origin'));
    await status(response, 200);
  }
  console.log('exchange TLS: source Issuer allows both page origins and refuses a third');
  const challenge = await direct(b, EXCHANGE, { headers: { Origin: origin } });
  assert.equal(challenge.headers.get('access-control-allow-origin'), origin);
  assert.ok(permits(challenge, 'access-control-expose-headers', 'www-authenticate'));
  assert.ok(challenge.headers.has('www-authenticate'));
  await status(challenge, 401);
  for (const [issuer, headers] of [[a, 'content-type, freebird-admission'], [b, 'content-type, authorization']]) {
    const preflight = await direct(issuer, ISSUE, { method: 'OPTIONS', headers: {
      Origin: origin, 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': headers,
    } });
    assert.equal(preflight.headers.get('access-control-allow-origin'), origin);
    for (const name of headers.split(', ')) assert.ok(permits(preflight, 'access-control-allow-headers', name));
    await status(preflight, 204);
  }

  let sourceReplay, originReplay;
  async function withTrace(url, init) {
    const headers = new Headers(init.headers);
    const auth = headers.get('authorization');
    if (url.origin === b && url.pathname === ISSUE) {
      assert.ok(auth);
      assert.ok(!headers.has('freebird-admission'));
      sourceReplay ??= { method: 'POST', headers: new Headers(headers), body: init.body };
    }
    if (url.origin === origin && auth) originReplay ??= auth;
    if (url.origin !== origin) headers.set('Origin', origin);
    const response = await fetch(url, { ...init, headers });
    if (url.origin !== origin) assert.equal(response.headers.get('access-control-allow-origin'), origin);
    if (url.origin === b && url.pathname === ISSUE && response.status === 429) {
      assert.ok(permits(response, 'access-control-expose-headers', 'retry-after'));
    }
    return response;
  }
  let codes = 0;
  const source = { issuer: a, admission: async () => {
    codes++;
    return requestAdmission({ issuer: a, key, fetch });
  } };
  const exchange = { name: 'alpha', source };
  const options = { issuer: b, exchange, fetch: withTrace };
  const target = new URL(PROTECTED, origin);
  stage = 'redemption';
  await status(await fetchWithToken(target, options), 200);
  assert.equal(codes, 1);
  stage = 'Origin replay';
  assert.ok(originReplay);
  await status(await direct(origin, PROTECTED, { headers: { Authorization: originReplay } }), 401);
  console.log('exchange TLS: redemption 200; Origin replay 401');

  // Replay before using up the cap so this tests replay detection, not the daily limit.
  stage = 'source replay';
  assert.ok(sourceReplay);
  await status(await direct(b, ISSUE, sourceReplay), 403);
  stage = 'unknown source';
  await assert.rejects(fetchWithToken(target, { ...options, exchange: { ...exchange, name: 'unknown' } }), {
    stage: 'exchange', status: 404,
  });
  assert.equal(codes, 1);
  console.log('exchange TLS: source replay 403; unknown source 404');

  // A browser with Private Access Tokens answers the exchange route's 401 itself and retries the
  // identical request with the token. This fetch plays that browser, with A as its token Issuer.
  stage = 'native exchange';
  const preflight = await direct(b, EXCHANGE, { method: 'OPTIONS', headers: {
    Origin: origin, 'Access-Control-Request-Method': 'POST',
    'Access-Control-Request-Headers': 'content-type, authorization',
  } });
  assert.equal(preflight.headers.get('access-control-allow-origin'), origin);
  assert.ok(permits(preflight, 'access-control-allow-methods', 'post'));
  await status(preflight, 204);
  const fixed = challenge.headers.get('www-authenticate');
  let retries = 0;
  async function browser(url, init) {
    const response = await withTrace(url, init);
    if (url.origin !== b || url.pathname !== EXCHANGE || response.status !== 401) return response;
    assert.ok(permits(response, 'access-control-expose-headers', 'www-authenticate'));
    assert.equal(response.headers.get('www-authenticate'), fixed);
    await response.body?.cancel();
    const token = await obtainToken(fixed, { issuer: a, admission: source.admission, fetch });
    retries++;
    const headers = new Headers(init.headers);
    headers.set('Authorization', authorizationHeader(token));
    return withTrace(url, { ...init, headers });
  }
  const native = { issuer: b, exchange: { name: 'alpha', native: true }, fetch: browser };
  await status(await fetchWithToken(target, native), 200);
  assert.equal(retries, 1);
  assert.equal(codes, 2);
  console.log('exchange TLS: native exchange through the POST route 200 on the browser retry');

  stage = 'daily cap';
  await status(await fetchWithToken(target, options), 200);
  await assert.rejects(fetchWithToken(target, options), error =>
    error instanceof FreebirdError && error.stage === 'exchange' && error.status === 429
    && Number.isInteger(error.retryAfter) && error.retryAfter >= 1 && error.retryAfter <= 86_400);
  assert.equal(codes, 4);
  console.log('exchange TLS: cap 429 with Retry-After');

  stage = 'trust list';
  const load = () => fetchTrustList({ issuer: b, fetch });
  const { head: previousHead, latest } = verifyTrustList(await load(), { issuerName: bName });
  assert.equal(latest.sources[0].issuerName, aName);
  assert.deepEqual(latest.sources[0].keyIds, [sourceId]);
  stage = 'trust continuation';
  const manage = promisify(execFile);
  const { stdout } = await manage(binary, ['exchange-set', state, 'alpha', '--notice-hours', '0'], { timeout: 10_000 });
  assert.equal(stdout, 'ok\n');
  const continued = verifyTrustList(await load(), { issuerName: bName, previousHead });
  assert.notEqual(continued.head, previousHead);
  assert.equal(continued.latest.version, latest.version + 1);
  assert.equal(continued.latest.sources[0].noticeHours, 0);
  console.log('exchange TLS: trust list extends the saved head');
}

main(process.argv.slice(2)).catch(() => {
  console.error(`exchange TLS: failed at ${stage}`);
  process.exitCode = 1;
});
