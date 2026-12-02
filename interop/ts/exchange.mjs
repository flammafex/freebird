// Live loopback exchange: obtain a source token at A, exchange it at B, redeem at B's Origin.
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFile, readFile, writeFile } from 'node:fs/promises';
import { promisify } from 'node:util';
import { publicVerif, TokenChallenge, Extensions, Extension } from '@cloudflare/privacypass-ts';
import { requestAdmission } from '../../packages/freebird-server/src/index.mjs';
import { parsePrivateTokenChallenge } from '../../packages/freebird-client/src/protocol.mjs';
import { loopbackBase, parseChallenge } from './issue.mjs';

const MEDIA = 'application/private-token-request';
const ISSUE = '/private-token/issue';
const EXCHANGE = '/freebird/exchange/alpha';
const PROTECTED = '/private-token/protected';
const exec = promisify(execFile);

async function request(base, path, options) {
  return fetch(new URL(path, base), { ...options, redirect: 'error', signal: AbortSignal.timeout(10000) });
}

async function main([aArg, bArg, originArg, binary, state, keyFile, sourceId, secrets, diagnostics,
  recoveryAction, recoveryFile]) {
  const a = loopbackBase(aArg);
  const b = loopbackBase(bArg);
  const origin = loopbackBase(originArg);
  const app = { issuer: a.origin, key: (await readFile(keyFile, 'utf8')).trim(), allowInsecureLoopback: true };
  const pkg = JSON.parse(await readFile(new URL('./node_modules/@cloudflare/privacypass-ts/package.json', import.meta.url)));
  assert.equal(pkg.version, '0.9.0');

  async function manage(...args) {
    try {
      const { stdout, stderr } = await exec(binary, args, { timeout: 10000 });
      await appendFile(diagnostics, stderr);
      return stdout;
    } catch (error) {
      if (typeof error.stderr === 'string') await appendFile(diagnostics, error.stderr);
      throw new Error('exchange management failed');
    }
  }

  async function challenge(base, path, issuer, originName) {
    const response = await request(base, path);
    assert.equal(response.status, 401);
    const header = response.headers.get('www-authenticate');
    const { bytes, spki } = parseChallenge(header);
    const value = TokenChallenge.deserialize(Uint8Array.from(bytes));
    assert.equal(value.tokenType, 2);
    assert.equal(value.issuerName, issuer);
    assert.deepEqual(value.originInfo, [originName]);
    if (path === EXCHANGE) {
      assert.ok(!header.includes('max-age'));
      assert.equal(createHash('sha256').update(spki).digest('hex'), sourceId);
    }
    return { value, spki, bytes };
  }

  async function prepare({ value, spki }) {
    const client = new publicVerif.Client(publicVerif.BlindRSAMode.PSS);
    return { client, body: (await client.createTokenRequest(value, spki)).serialize() };
  }

  async function issue(base, { body }, headers) {
    return request(base, ISSUE, { method: 'POST', headers: { 'Content-Type': MEDIA, ...headers }, body });
  }

  async function finalize(response, client) {
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('content-type'), 'application/private-token-response');
    const data = new Uint8Array(await response.arrayBuffer());
    assert.equal(data.length, 256);
    const token = (await client.finalize(publicVerif.TokenResponse.deserialize(data))).serialize();
    const encoded = Buffer.from(token).toString('base64').replaceAll('+', '-').replaceAll('/', '_');
    await appendFile(secrets, `${encoded}\n${encoded.replace(/=+$/, '')}\n`);
    return `PrivateToken token="${encoded}"`;
  }

  async function sourceToken(challenge) {
    const code = await requestAdmission(app);
    await appendFile(secrets, `${code}\n`);
    const prepared = await prepare(challenge);
    return finalize(await issue(a, prepared, { 'Freebird-Admission': code }), prepared.client);
  }

  if (recoveryAction) {
    const current = await challenge(b, EXCHANGE, 'issuer-a.test', 'issuer-b.test');
    if (recoveryAction === 'before-recovery') {
      const unused = await sourceToken(current);
      await writeFile(recoveryFile, JSON.stringify({
        challenge: Buffer.from(current.bytes).toString('hex'),
        authorization: unused,
      }), { flag: 'wx', mode: 0o600 });
    } else {
      assert.equal(recoveryAction, 'after-recovery');
      const previous = JSON.parse(await readFile(recoveryFile, 'utf8'));
      assert.notEqual(Buffer.from(current.bytes).toString('hex'), previous.challenge);
      const target = await challenge(origin, PROTECTED, 'issuer-b.test', 'origin-b.test');
      assert.equal((await issue(b, await prepare(target), {
        Authorization: previous.authorization,
      })).status, 403);
      const freshToken = await sourceToken(current);
      assert.equal((await issue(b, await prepare(target), { Authorization: freshToken })).status, 200);
      console.log('exchange: old token after admission recovery 403; fresh token 200');
    }
    return;
  }

  const old = await challenge(b, EXCHANGE, 'issuer-a.test', 'issuer-b.test');
  assert.deepEqual((await challenge(b, EXCHANGE, 'issuer-a.test', 'issuer-b.test')).bytes, old.bytes);
  const aToken = await sourceToken(old);
  const unusedOldToken = await sourceToken(old);
  const target = await challenge(origin, PROTECTED, 'issuer-b.test', 'origin-b.test');
  const prepared = await prepare(target);
  const bToken = await finalize(await issue(b, prepared, { Authorization: aToken }), prepared.client);
  console.log('exchange: 200; finalization ok');
  assert.equal((await request(origin, PROTECTED, { headers: { Authorization: bToken } })).status, 200);
  assert.equal((await request(origin, PROTECTED, { headers: { Authorization: bToken } })).status, 401);
  console.log('exchange: B redemption 200; replay 401');
  assert.equal((await issue(b, await prepare(target), { Authorization: aToken })).status, 403);
  console.log('exchange: A token replay 403');

  assert.equal(await manage('exchange-remove', state, 'alpha'), 'ok\n');
  assert.equal((await request(b, EXCHANGE)).status, 404);
  assert.equal((await issue(b, await prepare(target), { Authorization: unusedOldToken })).status, 403);
  assert.equal(await manage('exchange-add', state, 'alpha', 'issuer-a.test',
    new URL('/.well-known/private-token-issuer-directory', a).href, '2'), `${sourceId}\n`);
  const fresh = await challenge(b, EXCHANGE, 'issuer-a.test', 'issuer-b.test');
  assert.notDeepEqual(fresh.bytes, old.bytes);
  assert.equal((await issue(b, await prepare(target), { Authorization: unusedOldToken })).status, 403);
  console.log('exchange: removed challenge 404; old token refused before and after re-add');
  assert.equal((await manage('exchange-list', state)), 'source alpha issuer-a.test 2 1 1 ordinary active default - -\nend\n');

  const freshToken = await sourceToken(fresh);
  assert.equal((await issue(b, await prepare(target), { Authorization: freshToken })).status, 200);
  const cappedToken = await sourceToken(fresh);
  const capped = await issue(b, await prepare(target), { Authorization: cappedToken });
  assert.equal(capped.status, 429);
  assert.match(capped.headers.get('retry-after'), /^[1-9][0-9]*$/);
  assert.ok(Number(capped.headers.get('retry-after')) <= 86400);
  console.log('exchange: cap 429 with Retry-After');

  const scope = 'ballot:exchange';
  const scopedHeaders = { 'Freebird-Scope': scope };
  const expires = (Math.floor(Date.now() / 3600000) + 3) * 3600;
  assert.equal(await manage('exchange-set', state, 'alpha', '--cap', '3', '--output',
    `scoped:${scope}`, '--expires', String(expires)), 'ok\n');
  const scopedChallenge = await request(origin, PROTECTED, { headers: scopedHeaders });
  assert.equal(scopedChallenge.status, 401);
  const parsed = parsePrivateTokenChallenge(scopedChallenge.headers.get('www-authenticate'));
  const value = TokenChallenge.deserialize(Uint8Array.from(parsed.bytes));
  assert.equal(value.tokenType, 0xda7a);
  const expiration = new Uint8Array(16);
  const expirationView = new DataView(expiration.buffer);
  expirationView.setBigUint64(0, 3600n);
  expirationView.setBigUint64(8, BigInt(expires));
  async function prepareScoped(label) {
    const extensions = new Extensions([
      new Extension(1, expiration), new Extension(0xfb01, new TextEncoder().encode(label)),
    ]);
    const client = new publicVerif.ClientWithMetadata(publicVerif.PartiallyBlindRSAMode.PSS,
      extensions);
    const body = (await client.createTokenRequest(value, parsed.spki)).serialize();
    return { body, client, extensions };
  }
  const headers = { Authorization: cappedToken };
  assert.equal((await issue(b, await prepareScoped('ballot:wrong'), headers)).status, 400);
  const scoped = await prepareScoped(scope);
  const authorization = await finalize(await issue(b, scoped, headers), scoped.client);
  const encodedExtensions = Buffer.from(scoped.extensions.serialize()).toString('base64')
    .replaceAll('+', '-').replaceAll('/', '_');
  const redemption = { ...scopedHeaders, Authorization: `${authorization}, extensions="${encodedExtensions}"` };
  assert.equal((await request(origin, PROTECTED, { headers: redemption })).status, 200);
  assert.equal((await request(origin, PROTECTED, { headers: redemption })).status, 401);
  console.log('exchange: scoped mismatch 400; scoped redemption 200; replay 401');
}

main(process.argv.slice(2)).catch(() => {
  console.error('exchange interop failed (details suppressed)');
  process.exitCode = 1;
});
