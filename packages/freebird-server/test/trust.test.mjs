import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { fetchTrustList, verifyTrustList } from '../src/index.mjs';

// Rust-produced fixture: exchange::trust::tests::management_snapshots_keep_prefixes_and_exclude_private_state
// in privacy_pass_service/src/exchange/trust.rs, from that test's final `body = read()`.
// Captured with a temporary std::fs::write of `body` then formatted for readability (JSON values unchanged).
// Command: cargo test --locked -p freebird-privacy-pass-service --lib management_snapshots_keep_prefixes_and_exclude_private_state
const doc = JSON.parse(await readFile(new URL('./fixtures/exchange-trust-rust.json', import.meta.url)));
const issuerName = 'issuer.test';

test('the Rust trust list verifies and yields normalized snapshots', () => {
  const { head, versions, latest } = verifyTrustList(doc, { issuerName });
  assert.equal(head, doc.head);
  assert.equal(versions.length, 5);
  assert.equal(latest, versions.at(-1));
  assert.equal(versions[0].sources[0].noticeHours, null);
  assert.deepEqual(versions[0].sources[0].keyIds, doc.versions[0].sources[0]['token-keys']);
  assert.deepEqual(latest.sources, [
    {
      name: 'alpha', issuerName: 'source.test', directory: 'https://source.test/directory',
      rate: 1, output: 'scoped:ballot:1', expires: 7200, cutoff: 1, noticeHours: 7, active: true, keyIds: [],
    },
    {
      name: 'z', issuerName: 'source.test', directory: 'https://source.test/directory',
      rate: 1, output: 'ordinary', expires: null, cutoff: null, noticeHours: 7, active: false, keyIds: [],
    },
  ]);
  assert.deepEqual(verifyTrustList({ ...doc, versions: [], head: null }, { issuerName }),
    { head: null, versions: [], latest: null });
});

test('continuity accepts the saved head itself or an extension, but not rollback or a different issuer', () => {
  const previous = { ...doc, versions: doc.versions.slice(0, 2), head: doc.versions[1].chain };
  const { head: previousHead } = verifyTrustList(previous, { issuerName });
  assert.equal(verifyTrustList(doc, { issuerName, previousHead }).head, doc.head);
  assert.equal(verifyTrustList(doc, { issuerName, previousHead: doc.head }).head, doc.head);
  assert.throws(() => verifyTrustList(previous, { issuerName, previousHead: doc.head }));
  assert.throws(() => verifyTrustList(doc, { issuerName, previousHead: '0'.repeat(64) }));
  assert.throws(() => verifyTrustList(doc, { issuerName: 'other.test' }));
  assert.throws(() => verifyTrustList({ ...doc, 'issuer-name': 'other.test' }, { issuerName: 'other.test' }));
});

test('tampering with a policy, snapshot order, intermediate hash, head, or shape fails', () => {
  for (const tamper of [
    value => { value.format = 'unrecognized'; },
    value => { value.head = '0'.repeat(64); },
    value => { value.versions[1].chain = 'f'.repeat(64); },
    value => { value.versions[1].version++; },
    value => { value.versions[1].sources.reverse(); },
    value => { value.versions[1].sources[0].rate++; },
    value => { value.versions[2].sources[0].expires += 3600; },
    value => { value.versions[0].sources[0]['token-keys'][0] = 'f'.repeat(64); },
    value => { value.versions[0].sources[0]['token-keys'][0] = 'e'.repeat(63); },
    value => { value.versions[0].sources[0]['daily-cap'] = 10; },
    value => { delete value.versions[0].sources[0].cutoff; },
  ]) {
    const changed = structuredClone(doc);
    tamper(changed);
    assert.throws(() => verifyTrustList(changed, { issuerName }), /Invalid exchange trust list/);
  }
});

test('fetchTrustList uses an abort signal, checks Issuer URLs, and refuses redirects', async () => {
  const fetch = async (url, init) => {
    assert.equal(url.pathname, '/freebird/exchange-sources');
    assert.equal(init.method, 'GET');
    assert.equal(init.redirect, 'error');
    assert.ok(init.signal instanceof AbortSignal);
    assert.equal(new Headers(init.headers).get('accept'), 'application/json');
    return Response.json(doc);
  };
  assert.deepEqual(await fetchTrustList({ issuer: `https://${issuerName}`, fetch }), doc);
  assert.deepEqual(await fetchTrustList({ issuer: 'http://127.0.0.1:9000', allowInsecureLoopback: true, fetch }), doc);
  for (const issuer of ['http://127.0.0.1:9000', 'https://name@issuer.test', 'https://issuer.test/path']) {
    await assert.rejects(fetchTrustList({ issuer, fetch: assert.fail }), TypeError);
  }
  const issuer = `https://${issuerName}`;
  await assert.rejects(fetchTrustList({ issuer, fetch: () => Response.redirect('https://other.test') }), /Invalid/);
  await assert.rejects(fetchTrustList({ issuer, fetch: () => {
    const redirected = Response.json(doc);
    Object.defineProperty(redirected, 'redirected', { value: true });
    return redirected;
  } }), /Invalid/);
});

test('fetchTrustList requires JSON, bounds streamed bytes, and does not echo bodies or fetch exceptions', async () => {
  const issuer = `https://${issuerName}`;
  const secret = 'opaque-private-text';
  for (const [fetch, expected] of [
    [() => new Response(secret), /Invalid trust list response/],
    [() => new Response(secret, { headers: { 'content-type': 'application/json' } }), /Invalid trust list JSON/],
    [() => { throw new Error(secret); }, /Trust list request failed/],
  ]) {
    await assert.rejects(fetchTrustList({ issuer, fetch }), error =>
      expected.test(error.message) && !String(error.stack).includes(secret) && error.cause === undefined);
  }
  let cancelled = false;
  const body = new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array(1024 * 1024));
      controller.enqueue(Uint8Array.of(0));
    },
    cancel() { cancelled = true; },
  });
  await assert.rejects(fetchTrustList({
    issuer, fetch: () => new Response(body, { headers: { 'content-type': 'application/json' } }),
  }), /too large/);
  assert.equal(cancelled, true);
});
