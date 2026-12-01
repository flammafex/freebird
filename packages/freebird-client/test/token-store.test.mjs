import assert from 'node:assert/strict';
import test from 'node:test';
import { CreditWallet } from '../src/credit.mjs';
import { IndexedDBTokenStore, MemoryTokenStore, loadWallet, saveWallet } from '../src/token-store.mjs';
import { challenge, entry, history, issuer, match, now, origin, sha256 } from '../test-support/store-fixtures.mjs';

test('memory store matches normalized origins, kind and scope, and takes the earliest live token once', async () => {
  const store = new MemoryTokenStore();
  const clock = now();
  const late = entry(1, { notAfter: clock + 100 });
  const early = entry(2, { kind: 'refund', notAfter: clock + 50, challenge: challenge() });
  const expired = entry(3, { notAfter: clock - 1 });
  const scoped = entry(4, { kind: 'scoped', scope: 'ballot:1' });
  const otherIssuer = entry(5, { issuer: 'https://other-issuer.example' });
  const otherOrigin = entry(6, { origin: 'https://other-origin.example' });
  for (const value of [late, early, expired, scoped, otherIssuer, otherOrigin]) await store.put(value);
  late.notAfter = 0;
  assert.equal(await store.count(), 5);
  assert.equal(await store.count({ ...match, scope: undefined }), 2);
  assert.equal(await store.count(match), 3);
  assert.equal(await store.count({ ...match, kinds: ['refund'] }), 1);
  assert.deepEqual((await store.list())[1], {
    kind: 'refund', issuer, origin, scope: undefined, notAfter: clock + 50,
  });
  assert.equal((await store.take({ ...match, scope: 'another' })), null);
  assert.equal((await store.take({ issuer: 'https://ISSUER.EXAMPLE:8443/', origin: `${origin}:443/` })).token, early.token);
  const both = await Promise.all([store.take(match), store.take(match)]);
  assert.equal(both[0].token, late.token);
  assert.equal(both[1], null);
  assert.equal((await store.take({ ...match, scope: 'ballot:1', kinds: ['scoped'] })).token, scoped.token);
  assert.equal((await store.list()).length, 2); // The expired entry was discarded while scanning.
  await store.put(expired);
  assert.equal(await store.prune(), 1);
  assert.equal(await store.prune(), 0);
  await store.clear();
  assert.deepEqual(await store.list(), []);
});

test('memory store validates canonical encodings, type, scope, lifetime and bound refund challenge', async () => {
  const store = new MemoryTokenStore();
  const ordinary = entry(1);
  for (const invalid of [
    null, {}, { ...ordinary, issuer: `${issuer}/sensitive` }, { ...ordinary, origin: 'http://example.org' },
    { ...ordinary, token: `secret${ordinary.token}` }, { ...ordinary, token: 'AA' },
    { ...ordinary, kind: 'scoped' }, { ...ordinary, scope: 'ballot:1' },
    { ...ordinary, notAfter: null }, { ...ordinary, notAfter: Infinity },
    { ...ordinary, notAfter: 0.5 }, { ...ordinary, kind: 'refund' },
    { ...ordinary, kind: 'refund', challenge: challenge({ originName: 'foreign.example' }) },
    { ...ordinary, kind: 'refund', challenge: challenge({ issuerName: 'foreign.example' }) },
    { ...entry(2, { kind: 'scoped', scope: 'a' }), scope: 'b' },
    entry(3, { kind: 'standing', scope: 'standing:app', notAfter: null }),
    entry(4, { kind: 'standing', scope: 'standing:app', notAfter: null, keyId: 'Z'.repeat(64) }),
  ]) {
    await assert.rejects(store.put(invalid), { name: 'TypeError', message: 'The stored token entry is invalid.' });
  }
  assert.equal(await store.count(), 0);
});

test('standing key history: newest and recent supersessions pass; stale or unknown keys are discarded', async () => {
  const hour = Math.floor(now() / 3600) * 3600;
  const stale = Buffer.of(1);
  const recent = Buffer.of(2);
  const latest = Buffer.of(3);
  const doc = history(new URL(issuer).host, [
    [55930, hour - 30 * 3600, stale],
    [55930, hour - 25 * 3600, recent],
    [55930, hour - 3600, latest],
    [2, hour, Buffer.of(4)],
  ]);
  let calls = 0;
  const fetch = async (url, init) => {
    calls++;
    assert.equal(url.href, `${issuer}/freebird/key-history`);
    assert.equal(init.method, 'GET');
    assert.equal(init.credentials, 'omit');
    assert.equal(init.cache, 'no-store');
    assert.equal(init.redirect, 'error');
    assert.equal(init.referrerPolicy, 'no-referrer');
    assert.ok(init.signal instanceof AbortSignal);
    return Response.json(doc);
  };
  const store = new MemoryTokenStore({ fetch, timeout: 1000 });
  const scope = 'standing:app';
  const standing = (nonce, spki) => entry(nonce, {
    kind: 'standing', scope, keyId: sha256(spki).toString('hex'), notAfter: null,
  });
  const staleEntry = standing(5, stale);
  const unknownEntry = standing(6, Buffer.of(5));
  const recentEntry = standing(7, recent);
  const latestEntry = standing(8, latest);
  for (const value of [staleEntry, unknownEntry, recentEntry, latestEntry]) await store.put(value);
  assert.equal((await store.take({ ...match, scope, kinds: ['standing'] })).token, recentEntry.token);
  assert.equal(calls, 1);
  assert.equal((await store.take({ ...match, scope })).token, latestEntry.token);
  assert.equal(calls, 2);
  assert.equal(await store.count(), 0);
});

test('standing is ordered after a finite entry and is returned if history fails or is malformed', async () => {
  const scope = 'standing:app';
  const keyId = '00'.repeat(32);
  const standing = entry(1, { kind: 'standing', scope, keyId, notAfter: null });
  const finite = entry(2, { kind: 'scoped', scope });
  const orders = new MemoryTokenStore({ fetch: async () => assert.fail('standing should be taken last') });
  await orders.put(standing);
  await orders.put(finite);
  assert.equal((await orders.take({ ...match, scope })).token, finite.token);
  for (const fetch of [
    async () => { throw new Error('upstream failure'); },
    async () => Response.json({ format: 'freebird-key-history-v1', keys: [] }),
    async () => new Response(null, { status: 503 }),
  ]) {
    const store = new MemoryTokenStore({ fetch });
    await store.put(standing);
    assert.equal((await store.take({ ...match, scope })).token, standing.token);
    assert.equal(await store.take({ ...match, scope }), null);
  }
});

test('standing key-history fetch sends plain HTTP only for explicitly allowed loopback', async () => {
  const loopback = 'http://127.0.0.1:9000';
  const scope = 'standing:app';
  const token = entry(1, { issuer: loopback, kind: 'standing', scope, keyId: '00'.repeat(32), notAfter: null });
  const found = { issuer: loopback, origin, scope };
  let calls = 0;
  const fetch = async url => {
    calls++;
    assert.equal(url.href, `${loopback}/freebird/key-history`);
    return new Response(null, { status: 503 });
  };
  for (const allowInsecureLoopback of [false, true]) {
    const store = new MemoryTokenStore({ fetch, allowInsecureLoopback });
    await store.put(token);
    assert.equal((await store.take(found)).token, token.token);
  }
  assert.equal(calls, 1);
});

test('wallet snapshots are separate from tokens and clear removes both', async () => {
  const store = new MemoryTokenStore();
  assert.equal(await loadWallet(store), null);
  const wallet = CreditWallet.fromJSON({
    format: 'freebird-credit-wallet/1', issuer, origin, publicKey: 'AA==',
    keyId: `${'A'.repeat(43)}=`, epochContext: `${'A'.repeat(43)}=`,
    credential: 'AQ==', balance: 17, spends: [],
  });
  await saveWallet(store, wallet);
  const restored = await loadWallet(store);
  assert.notEqual(restored, wallet);
  assert.deepEqual(restored.toJSON(), wallet.toJSON());
  assert.deepEqual(await store.list(), []);
  assert.equal(await store.take(match), null);
  await store.put(entry(1));
  await store.clear();
  assert.equal(await loadWallet(store), null);
  assert.equal(await store.count(), 0);
});

test('the IndexedDB constructor and module do not need IndexedDB; an operation has a fixed error in Node', async () => {
  const store = new IndexedDBTokenStore({ name: 'test' });
  assert.throws(() => new IndexedDBTokenStore({ name: '' }), TypeError);
  if (!globalThis.indexedDB) await assert.rejects(store.list(), { name: 'FreebirdError', stage: 'storage' });
});
