// Anonymous-credit client tests. The WebAssembly module is the real client build. The Issuer and Origin are
// in-memory mocks whose issuance, spend verification, and refunds run the real `freebird-crypto::credit`
// code through `credit_test_issuer`. Tests that need the module or the helper are skipped with the reason
// when either is unavailable. The wallet and directory tests run without them.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import test from 'node:test';
import { loadCreditWasm } from '../test-support/credit-wasm.mjs';
import { generateIssuer, issuerHelperUnavailable } from '../test-support/credit-issuer.mjs';
import { CreditMock, ISSUER, ORIGIN, b64, challengeBytes } from '../test-support/credit-mock.mjs';
import { CreditWallet, collectRefunds, fetchWithCredits, obtainCredential } from '../src/credit.mjs';
import { authorizationHeader, checkDirectory, parsePrivateTokenChallenge } from '../src/protocol.mjs';
import { FreebirdError } from '../src/errors.mjs';

const loaded = await loadCreditWasm();
const reason = !loaded.available ? loaded.reason : issuerHelperUnavailable();
const skip = reason ?? false;
const wasm = loaded.available ? loaded.wasm : undefined;
const ISSUER_OPTION = `https://${ISSUER}`;
const PROTECTED = `https://${ORIGIN}/ballot`;
const DIRECTORY = `https://${ISSUER}/.well-known/private-token-issuer-directory`;

let keyCache;
// One Issuer key serves every test, because generating it runs the helper.
const sharedKey = () => (keyCache ??= generateIssuer());
const mockFor = (overrides = {}) => Object.assign(new CreditMock({ wasm, key: sharedKey() }), overrides);
const admission = () => randomBytes(32).toString('base64url');
const sleeps = () => {
  const calls = [];
  return { calls, sleep: milliseconds => { calls.push(milliseconds); return Promise.resolve(); } };
};

test('a wallet restores through JSON and refuses malformed storage', () => {
  const wallet = new CreditWallet();
  wallet._adopt({
    issuer: ISSUER, origin: ORIGIN, publicKey: new Uint8Array([1, 2, 3]),
    keyId: new Uint8Array(32).fill(7), epoch: new Uint8Array(32).fill(9),
    credential: new Uint8Array(40).fill(5), balance: 100,
  });
  const challenge = {
    issuerName: ISSUER, originInfo: ORIGIN,
    credentialContext: new Uint8Array(32).fill(9), keyId: new Uint8Array(32).fill(7),
  };
  assert.equal(wallet.covers(challenge, 5), true);
  assert.equal(wallet.covers({ ...challenge, credentialContext: new Uint8Array(32) }, 5), false);
  assert.equal(wallet.covers(challenge, 101), false);

  wallet._spend({
    cost: 5, token: new Uint8Array(70).fill(1), pending: new Uint8Array([4]),
    previous: new Uint8Array(40).fill(5),
  });
  assert.equal(wallet.balance, 0);
  assert.equal(wallet.pendingSpends, 1);
  const json = JSON.parse(JSON.stringify(wallet));
  const restored = CreditWallet.fromJSON(JSON.stringify(wallet));
  assert.deepEqual(JSON.parse(JSON.stringify(restored)), json);
  assert.equal(restored.pendingSpends, 1);

  assert.throws(() => CreditWallet.fromJSON({ format: 'other' }), TypeError);
  assert.throws(() => CreditWallet.fromJSON({ ...json, balance: -1 }), TypeError);
  assert.throws(() => CreditWallet.fromJSON({ ...json, keyId: b64(new Uint8Array(31)) }), TypeError);
  assert.throws(() => CreditWallet.fromJSON('not json'), TypeError);
  assert.equal(CreditWallet.fromJSON(JSON.stringify(new CreditWallet())).balance, 0);
});

test('the directory lists anonymous-credit keys, and a challenge cost parses', () => {
  const key = new Uint8Array(34).fill(3);
  const directory = checkDirectory({
    'issuer-request-uri': `https://${ISSUER}/private-token/issue`,
    'token-keys': [{ 'token-type': 58797, 'token-key': b64(key) }],
  }, DIRECTORY);
  assert.equal(directory.creditKeys.length, 1);
  assert.deepEqual(directory.tokenKeys, []);

  const header = `PrivateToken challenge="${b64(challengeBytes(ORIGIN, new Uint8Array(32)))}", token-key="${b64(key)}", cost=5`;
  assert.equal(parsePrivateTokenChallenge(header).cost, 5);
  assert.throws(() => parsePrivateTokenChallenge(`${header}x`), FreebirdError);
});

test('obtainCredential checks the Issuer challenge and holds a credential worth the configured amount', { skip }, async () => {
  const mock = mockFor();
  const wallet = await obtainCredential({
    issuer: ISSUER_OPTION, wasm, fetch: mock.fetch, admission,
  });
  assert.equal(wallet.balance, 100);
  assert.equal(wallet.issuer, ISSUER);
  assert.equal(wallet.origin, ORIGIN);
  assert.equal(mock.admissions.length, 1);
  assert.equal(CreditWallet.fromJSON(JSON.stringify(wallet)).balance, 100);
});

test('a credential finalized under another context refetches the challenge once', { skip }, async () => {
  const mock = mockFor();
  // The first challenge is stale: the Issuer signs under the new context, so finalization fails once.
  mock.previousContext = mock.context;
  mock.context = randomBytes(32);
  mock.challengeContext = mock.context;
  mock.staleChallengeOnce = true;
  const wallet = await obtainCredential({ issuer: ISSUER_OPTION, wasm, fetch: mock.fetch, admission });
  assert.equal(wallet.balance, 100);
  // The first code was spent by the Issuer, so the retry used a second one.
  assert.equal(mock.admissions.length, 2);
  assert.equal(mock.issued, 2);
});

test('a challenge whose key is not in the directory stops before any admission is spent', { skip }, async () => {
  const mock = mockFor({ directoryHasKey: false });
  await assert.rejects(
    obtainCredential({ issuer: ISSUER_OPTION, wasm, fetch: mock.fetch, admission }),
    error => error instanceof FreebirdError && error.stage === 'challenge',
  );
  assert.equal(mock.admissions.length, 0);
});

test('fetchWithCredits spends a credential and finalizes the refund that comes back', { skip }, async () => {
  const mock = mockFor();
  const wallet = new CreditWallet();
  const { calls, sleep } = sleeps();
  const result = await fetchWithCredits(PROTECTED, {
    issuer: ISSUER_OPTION, wallet, wasm, fetch: mock.fetch, admission, sleep,
  });
  assert.equal(result.response.status, 200);
  assert.equal(result.refund, 'refunded');
  // Fixed mode returns no credits, so the balance is 100 - 5.
  assert.equal(wallet.balance, 95);
  assert.equal(wallet.pendingSpends, 0);
  assert.equal(mock.admissions.length, 1);
  assert.deepEqual(calls, []);

  // The credential is reused for the next spend, so no admission is needed.
  const again = await fetchWithCredits(PROTECTED, {
    issuer: ISSUER_OPTION, wallet, wasm, fetch: mock.fetch, sleep,
  });
  assert.equal(again.response.status, 200);
  assert.equal(wallet.balance, 90);
  assert.equal(mock.admissions.length, 1);
});

test('a lost response is settled by the Issuer record of the spend', { skip }, async () => {
  const mock = mockFor({ origin: 'lost' });
  const wallet = new CreditWallet();
  const { sleep } = sleeps();
  const result = await fetchWithCredits(PROTECTED, {
    issuer: ISSUER_OPTION, wallet, wasm, fetch: mock.fetch, admission, sleep,
  });
  assert.equal(result.response, null);
  assert.equal(result.refund, 'refunded');
  assert.equal(wallet.balance, 95);
  assert.equal(wallet.pendingSpends, 0);
});

test('a spend the Issuer never recorded is restored, and the failed request is reported', { skip }, async () => {
  const mock = mockFor({ origin: 'unrecorded' });
  const wallet = new CreditWallet();
  const { sleep } = sleeps();
  await assert.rejects(
    fetchWithCredits(PROTECTED, { issuer: ISSUER_OPTION, wallet, wasm, fetch: mock.fetch, admission, sleep }),
    error => error instanceof FreebirdError && error.stage === 'access' && error.reason === 'network',
  );
  assert.equal(wallet.balance, 100);
  assert.equal(wallet.pendingSpends, 0);
  assert.equal(mock.recorded.size, 0);
});

test('a refund that is not ready is retried after Retry-After', { skip }, async () => {
  const mock = mockFor({ origin: 'nofrefund', refundScript: ['early', 'ok'] });
  const wallet = new CreditWallet();
  const { calls, sleep } = sleeps();
  const result = await fetchWithCredits(PROTECTED, {
    issuer: ISSUER_OPTION, wallet, wasm, fetch: mock.fetch, admission, sleep,
  });
  assert.equal(result.response.status, 503);
  assert.equal(result.refund, 'refunded');
  assert.deepEqual(calls, [1000]);
  assert.equal(wallet.balance, 95);
});

test('a pending refund survives a wallet reload and is collected later', { skip }, async () => {
  // The first refund answer is "not ready", and the wait is zero, so the refund stays pending.
  const mock = mockFor({ origin: 'nofrefund', refundScript: ['early'] });
  const wallet = new CreditWallet();
  const { sleep } = sleeps();
  const result = await fetchWithCredits(PROTECTED, {
    issuer: ISSUER_OPTION, wallet, wasm, fetch: mock.fetch, admission, sleep, refundWaitSeconds: 0,
  });
  assert.equal(result.refund, 'pending');
  assert.equal(wallet.balance, 0);
  assert.equal(wallet.pendingSpends, 1);

  // The app stores the wallet and loads it again later.
  const restored = CreditWallet.fromJSON(JSON.stringify(wallet));
  mock.origin = 'fixed';
  const collected = await collectRefunds({ issuer: ISSUER_OPTION, wallet: restored, wasm, fetch: mock.fetch, sleep });
  assert.equal(collected, 1);
  assert.equal(restored.balance, 95);
  assert.equal(restored.pendingSpends, 0);
});

test('a refused spend restores the credential and reports the Origin refusal', { skip }, async () => {
  const mock = mockFor();
  const wallet = new CreditWallet();
  const { sleep } = sleeps();
  // Obtain the credential first, then refuse the spend.
  await fetchWithCredits(PROTECTED, { issuer: ISSUER_OPTION, wallet, wasm, fetch: mock.fetch, admission, sleep });
  assert.equal(wallet.balance, 95);
  mock.origin = 'refused';
  await assert.rejects(
    fetchWithCredits(PROTECTED, { issuer: ISSUER_OPTION, wallet, wasm, fetch: mock.fetch, sleep }),
    error => error instanceof FreebirdError && error.status === 401,
  );
  assert.equal(wallet.balance, 95);
  assert.equal(wallet.pendingSpends, 0);
});

test('an empty wallet needs an admission code or a standing token before anything is spent', { skip }, async () => {
  const mock = mockFor();
  const { sleep } = sleeps();
  await assert.rejects(
    fetchWithCredits(PROTECTED, { issuer: ISSUER_OPTION, wallet: new CreditWallet(), wasm, fetch: mock.fetch, sleep }),
    TypeError,
  );
  assert.equal(mock.issued, 0);
});

test('an Origin challenge for another origin is refused before admission', { skip }, async () => {
  const mock = mockFor({ originInfo: 'other.test' });
  const { sleep } = sleeps();
  await assert.rejects(
    fetchWithCredits(PROTECTED, { issuer: ISSUER_OPTION, wallet: new CreditWallet(), wasm, fetch: mock.fetch, admission, sleep }),
    error => error instanceof FreebirdError && error.stage === 'challenge',
  );
  assert.equal(mock.admissions.length, 0);
});

test('a credential from an earlier epoch is replaced before it is spent', { skip }, async () => {
  const mock = mockFor();
  const wallet = new CreditWallet();
  const { sleep } = sleeps();
  await fetchWithCredits(PROTECTED, { issuer: ISSUER_OPTION, wallet, wasm, fetch: mock.fetch, admission, sleep });
  assert.equal(wallet.balance, 95);
  mock.rollEpoch();
  const result = await fetchWithCredits(PROTECTED, {
    issuer: ISSUER_OPTION, wallet, wasm, fetch: mock.fetch, admission, sleep,
  });
  assert.equal(result.refund, 'refunded');
  assert.equal(mock.admissions.length, 2);
  assert.equal(wallet.balance, 95);
});

test('a challenge of another type is returned unchanged, and nothing is spent', async () => {
  // No wasm call is made on this path, so a stub with the module's function names is enough.
  const names = [
    'requestContext', 'creditRequest', 'finalizeCredential', 'creditBalance', 'proveSpend',
    'pendingToBytes', 'pendingFromBytes', 'finalizeRefund', 'spendNullifier', 'creditKeyId',
  ];
  const stub = Object.fromEntries(names.map(name => [name, () => { throw new Error('unused'); }]));
  const { sleep } = sleeps();
  const fetch = async () => new Response(null, {
    status: 401,
    headers: { 'WWW-Authenticate': 'PrivateToken challenge="AAAA", token-key="AAAA"' },
  });
  const result = await fetchWithCredits(PROTECTED, {
    issuer: ISSUER_OPTION, wallet: new CreditWallet(), wasm: stub, fetch, admission, sleep,
  });
  assert.equal(result.response.status, 401);
  assert.equal(result.refund, 'none');
});

// A `standing:` scope in the public-metadata extension form: total length, type 0xfb01, scope length, scope.
function scopeExtension(scope) {
  const text = Buffer.from(scope, 'ascii');
  const body = Buffer.concat([Buffer.from([0xfb, 0x01, 0, text.length]), text]);
  return b64(Buffer.concat([Buffer.from([0, body.length]), body]));
}

test('a standing token buys a credential in place of an admission code', { skip }, async () => {
  const mock = mockFor();
  const standing = { token: 'A'.repeat(472), extensions: scopeExtension('standing:pool') };
  mock.standing = authorizationHeader(standing);
  const wallet = await obtainCredential({ issuer: ISSUER_OPTION, wasm, standing, fetch: mock.fetch });
  assert.equal(wallet.balance, 100);
  assert.equal(mock.standings, 1);
  assert.equal(mock.issued, 1);
  assert.deepEqual(mock.admissions, []);
});

test('a standing token must carry a standing scope, and nothing is requested without one', { skip }, async () => {
  const mock = mockFor();
  const standing = { token: 'A'.repeat(472), extensions: scopeExtension('ballot:42') };
  await assert.rejects(
    obtainCredential({ issuer: ISSUER_OPTION, wasm, standing, fetch: mock.fetch }),
    TypeError,
  );
  assert.equal(mock.issued, 0);
  assert.equal(mock.standings, 0);
});
