// Anonymous-credit client drill for `scripts/test-credits.py`. It runs the client's credit flows against
// the drill's nginx TLS listener. The HTTPS names are resolved to loopback by `node:https`, and the
// drill's CA is the only trust root. The harness prints one fixed line per passed stage and never the
// application key, credentials, or tokens. On failure it prints only the stage name.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import https from 'node:https';
import { loadCreditWasm } from '../../packages/freebird-client/test-support/credit-wasm.mjs';
import {
  CreditWallet, collectRefunds, fetchWithCredits,
} from '../../packages/freebird-client/src/credit.mjs';
import { parsePrivateTokenChallenge } from '../../packages/freebird-client/src/protocol.mjs';
import { requestAdmission } from '../../packages/freebird-server/src/index.mjs';

// Credit names carry no port, so the harness connects to the test port and sends the bare host name.
const port = Number(process.env.FREEBIRD_CREDIT_PORT);
const connect = process.env.FREEBIRD_CREDIT_CONNECT;
const appKey = process.env.FREEBIRD_CREDIT_APP_KEY;
const caPath = process.env.FREEBIRD_CREDIT_CA;
const ISSUER = 'https://issuer.test';
const APP = 'https://app.test';
const FIXED = `${APP}/credit/fixed/ballot`;
const HOLD = `${APP}/credit/hold/ballot`;
const REFUND = `/freebird/credit/refund`;

let stage = 'environment';

// A fetch that resolves the drill's names to loopback and trusts only the drill's CA. It keeps the
// Host header and SNI so that nginx selects the right server block.
function tlsFetch(input, init = {}) {
  const url = new URL(input);
  const headers = Object.fromEntries(new Headers(init.headers ?? {}));
  return new Promise((resolve, reject) => {
    const request = https.request({
      host: connect,
      port,
      method: init.method ?? 'GET',
      path: `${url.pathname}${url.search}`,
      headers: { ...headers, host: url.host },
      // `url.host` has no port here, so nginx's `(:443)?` host check applies to the test listener.
      servername: url.hostname,
      ca: readFileSync(caPath),
    }, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('error', reject);
      response.on('end', () => {
        const responseHeaders = new Headers();
        for (const [name, value] of Object.entries(response.headers)) {
          for (const item of [value].flat()) responseHeaders.append(name, item);
        }
        const payload = chunks.length ? Buffer.concat(chunks) : null;
        resolve(new Response(payload, { status: response.statusCode, headers: responseHeaders }));
      });
    });
    request.on('error', reject);
    if (init.signal) {
      init.signal.addEventListener('abort', () => request.destroy(new Error('aborted')), { once: true });
    }
    request.end(init.body);
  });
}

// The client's fetch. It records each spent token and can simulate a lost response: the access request
// reaches nginx and the Issuer, but the client gets no response, and then the refund request is lost too.
const trace = { authorizations: [], dropAccess: false, dropRefund: false };
async function fetchWithTrace(input, init = {}) {
  const url = new URL(input);
  if (url.pathname === REFUND && trace.dropRefund) {
    trace.dropRefund = false;
    throw new TypeError('refund response lost');
  }
  const authorization = new Headers(init.headers).get('authorization');
  if (authorization && url.host === 'app.test') {
    trace.authorizations.push(authorization);
    if (trace.dropAccess) {
      trace.dropAccess = false;
      const lost = await tlsFetch(input, init);
      await lost.body?.cancel();
      throw new TypeError('access response lost');
    }
  }
  return tlsFetch(input, init);
}

const admission = () => requestAdmission({ issuer: ISSUER, key: appKey, fetch: fetchWithTrace });

async function main() {
  stage = 'environment';
  assert.ok(Number.isInteger(port) && connect && appKey && caPath, 'environment');

  stage = 'wasm module';
  const loaded = await loadCreditWasm();
  assert.ok(loaded.available, 'wasm module');
  const { wasm } = loaded;
  const base = { issuer: ISSUER, wasm, admission, fetch: fetchWithTrace };

  let wallet = new CreditWallet();

  // The first request buys a credential for 100, spends 5, and takes back the rest through PrivacyPass-Reverse.
  stage = 'fixed route';
  let result = await fetchWithCredits(FIXED, { ...base, wallet });
  wallet = result.wallet;
  assert.equal(result.response.status, 200);
  assert.equal(result.refund, 'refunded');
  assert.equal(wallet.balance, 95);
  await result.response.body?.cancel();

  result = await fetchWithCredits(FIXED, { ...base, wallet });
  wallet = result.wallet;
  assert.equal(result.response.status, 200);
  assert.equal(wallet.balance, 90);
  await result.response.body?.cancel();
  console.log('credit fixed route: passed (balance 95, then 90)');

  // The first spent token is refused the second time, and the app is not reached.
  stage = 'replay';
  const [spentAuthorization] = trace.authorizations;
  assert.ok(spentAuthorization, 'no recorded token');
  const replay = await tlsFetch(FIXED, { headers: { Authorization: spentAuthorization } });
  assert.equal(replay.status, 401);
  parsePrivateTokenChallenge(replay.headers.get('www-authenticate'));
  await replay.body?.cancel();
  console.log('credit replay: refused');

  // The hold route: the Issuer holds the spend, the sidecar settles 2 of 5, and the client gets 3 back.
  stage = 'hold route';
  result = await fetchWithCredits(HOLD, { ...base, wallet });
  wallet = result.wallet;
  assert.equal(result.response.status, 200);
  assert.equal(result.refund, 'refunded');
  assert.equal(wallet.balance, 88);
  await result.response.body?.cancel();
  console.log('credit hold route: passed (balance 88)');

  // A lost response leaves the spend pending. After a reload, collectRefunds recovers the balance.
  stage = 'lost response';
  trace.dropAccess = true;
  trace.dropRefund = true;
  await assert.rejects(fetchWithCredits(FIXED, { ...base, wallet }));
  assert.equal(wallet.balance, 0);
  assert.equal(wallet.pendingSpends, 1);
  wallet = CreditWallet.fromJSON(JSON.stringify(wallet));
  const collected = await collectRefunds({ issuer: ISSUER, wasm, wallet, fetch: fetchWithTrace });
  assert.equal(collected, 1);
  assert.equal(wallet.balance, 83);
  assert.equal(wallet.pendingSpends, 0);
  console.log('credit lost response: passed (balance 83)');

  // Without a credential, nginx passes the 401 challenge through, with its cost and no-store.
  stage = 'challenge passthrough';
  const unauthenticated = await tlsFetch(FIXED);
  assert.equal(unauthenticated.status, 401);
  assert.equal(unauthenticated.headers.get('cache-control'), 'no-store');
  assert.equal(parsePrivateTokenChallenge(unauthenticated.headers.get('www-authenticate')).cost, 5);
  await unauthenticated.body?.cancel();
  console.log('credit challenge passthrough: passed');
}

// Describe a failure without response bodies, URLs, or tokens. Assertion messages hold only the
// compared statuses and balances; client errors carry their stage, reason, and HTTP status.
function describe(error) {
  if (error?.stage !== undefined) {
    return `${error.stage} ${error.reason ?? ''} ${error.status ?? ''}`.trim();
  }
  if (error instanceof assert.AssertionError) {
    return String(error.message).replace(/\s+/g, ' ').slice(0, 200);
  }
  return error?.name ?? 'error';
}

main().catch(error => {
  console.log(`credits harness: failed at ${stage} (${describe(error)})`);
  process.exitCode = 1;
});
