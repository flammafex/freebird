// Run through `scripts/test-browser-demo.py` so that this check has live TLS services and Chrome.
// Skip the check under `node --test`, which does not start those services.
import { setTimeout as delay } from 'node:timers/promises';

class CheckFailure extends Error {}
function check(condition, status) {
  if (!condition) throw new CheckFailure(status);
}

// The access status after a successful redemption, as the page shows it with `left` stored tokens.
const accessText = left => left === 0 ? 'Access granted (200). No tokens left.'
  : `Access granted (200). ${left} token${left === 1 ? '' : 's'} left.`;

async function main(debuggingPort, origin, issuer, batchArg = '1') {
  check(Number.parseInt(process.versions.node, 10) >= 26, 'Node 26+ required');
  const batch = Number(batchArg);
  check(Number.isInteger(batch) && batch >= 1 && batch <= 64, 'invalid batch size');
  const allowedOrigins = new Set([origin, issuer]);
  const protectedURL = `${origin}/private-token/protected`;
  const targets = await (await fetch(`http://127.0.0.1:${debuggingPort}/json/list`,
    { signal: AbortSignal.timeout(10_000) })).json();
  const target = targets.find(entry => entry.type === 'page' && entry.url === 'about:blank');
  check(target?.webSocketDebuggerUrl, 'Chrome page target unavailable');
  const socket = new WebSocket(target.webSocketDebuggerUrl);
  const pending = new Map();
  const requests = new Map();
  const responses = [];
  const networkErrors = [];
  const setups = new Set();
  let nextID = 0;
  let consoleErrors = 0;
  let cspErrors = 0;
  let outsideRequests = 0;
  let powWorkerCount = 0;
  let setupFailed = false;

  function send(method, params = {}, sessionId, timeout = 15_000) {
    return new Promise((resolve, reject) => {
      const id = ++nextID;
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new CheckFailure('CDP command timed out'));
      }, timeout);
      pending.set(id, { resolve, reject, timer });
      socket.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
    });
  }

  socket.addEventListener('message', event => {
    const message = JSON.parse(event.data);
    if (message.id) {
      const command = pending.get(message.id);
      if (!command) return;
      pending.delete(message.id);
      clearTimeout(command.timer);
      if (message.error) command.reject(new CheckFailure('CDP command rejected'));
      else command.resolve(message.result);
      return;
    }
    const { method, params, sessionId } = message;
    const requestKey = id => `${sessionId ?? 'page'}:${id}`;
    if (method === 'Target.attachedToTarget') {
      // Attach to dedicated workers so that the test can observe the proof-of-work code that the page starts.
      const setup = (async () => {
        const workerSession = params.sessionId;
        if (params.targetInfo.type === 'worker') {
          // Check the target URL because Chrome can omit the worker's script request from
          // `Network` events.
          const url = new URL(params.targetInfo.url);
          if (!allowedOrigins.has(url.origin) || url.username || url.password || url.search) {
            outsideRequests++;
          }
          if (url.href === `${origin}/assets/workers/pbkdf2.js`) powWorkerCount++;
        }
        await send('Runtime.enable', {}, workerSession);
        await send('Network.enable', {}, workerSession);
        await send('Runtime.runIfWaitingForDebugger', {}, workerSession);
      })().catch(() => { setupFailed = true; });
      setups.add(setup);
      setup.finally(() => setups.delete(setup));
    } else if (method === 'Network.requestWillBeSent') {
      try {
        const url = new URL(params.request.url);
        if (!allowedOrigins.has(url.origin) || url.username || url.password || url.search) {
          outsideRequests++;
        }
        // Store only the origin, path, and method so that request credentials are not retained.
        requests.set(requestKey(params.requestId),
          { url: `${url.origin}${url.pathname}`, method: params.request.method });
      } catch {
        outsideRequests++;
      }
    } else if (method === 'Network.responseReceived') {
      const request = requests.get(requestKey(params.requestId));
      if (request) {
        const headers = Object.fromEntries(Object.entries(params.response.headers)
          .map(([key, value]) => [key.toLowerCase(), value]));
        responses.push({ ...request, status: params.response.status, headers,
          tls: Boolean(params.response.securityDetails) });
      }
    } else if (method === 'Runtime.exceptionThrown'
        || (method === 'Runtime.consoleAPICalled' && ['error', 'assert'].includes(params.type))) {
      consoleErrors++;
    } else if (method === 'Log.entryAdded') {
      const entry = params.entry;
      if (entry.source === 'security') cspErrors++;
      if (entry.level === 'error') {
        // Check network errors separately because Chrome logs the challenge and replay `401`
        // responses as resource errors.
        if (entry.source === 'network') {
          networkErrors.push({ url: entry.url, expected401: /\b401\b/.test(entry.text) });
        } else {
          consoleErrors++;
        }
      }
    }
  });

  try {
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new CheckFailure('CDP connection timed out')), 10_000);
      socket.addEventListener('open', () => { clearTimeout(timer); resolve(); }, { once: true });
      socket.addEventListener('error', () => {
        clearTimeout(timer);
        reject(new CheckFailure('CDP connection failed'));
      }, { once: true });
    });
    await send('Page.enable');
    await send('Runtime.enable');
    await send('Log.enable');
    await send('Network.enable');
    await send('Network.setCacheDisabled', { cacheDisabled: true });
    await send('Target.setAutoAttach',
      { autoAttach: true, waitForDebuggerOnStart: true, flatten: true });
    await send('Page.addScriptToEvaluateOnNewDocument', { source: `
      globalThis.__freebirdE2E = { cspViolations: 0 };
      document.addEventListener('securitypolicyviolation', () => {
        globalThis.__freebirdE2E.cspViolations++;
      });
    ` });

    async function evaluate(expression) {
      const result = await send('Runtime.evaluate',
        { expression, returnByValue: true, awaitPromise: true });
      check(!result.exceptionDetails, 'page evaluation failed');
      return result.result.value;
    }

    async function waitFor(expression, label, timeout = 120_000) {
      const deadline = Date.now() + timeout;
      while (Date.now() < deadline) {
        check(!setupFailed, 'worker instrumentation failed');
        const state = await evaluate(`({
          done: Boolean(${expression}),
          failed: Boolean(document.querySelector('#flow-error:not([hidden])'))
        })`);
        check(!state.failed, `${label}: page reported failure`);
        if (state.done) return;
        await delay(100);
      }
      throw new CheckFailure(`${label}: timed out`);
    }

    const navigation = await send('Page.navigate', { url: `${origin}/` });
    check(!navigation.errorText, 'HTTPS navigation failed');
    await waitFor(`document.querySelector('#flow-status')?.textContent
      === 'Ready. Solve a proof to enter.'
      && document.querySelector('#start-button')?.disabled === false`, 'page ready', 15_000);
    check(await evaluate('isSecureContext && Boolean(crypto.subtle)'), 'not a secure context');
    if (batch === 1) {
      check(await evaluate(`(async () => {
        const { IndexedDBTokenStore, saveWallet, loadWallet, CreditWallet } =
          await import('/assets/token-store-test.js');
        const name = 'freebird-store-e2e';
        const a = new IndexedDBTokenStore({ name });
        const b = new IndexedDBTokenStore({ name });
        const match = { issuer: ${JSON.stringify(issuer)}, origin: location.origin, kinds: ['ordinary'] };
        const entry = (nonce, notAfter) => {
          const bytes = new Uint8Array(354);
          bytes[1] = 2;
          bytes[2] = nonce;
          const token = btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_');
          return { kind: 'ordinary', issuer: match.issuer, origin: match.origin, token, notAfter };
        };
        const now = Math.floor(Date.now() / 1000);
        const live = entry(1, now + 600);
        await a.put(live);
        await b.put(entry(2, now - 1));
        await saveWallet(a, new CreditWallet());
        const summaries = await b.list();
        const wallet = await loadWallet(b);
        const count = await b.count(match);
        const both = await Promise.all([a.take(match), b.take(match)]);
        const remaining = await a.list(); // The expired entry was discarded during take.
        await b.clear();
        return summaries.length === 2
          && summaries.every(summary => Object.keys(summary).sort().join() === 'issuer,kind,notAfter,origin,scope')
          && wallet instanceof CreditWallet && count === 1
          && both.filter(value => value?.token === live.token).length === 1
          && both.filter(value => value === null).length === 1
          && remaining.length === 0 && await loadWallet(a) === null;
      })()`), 'IndexedDB token store checks failed');
      console.log('browser IndexedDB store: passed');
      await evaluate("document.querySelector('#start-button').click()");
      await waitFor(`document.querySelector('#flow-status')?.textContent === 'Access granted (200).'
        && document.querySelector('#step-access')?.dataset.state === 'complete'
        && document.querySelector('#replay-button')?.disabled === false`, 'access');
      for (const step of ['solving', 'admitted', 'token', 'access']) {
        check(await evaluate(`document.querySelector('#step-${step}').dataset.state === 'complete'`),
          'incomplete browser flow');
      }
      console.log('browser demo access: 200');
    } else {
      // One solved puzzle buys `batch` tokens: the first click solves it, and each later click spends
      // a stored token. Only the click after the last stored token solves a new puzzle.
      await evaluate("document.querySelector('#start-button').click()");
      await waitFor(`document.querySelector('#flow-status')?.textContent === ${JSON.stringify(accessText(batch - 1))}
        && document.querySelector('#step-access')?.dataset.state === 'complete'
        && document.querySelector('#replay-button')?.disabled === false`, 'access');
      for (let left = batch - 2; left >= 0; left--) {
        await evaluate("document.querySelector('#start-button').click()");
        await waitFor(`document.querySelector('#flow-status')?.textContent === ${JSON.stringify(accessText(left))}`,
          'access');
      }
      await delay(250);
      const countOf = (url, method, status) => responses.filter(response => response.url === url
        && response.method === method && response.status === status).length;
      const issueURL = `${issuer}/private-token/issue`;
      const challengeURL = `${issuer}/freebird/pow/challenge`;
      check(countOf(issueURL, 'POST', 200) === 1 && countOf(challengeURL, 'GET', 200) === 1,
        'batch issuance count differs');
      check(await evaluate("document.querySelector('#start-button').textContent === 'Start again'"),
        'batch empty-store label differs');
      console.log(`browser demo batch ${batch} access: 200 x${batch} from one puzzle`);

      // The next click has no stored token left, so it solves a new puzzle and issues another batch.
      await evaluate("document.querySelector('#start-button').click()");
      await waitFor(`document.querySelector('#flow-status')?.textContent === ${JSON.stringify(accessText(batch - 1))}
        && document.querySelector('#replay-button')?.disabled === false`, 'access');
      await delay(250);
      check(countOf(issueURL, 'POST', 200) === 2 && countOf(challengeURL, 'GET', 200) === 2,
        'batch new-puzzle count differs');
      console.log(`browser demo batch ${batch} new puzzle: 200`);
    }
    await evaluate("document.querySelector('#replay-button').click()");
    await waitFor(`document.querySelector('#flow-status')?.textContent
      === 'Replay refused (401). The token was one-use.'
      && document.querySelector('#step-replay')?.dataset.state === 'complete'
      && document.querySelector('#replay-button')?.disabled === true`, 'replay', 15_000);
    console.log(batch === 1 ? 'browser demo replay: 401' : `browser demo batch ${batch} replay: 401`);
    await Promise.all([...setups]);
    // Wait briefly so that asynchronous CSP and `Log` events from the final response can arrive
    // before the checks.
    await delay(250);
    check(!setupFailed && powWorkerCount > 0, 'real PoW worker not observed');
    check(consoleErrors === 0, 'browser console/exception errors observed');
    check(cspErrors === 0 && await evaluate('__freebirdE2E.cspViolations === 0'),
      'browser CSP/security violations observed');
    check(networkErrors.every(entry => entry.url === protectedURL && entry.expected401),
      'unexpected browser resource errors');

    const documentResponse = responses.find(response => response.url === `${origin}/`);
    check(documentResponse?.status === 200 && documentResponse.tls, 'TLS document not observed');
    const headers = documentResponse.headers;
    const csp = headers['content-security-policy'] ?? '';
    check(csp.includes("default-src 'none'") && csp.includes("script-src 'self'")
      && csp.includes("style-src 'self'") && csp.includes("worker-src 'self'")
      && csp.includes(`connect-src 'self' ${issuer};`)
      && !/unsafe-inline|unsafe-eval|wasm-unsafe-eval|blob:|data:/.test(csp),
    'strict document CSP missing');
    check(headers['x-content-type-options'] === 'nosniff'
      && headers['referrer-policy'] === 'no-referrer', 'document security headers missing');
    console.log('browser demo console/CSP: passed');

    check(outsideRequests === 0, 'request outside Issuer/Origin boundary observed');
    for (const [url, method, stage] of [
      [`${issuer}/.well-known/private-token-issuer-directory`, 'GET', 'directory'],
      [`${issuer}/freebird/pow/challenge`, 'GET', 'challenge'],
      [`${issuer}/freebird/pow/admission`, 'POST', 'admission'],
      [`${issuer}/private-token/issue`, 'POST', 'issuance'],
    ]) {
      check(responses.some(response => response.url === url && response.method === method
        && response.status === 200), `required browser protocol request missing: ${stage}`);
    }
    const redemptions = responses.filter(response => response.url === protectedURL
      && response.method === 'GET').map(response => response.status);
    // Batch 1: challenge, redemption, replay. Batch N: challenge, N redemptions, a new challenge,
    // one redemption, replay.
    const expected = batch === 1 ? [401, 200, 401]
      : [401, ...Array(batch).fill(200), 401, 200, 401];
    check(JSON.stringify(redemptions) === JSON.stringify(expected), 'redemption/replay statuses differ');
    console.log('browser demo network boundary: passed');
  } finally {
    for (const command of pending.values()) clearTimeout(command.timer);
    socket.close();
  }
}

if (!process.env.NODE_TEST_CONTEXT) {
  main(...process.argv.slice(2)).catch(error => {
    // Print only fixed messages so that diagnostics do not expose credentials from exceptions,
    // URLs, console arguments, or CDP data.
    console.error(`browser demo CDP: failed; ${error instanceof CheckFailure
      ? error.message : 'browser/driver operation failed (diagnostics suppressed)'}`);
    process.exitCode = 1;
  });
}
