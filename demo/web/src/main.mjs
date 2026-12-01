import 'altcha/external';
import {
  admissionFromPow, authorizationHeader, FreebirdError, MemoryTokenStore, obtainToken, obtainTokens,
} from '../../../packages/freebird-client/src/index.mjs';
import {
  accessMessage, batchSizeFromMeta, issuerBaseURL, statusMessage,
} from './helpers.mjs';

const networkError = 'Network request failed or timed out. Check HTTPS, Issuer CORS and CSP, then start again.';
const stageLabels = { directory: 'Directory', admission: 'Admission', issuance: 'Issuance' };

const startButton = document.querySelector('#start-button');
const replayButton = document.querySelector('#replay-button');
const status = document.querySelector('#flow-status');
const errorBox = document.querySelector('#flow-error');
const proofContainer = document.querySelector('#proof-container');
const protectedURL = new URL('/private-token/protected', location.origin);
let issuer;
let widget;
let replayToken; // Keep the spent token in memory for the optional replay.
let busy = false;
// Tokens from one puzzle beyond the first, kept in memory only. The Issuer sets the batch size.
const batchSize = batchSizeFromMeta(document.querySelector('meta[name="freebird-batch"]')?.content);
let store = new MemoryTokenStore();

class DemoError extends Error {}

function setStep(step, state) {
  document.querySelector(`#step-${step}`).dataset.state = state;
}

function progress(step, message, next) {
  setStep(step, 'complete');
  if (next) setStep(next, 'active');
  status.textContent = message;
}

function removeWidget() {
  widget?.reset();
  proofContainer.replaceChildren();
  widget = undefined;
}

function fail(error) {
  replayToken = undefined;
  replayButton.disabled = true;
  removeWidget();
  busy = false;
  startButton.disabled = false;
  startButton.textContent = 'Start again';
  for (const step of document.querySelectorAll('#flow-steps li[data-state="active"]')) {
    step.dataset.state = 'failed';
  }
  status.textContent = 'Stopped.';
  // Use fixed messages so that credentials in upstream errors or response bodies do not appear on the page.
  let message = 'Invalid server data or a cryptographic operation failed. Start again.';
  if (error instanceof DemoError) {
    message = error.message;
  } else if (error instanceof FreebirdError) {
    if (error.status !== undefined && stageLabels[error.stage]) {
      message = statusMessage(stageLabels[error.stage], error.status);
    } else if (error.reason === 'network' || error.reason === 'timeout') {
      message = networkError;
    } else if (error.stage === 'admission') {
      message = 'Invalid admission response. Start again.';
    }
  }
  errorBox.textContent = message;
  errorBox.hidden = false;
}

async function request(url, options = {}) {
  try {
    return await fetch(url, {
      ...options,
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
      signal: AbortSignal.timeout(30_000),
    });
  } catch {
    throw new DemoError(networkError);
  }
}

function expectStatus(response, expected, stage) {
  if (response.status !== expected) throw new DemoError(statusMessage(stage, response.status));
}

// Load the proof-of-work scripts as classic workers from the demo's own origin so that they work
// under its Content Security Policy.
for (const digest of ['SHA-256', 'SHA-384', 'SHA-512']) {
  globalThis.$altcha.algorithms.set(`PBKDF2/${digest}`,
    () => new Worker(new URL('./workers/pbkdf2.js', import.meta.url)));
  globalThis.$altcha.algorithms.set(digest,
    () => new Worker(new URL('./workers/sha.js', import.meta.url)));
}

function mountProof(resolve, reject) {
  const challengeURL = new URL('/freebird/pow/challenge', issuer);
  let proofUsed = false;
  let proofError = 'Proof-of-work failed or expired. Start again.';
  globalThis.$altcha.defaults.set({
    challenge: challengeURL.href,
    auto: 'onload',
    type: 'native',
    workers: Math.min(4, navigator.hardwareConcurrency || 2),
    debug: false,
    hideFooter: true,
    hideLogo: true,
    humanInteractionSignature: false,
    serverVerificationFields: false,
    serverVerificationTimeZone: false,
    setCookie: null,
    credentials: 'omit',
    formatError: () => 'Proof-of-work failed. Start again.',
    fetch: async (url, options) => {
      try {
        if (new URL(url).href !== challengeURL.href
            || (options?.method && options.method !== 'GET')) {
          throw new DemoError('Unexpected proof-of-work endpoint.');
        }
        const response = await request(url, options);
        expectStatus(response, 200, 'Proof-of-work');
        return response;
      } catch (error) {
        proofError = error instanceof DemoError ? error.message : proofError;
        throw new Error(proofError); // Use fixed text to keep request details out of widget diagnostics.
      }
    },
  });
  widget = document.createElement('altcha-widget');
  widget.id = 'pow-widget';
  widget.addEventListener('statechange', event => {
    if (proofUsed) return;
    if (event.detail.state === 'verifying') {
      status.textContent = 'Solving proof-of-work in your browser…';
      document.querySelector('#step-solving').dataset.state = 'active';
    } else if (['error', 'expired'].includes(event.detail.state)) {
      proofUsed = true;
      reject(new DemoError(proofError));
    }
  });
  widget.addEventListener('verified', event => {
    if (proofUsed) return;
    proofUsed = true;
    const payload = event.detail.payload;
    removeWidget();
    resolve(payload);
  });
  proofContainer.append(widget);
}

async function solveForAdmission() {
  status.textContent = 'Solving proof-of-work in your browser…';
  const payload = await new Promise(mountProof);
  if (typeof payload !== 'string' || !payload) throw new DemoError('Missing proof-of-work result. Start again.');
  progress('solving', 'Proof solved. Requesting admission…', 'admitted');
  const admission = await admissionFromPow(issuer.origin, payload);
  progress('admitted', 'Admitted. Obtaining a Privacy Pass token…', 'token');
  return admission;
}

// Redeem one token. The caller has already removed it from the store, so a refused token is
// discarded and never retried.
async function redeem(token) {
  const redemption = await request(protectedURL, {
    headers: { Authorization: authorizationHeader(token) },
  });
  expectStatus(redemption, 200, 'Access');
  // Discard the body so that HTML from the protected resource cannot run on this page.
  await redemption.body?.cancel();
  replayToken = token;
}

async function finishAccess(tokens, match) {
  const left = await tokens.count(match);
  progress('access', accessMessage(batchSize, left));
  busy = false;
  replayButton.disabled = false;
  startButton.disabled = false;
  startButton.textContent = left > 0 ? 'Use next token' : 'Start again';
}

async function start() {
  if (busy) return;
  busy = true;
  replayToken = undefined;
  startButton.disabled = true;
  replayButton.disabled = true;
  errorBox.hidden = true;
  removeWidget();
  const tokens = store;
  const match = { issuer: issuer.origin, origin: protectedURL.origin, kinds: ['ordinary'] };
  const stored = await tokens.take(match);
  if (stored !== null) {
    // A token from the puzzle already solved: no proof, admission, or challenge is needed.
    setStep('access', 'active');
    status.textContent = 'Requesting the protected page with a stored token…';
    await redeem(stored.token);
    await finishAccess(tokens, match);
    return;
  }
  for (const step of document.querySelectorAll('#flow-steps li')) step.dataset.state = 'waiting';
  setStep('solving', 'active');
  status.textContent = 'Loading the Issuer directory and Origin challenge…';

  const originResponse = await request(protectedURL);
  expectStatus(originResponse, 401, 'Origin challenge');
  const challengeReceivedAt = Date.now() / 1000;
  const challengeHeader = originResponse.headers.get('WWW-Authenticate');
  await originResponse.body?.cancel();
  // Pass `solveForAdmission` as a callback so that the browser solves a proof only after
  // the challenge and directory are validated. One solved proof buys `batchSize` tokens.
  const options = { issuer: issuer.origin, admission: solveForAdmission };
  let first;
  if (batchSize > 1) {
    const count = await obtainTokens(challengeHeader, {
      ...options, count: batchSize, store: tokens, challengeReceivedAt,
    });
    if (count === 0) throw new DemoError('No token was issued. Start again.');
    first = (await tokens.take(match))?.token;
    if (first === undefined) throw new DemoError(statusMessage('Access', 401));
  } else {
    first = await obtainToken(challengeHeader, options);
  }
  progress('token', 'Token obtained. Requesting the protected page…', 'access');
  await redeem(first);
  await finishAccess(tokens, match);
}

async function tryReplay() {
  if (busy || !replayToken) return;
  busy = true;
  startButton.disabled = true;
  replayButton.disabled = true;
  setStep('replay', 'active');
  status.textContent = 'Trying the spent token once more…';
  let response;
  try {
    response = await request(protectedURL, {
      headers: { Authorization: authorizationHeader(replayToken) },
    });
  } finally {
    replayToken = undefined;
  }
  await response.body?.cancel();
  if (response.status !== 401) {
    throw new DemoError(response.status === 200
      ? 'Replay unexpectedly accepted (200). Check the Origin replay protection.'
      : statusMessage('Replay', response.status));
  }
  progress('replay', 'Replay refused (401). The token was one-use.');
  busy = false;
  startButton.disabled = false;
}

startButton.addEventListener('click', () => start().catch(fail));
replayButton.addEventListener('click', () => tryReplay().catch(fail));
// Clear the token on `pagehide` so that it is not retained if the page enters the back-forward cache.
window.addEventListener('pagehide', () => {
  replayToken = undefined;
  const oldStore = store;
  store = new MemoryTokenStore();
  void oldStore.clear();
  startButton.textContent = 'Start again';
  replayButton.disabled = true;
});

try {
  issuer = issuerBaseURL(document.querySelector('meta[name="freebird-issuer"]')?.content);
  if (!globalThis.isSecureContext || !globalThis.crypto?.subtle) {
    throw new Error('This demo requires HTTPS and browser Web Crypto.');
  }
  status.textContent = 'Ready. Solve a proof to enter.';
  startButton.disabled = false;
} catch (error) {
  errorBox.textContent = error.message;
  errorBox.hidden = false;
  status.textContent = 'Configuration required.';
}
