// Obtain one admission code per `POST` with an application key, on Node.js 22.20, 24.5, or later.
// The application server can import this module without installing any dependencies.
// The key never leaves the server: each request carries an HMAC proof of possession instead.
// Keep the key out of logs to prevent others from using it to request codes.
import { createHash, createHmac, randomBytes } from 'node:crypto';

export { verifyKeyHistory, verifyTokenOffline } from './history.mjs';
export { verifyTrustList } from './trust.mjs';

const KEY = /^fba_([a-z0-9][a-z0-9-]{0,63})\.([A-Za-z0-9_-]{43})$/;
const PROOF_WINDOW_SECONDS = 60;
const CODE = /^[A-Za-z0-9_-]{43}$/;
const TIMEOUT_MS = 10_000;
const MAX_RESPONSE_CHARS = 1024;

export class FreebirdError extends Error {
  /**
   * Keep the stage and other failure details separate from the error message.
   *
   * @param {string} message Supply fixed text that contains no sensitive data.
   * @param {{
   *   stage?: 'admission' | 'reverse' | 'credit' | 'challenge' | 'redemption',
   *   status?: number,
   *   retryAfter?: number,
   *   reason?: 'network' | 'timeout' | 'protocol' | 'http',
   * }} [details]
   */
  constructor(message, { stage, status, retryAfter, reason } = {}) {
    super(message);
    this.name = 'FreebirdError';
    this.stage = stage;
    this.status = status;
    /** If a `429` or `503` response had a valid `Retry-After` header, store the delay in seconds. */
    this.retryAfter = retryAfter;
    this.reason = reason;
  }
}

/**
 * Get the Origin's `WWW-Authenticate` value without presenting a token.
 *
 * @param {{
 *   origin: string,
 *   scope?: string,
 *   fetch?: typeof fetch,
 *   timeout?: number,
 * }} options
 *   Set `origin` to a numeric loopback HTTP origin. The timeout is in milliseconds.
 * @returns {Promise<string>}
 */
export async function fetchChallenge(options = {}) {
  const response = await requestProtected('challenge', options);
  const { status } = response;
  const challenge = status === 401 ? response.headers.get('www-authenticate') : undefined;
  if (typeof challenge !== 'string' || !/^PrivateToken /i.test(challenge) || /[\r\n]/.test(challenge)) {
    throw new FreebirdError('Invalid challenge response.', { stage: 'challenge', status, reason: 'protocol' });
  }
  return challenge;
}

/**
 * Ask the loopback Origin to verify and spend a token. A thrown error is not acceptance
 * and may mean the result is unknown. The request is never retried.
 *
 * @param {{
 *   origin: string,
 *   authorization: string,
 *   scope?: string,
 *   fetch?: typeof fetch,
 *   timeout?: number,
 * }} options
 *   Supply the client's complete `PrivateToken` Authorization value and the scope, if any.
 *   Set `origin` to a numeric loopback HTTP origin. The timeout is in milliseconds.
 * @returns {Promise<boolean>} `true` if the token was spent; `false` if the Origin refused it.
 */
export async function redeemToken(options = {}) {
  const response = await requestProtected('redemption', options);
  return response.status === 200;
}

function loopbackOrigin(value) {
  // Check the spelling before URL normalization can turn unusual IPv4 forms or paths
  // into an otherwise acceptable loopback URL.
  if (typeof value === 'string'
      && /^http:\/\/(?:127(?:\.(?:0|[1-9]\d{0,2})){3}|\[::1\])(?::[0-9]+)?\/?$/i.test(value)) {
    try {
      return new URL(value).origin;
    } catch {
      // Invalid octet or port; do not expose the URL parser's error details.
    }
  }
  throw new TypeError('The Origin must be a numeric loopback HTTP origin.');
}

async function requestProtected(stage, {
  origin, scope, authorization, fetch: fetchImpl = globalThis.fetch, timeout = TIMEOUT_MS,
}) {
  const url = new URL('/private-token/protected', loopbackOrigin(origin));
  if (scope !== undefined && (typeof scope !== 'string' || !/^[\x21-\x7e]{1,128}$/.test(scope))) {
    throw new TypeError('The scope must be 1–128 visible ASCII bytes.');
  }
  if (stage === 'redemption' && (typeof authorization !== 'string' || authorization.length > 8192
      || !/^PrivateToken\s+/i.test(authorization) || /[^\x20-\x7e]/.test(authorization))) {
    throw new TypeError('authorization must be the client\'s PrivateToken Authorization value.');
  }
  if (typeof fetchImpl !== 'function') throw new TypeError('fetch must be a function.');
  // Node timers cannot represent delays above the signed 32-bit limit.
  if (!Number.isInteger(timeout) || timeout < 1 || timeout > 2_147_483_647) {
    throw new TypeError('timeout must be a positive supported number of whole milliseconds.');
  }
  const signal = AbortSignal.timeout(timeout);

  let response;
  try {
    response = await fetchImpl(url, {
      method: 'GET',
      headers: { Accept: '*/*',
        ...(scope === undefined ? {} : { 'Freebird-Scope': scope }),
        ...(stage === 'redemption' ? { Authorization: authorization } : {}) },
      redirect: 'error',
      signal,
    });
  } catch (error) {
    // Keep only the failure category so that sensitive request details stay out of the error.
    const reason = signal.aborted || error?.name === 'TimeoutError' ? 'timeout' : 'network';
    throw new FreebirdError(`The ${stage} request failed (${reason}).`, { stage, reason });
  }

  await discard(response);
  const { status } = response;
  if (status === 200 || status === 401) return response;
  const retryAfter = status === 429 || status === 503
    ? parseRetryAfter(response.headers.get('retry-after')) : undefined;
  throw new FreebirdError(`The ${stage} request was refused.`, {
    stage, status, retryAfter, reason: 'http',
  });
}

/**
 * Prove possession of an application key to the Issuer to obtain one single-use admission code.
 * The key itself is never sent.
 *
 * @param {{
 *   issuer: string,
 *   key: string,
 *   fetch?: typeof fetch,
 *   allowInsecureLoopback?: boolean,
 *   scope?: string,
 *   expires?: number,
 * }} options
 *   Set `issuer` to an HTTPS origin with no path, query, or credentials.
 *   Set `allowInsecureLoopback` to permit `http://127.0.0.1` in tests.
 * @returns {Promise<string | { admission: string, scope: string, expires?: number }>}
 *   Unscoped requests resolve to a 43-character code; scoped requests return the admission details.
 *   Give it to one user because the code can be used once and expires after 24 hours.
 */
export async function requestAdmission({
  issuer,
  key,
  fetch: fetchImpl = globalThis.fetch,
  allowInsecureLoopback = false,
  scope,
  expires,
} = {}) {
  const origin = issuerOrigin(issuer, allowInsecureLoopback === true, fetchImpl);
  const app = parseKey(key);
  if (typeof fetchImpl !== 'function') throw new TypeError('fetch must be a function.');
  if (scope !== undefined && (typeof scope !== 'string' || !/^[\x21-\x7e]{1,128}$/.test(scope))) {
    throw new TypeError('The scope must be 1–128 visible ASCII bytes.');
  }
  if (expires !== undefined && (scope === undefined || !Number.isSafeInteger(expires)
      || expires <= 0 || expires % 3600)) throw new TypeError('Expiry requires a scope and a positive whole-hour timestamp.');

  let response;
  try {
    response = await fetchImpl(new URL('/freebird/app/admission', origin), {
      method: 'POST',
      headers: {
        Authorization: proofOf(app, '/freebird/app/admission', { scope, expires }),
        Accept: 'application/json',
        ...(scope === undefined ? {} : { 'Freebird-Scope': scope }),
        ...(expires === undefined ? {} : { 'Freebird-Expires': String(expires) }) },
      redirect: 'error',
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (error) {
    // Keep only the failure category so that sensitive request details stay out of the error message.
    const timedOut = error?.name === 'TimeoutError';
    throw new FreebirdError(`The admission request failed (${timedOut ? 'timeout' : 'network'}).`, {
      stage: 'admission', reason: timedOut ? 'timeout' : 'network',
    });
  }

  if (response.status !== 200) {
    const { status } = response;
    const retryAfter = status === 429 || status === 503
      ? parseRetryAfter(response.headers.get('retry-after')) : undefined;
    await discard(response);
    throw new FreebirdError(refusalMessage(status, response), {
      stage: 'admission', status, retryAfter, reason: 'http',
    });
  }

  let text;
  try {
    text = await response.text();
  } catch {
    throw new FreebirdError('The admission response could not be read.', {
      stage: 'admission', reason: 'network',
    });
  }
  const json = parseJSON(text);
  if (!json || typeof json !== 'object' || text.length > MAX_RESPONSE_CHARS
      || typeof json.admission !== 'string' || !CODE.test(json.admission)
       || !canonical(json.admission) || (scope !== undefined && json.scope !== scope)
       || (expires !== undefined && json.expires !== expires)
       || (json.expires !== undefined && (!Number.isSafeInteger(json.expires)
         || json.expires <= 0 || json.expires % 3600))) {
    throw new FreebirdError('Invalid admission response.', {
      stage: 'admission', status: 200, reason: 'protocol',
    });
  }
  return scope === undefined ? json.admission : {
    admission: json.admission, scope, ...(json.expires === undefined ? {} : { expires: json.expires }),
  };
}

const REVERSE_VALUE = /^"?([A-Za-z0-9_-]+={0,2})"?$/;
const MAX_REVERSE_CHARS = 32 * 1024;

/**
 * Read the reverse-flow inputs that nginx forwards to the application after the Origin has spent
 * the token: the client's `Authorization` value in `Freebird-Redeemed`, and its
 * `PrivacyPass-Reverse` request. Returns `null` when either is absent.
 *
 * @param {Headers | Record<string, string | string[] | undefined>} headers
 * @returns {{ authorization: string, request: string } | null}
 */
export function reverseFromHeaders(headers) {
  const read = name => {
    const value = typeof headers?.get === 'function' ? headers.get(name)
      : headers?.[name] ?? headers?.[name.toLowerCase()];
    return typeof value === 'string' && value.length ? value : undefined;
  };
  const authorization = read('Freebird-Redeemed');
  const request = read('PrivacyPass-Reverse');
  return authorization && request ? { authorization, request } : null;
}

/**
 * Ask the Issuer to sign the client's reverse-flow request for a token that nginx has just spent,
 * for example to refund it. Returns the exact `PrivacyPass-Reverse` response header value.
 * The Issuer trusts the application that the token came through nginx after the Origin spent it,
 * issues at most once per token, and charges the application's daily cap once per token.
 *
 * @param {{
 *   issuer: string,
 *   key: string,
 *   authorization: string,
 *   request: string,
 *   fetch?: typeof fetch,
 *   allowInsecureLoopback?: boolean,
 * }} options
 * @returns {Promise<string>}
 */
const CREDIT_SPEND = /^[0-9a-f]{64}$/;
const MAX_CREDIT_USED = 16_777_215;

/**
 * Read the anonymous-credit spend ID that nginx forwards in `Freebird-Credit-Spend` for a held spend.
 * Returns `null` when the header is absent or malformed.
 *
 * @param {Headers | Record<string, string | string[] | undefined>} headers
 * @returns {string | null}
 */
export function creditSpendFromHeaders(headers) {
  const value = typeof headers?.get === 'function' ? headers.get('Freebird-Credit-Spend')
    : headers?.['Freebird-Credit-Spend'] ?? headers?.['freebird-credit-spend'];
  return typeof value === 'string' && CREDIT_SPEND.test(value) ? value : null;
}

/**
 * Settle a held anonymous-credit spend with the number of credits the application used. The Issuer
 * returns the refund for the rest, and this returns it as the exact `PrivacyPass-Reverse` header
 * value, which the application sends back with its response. Settling again with the same `used`
 * returns the same value. A different amount is refused, and so is an amount above the charge.
 * The application key does not cap credit settlements, because the credits are the payment.
 *
 * @param {{
 *   issuer: string,
 *   key: string,
 *   spend: string,
 *   used: number,
 *   fetch?: typeof fetch,
 *   allowInsecureLoopback?: boolean,
 * }} options
 * @returns {Promise<string>} The quoted, padded base64url refund.
 */
export async function settleCredit({
  issuer,
  key,
  spend,
  used,
  fetch: fetchImpl = globalThis.fetch,
  allowInsecureLoopback = false,
} = {}) {
  const origin = issuerOrigin(issuer, allowInsecureLoopback === true, fetchImpl);
  const app = parseKey(key);
  if (typeof spend !== 'string' || !CREDIT_SPEND.test(spend)) {
    throw new TypeError('spend must be the 64-character hexadecimal spend ID from Freebird-Credit-Spend.');
  }
  if (!Number.isSafeInteger(used) || used < 0 || used > MAX_CREDIT_USED) {
    throw new TypeError(`used must be an integer from 0 to ${MAX_CREDIT_USED}.`);
  }
  if (typeof fetchImpl !== 'function') throw new TypeError('fetch must be a function.');

  const body = JSON.stringify({ spend, used });
  let response;
  try {
    response = await fetchImpl(new URL('/freebird/app/credit/settle', origin), {
      method: 'POST',
      headers: { Authorization: proofOf(app, '/freebird/app/credit/settle', { body }),
        Accept: 'application/json', 'Content-Type': 'application/json' },
      body,
      redirect: 'error',
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (error) {
    const timedOut = error?.name === 'TimeoutError';
    throw new FreebirdError(`The settlement request failed (${timedOut ? 'timeout' : 'network'}).`, {
      stage: 'credit', reason: timedOut ? 'timeout' : 'network',
    });
  }
  if (response.status !== 200) {
    const { status } = response;
    const retryAfter = status === 429 || status === 503
      ? parseRetryAfter(response.headers.get('retry-after')) : undefined;
    await discard(response);
    throw new FreebirdError(creditRefusal(status, response), {
      stage: 'credit', status, retryAfter, reason: 'http',
    });
  }
  let text;
  try {
    text = await response.text();
  } catch {
    throw new FreebirdError('The settlement response could not be read.', {
      stage: 'credit', reason: 'network',
    });
  }
  const json = parseJSON(text);
  const value = json && typeof json === 'object' ? json.refund : undefined;
  if (typeof value !== 'string' || text.length > 2 * MAX_RESPONSE_CHARS
      || !/^[A-Za-z0-9_-]+={0,2}$/.test(value) || !canonicalPadded(value)) {
    throw new FreebirdError('Invalid settlement response.', {
      stage: 'credit', status: 200, reason: 'protocol',
    });
  }
  return `"${value}"`;
}

function creditRefusal(status, response) {
  if (status === 400) return 'The settlement is malformed or uses more credits than the spend (HTTP 400).';
  if (status === 401) return keyRefusal(response);
  if (status === 404) return 'The credit spend is unknown (HTTP 404).';
  if (status === 409) return 'The spend was already settled with a different amount (HTTP 409).';
  if (status === 429) return 'The Issuer is busy (HTTP 429).';
  return `The settlement was refused (HTTP ${status}).`;
}

export async function reverseIssue({
  issuer,
  key,
  authorization,
  request,
  fetch: fetchImpl = globalThis.fetch,
  allowInsecureLoopback = false,
} = {}) {
  const origin = issuerOrigin(issuer, allowInsecureLoopback === true, fetchImpl);
  const app = parseKey(key);
  if (typeof fetchImpl !== 'function') throw new TypeError('fetch must be a function.');
  if (typeof authorization !== 'string' || !/^PrivateToken[ \t]/i.test(authorization)
      || authorization.length > MAX_REVERSE_CHARS || /[\r\n]/.test(authorization)) {
    throw new TypeError('authorization must be the client\'s PrivateToken Authorization value.');
  }
  if (typeof request !== 'string' || request.length > MAX_REVERSE_CHARS
      || !REVERSE_VALUE.test(request)) {
    throw new TypeError('request must be the client\'s PrivacyPass-Reverse value.');
  }

  const body = JSON.stringify({ authorization, request });
  let response;
  try {
    response = await fetchImpl(new URL('/freebird/app/reverse', origin), {
      method: 'POST',
      headers: { Authorization: proofOf(app, '/freebird/app/reverse', { body }),
        Accept: 'application/json', 'Content-Type': 'application/json' },
      body,
      redirect: 'error',
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (error) {
    const timedOut = error?.name === 'TimeoutError';
    throw new FreebirdError(`The reverse request failed (${timedOut ? 'timeout' : 'network'}).`, {
      stage: 'reverse', reason: timedOut ? 'timeout' : 'network',
    });
  }
  if (response.status !== 200) {
    const { status } = response;
    const retryAfter = status === 429 || status === 503
      ? parseRetryAfter(response.headers.get('retry-after')) : undefined;
    await discard(response);
    throw new FreebirdError(reverseRefusal(status, response), {
      stage: 'reverse', status, retryAfter, reason: 'http',
    });
  }
  let text;
  try {
    text = await response.text();
  } catch {
    throw new FreebirdError('The reverse response could not be read.', {
      stage: 'reverse', reason: 'network',
    });
  }
  const json = parseJSON(text);
  const value = json && typeof json === 'object' ? json.response : undefined;
  if (typeof value !== 'string' || text.length > 2 * MAX_REVERSE_CHARS
      || !/^[A-Za-z0-9_-]+={0,2}$/.test(value) || !canonicalPadded(value)) {
    throw new FreebirdError('Invalid reverse response.', {
      stage: 'reverse', status: 200, reason: 'protocol',
    });
  }
  return `"${value}"`;
}

function reverseRefusal(status, response) {
  if (status === 401) return keyRefusal(response);
  if (status === 403) return 'The redeemed token is invalid or no longer accepted (HTTP 403).';
  if (status === 409) return 'The token was already used with a different request (HTTP 409).';
  if (status === 429) return 'The Issuer is busy or the daily cap was reached (HTTP 429).';
  return `The reverse request was refused (HTTP ${status}).`;
}

function canonicalPadded(value) {
  try {
    return Buffer.from(value, 'base64url').toString('base64url')
      .padEnd(Math.ceil(value.replace(/=+$/, '').length / 4) * 4, '=') === value;
  } catch {
    return false;
  }
}

function refusalMessage(status, response) {
  if (status === 401) return keyRefusal(response);
  if (status === 429) return 'The Issuer is busy or the daily cap was reached (HTTP 429).';
  return `The admission request was refused (HTTP ${status}).`;
}

// The Issuer's nginx accepts only TLS 1.3 with hybrid post-quantum key exchange (ML-KEM with an
// elliptic curve). Node's built-in fetch offers it only when Node uses OpenSSL 3.5 or later, so
// refuse older builds with a clear message instead of a failed handshake. A supplied fetch brings
// its own TLS.
export function hasPostQuantumTls(openssl = globalThis.process?.versions?.openssl) {
  const [major, minor] = String(openssl ?? '').split('.').map(Number);
  return major > 3 || (major === 3 && minor >= 5);
}

function parseKey(key) {
  const match = typeof key === 'string' ? KEY.exec(key) : null;
  if (!match || !canonical(match[2])) throw new TypeError('The application key is malformed.');
  return { name: match[1], secret: Buffer.from(match[2], 'base64url') };
}

function lengthPrefixed(value) {
  const bytes = Buffer.from(value);
  if (bytes.length > 0xffff) throw new TypeError('A request field is too long.');
  const length = Buffer.alloc(2);
  length.writeUInt16BE(bytes.length);
  return [length, bytes];
}

// The proof covers the application, the time, a fresh nonce, the method and path, the
// Freebird-Scope and Freebird-Expires headers, and the body's SHA-256 digest, as the protocol
// contract specifies. The HMAC key is derived from the secret, which is never sent.
function proofOf({ name, secret }, path, { scope, expires, body = '' } = {}) {
  const time = Math.floor(Date.now() / 1000);
  const nonce = randomBytes(16);
  const seconds = Buffer.alloc(8);
  seconds.writeBigUInt64BE(BigInt(time));
  const header = value => value === undefined ? [Buffer.of(0)]
    : [Buffer.of(1), ...lengthPrefixed(String(value))];
  const message = Buffer.concat([
    Buffer.from('freebird-app-request-v1'), ...lengthPrefixed(name), seconds, nonce,
    ...lengthPrefixed('POST'), ...lengthPrefixed(path), ...header(scope), ...header(expires),
    createHash('sha256').update(body).digest(),
  ]);
  const macKey = createHmac('sha256', secret).update('freebird-app-mac-v1').digest();
  const mac = createHmac('sha256', macKey).update(message).digest();
  return `Freebird-App app="${name}", time="${time}", nonce="${nonce.toString('base64url')}", `
    + `mac="${mac.toString('base64url')}"`;
}

/**
 * Build the `Authorization` value that proves possession of an application key for one `POST` to
 * the Issuer, for code that sends the request itself. Pass the exact `Freebird-Scope` and
 * `Freebird-Expires` values and body that the request carries. Each value is valid once, within
 * 60 seconds of the Issuer's clock.
 *
 * @param {string} key
 * @param {{ path: string, scope?: string, expires?: number, body?: string | Uint8Array }} request
 * @returns {string}
 */
export function appAuthorization(key, { path, scope, expires, body } = {}) {
  const app = parseKey(key);
  if (typeof path !== 'string' || !path.startsWith('/freebird/app/')) {
    throw new TypeError('path must be a /freebird/app/ route.');
  }
  return proofOf(app, path, { scope, expires, body });
}

// A rejected proof is most often a clock that differs from the Issuer's.
function keyRefusal(response) {
  const date = Date.parse(response?.headers?.get?.('date') ?? '');
  const skew = Number.isFinite(date) ? Math.round((Date.now() - date) / 1000) : 0;
  if (Math.abs(skew) > PROOF_WINDOW_SECONDS) {
    return `The Issuer rejected the request proof: this server's clock is ${Math.abs(skew)} seconds `
      + `${skew > 0 ? 'ahead of' : 'behind'} the Issuer's (HTTP 401).`;
  }
  return 'The application key was rejected (HTTP 401).';
}

function issuerOrigin(value, allowInsecureLoopback, fetchImpl) {
  let url;
  try {
    url = typeof value === 'string' ? new URL(value) : undefined;
  } catch {
    url = undefined;
  }
  const secure = url?.protocol === 'https:'
    || (allowInsecureLoopback && url?.protocol === 'http:' && url.hostname === '127.0.0.1');
  if (!url || !secure || url.username || url.password || url.search || url.hash
      || url.pathname !== '/') {
    throw new TypeError('The Issuer must be an HTTPS origin without a path or credentials.');
  }
  if (url.protocol === 'https:' && fetchImpl === globalThis.fetch && !hasPostQuantumTls()) {
    throw new TypeError('This Node.js uses OpenSSL older than 3.5, which lacks the hybrid post-quantum '
      + 'TLS that the Issuer requires. Use a Node.js built with OpenSSL 3.5 or later.');
  }
  return url.origin;
}

export async function fetchKeyHistory({
  issuer, fetch: fetchImpl = globalThis.fetch, allowInsecureLoopback = false,
} = {}) {
  const origin = issuerOrigin(issuer, allowInsecureLoopback === true, fetchImpl);
  if (typeof fetchImpl !== 'function') throw new TypeError('fetch must be a function.');
  const response = await fetchImpl(new URL('/freebird/key-history', origin), {
    method: 'GET', headers: { Accept: 'application/json' },
    redirect: 'error', signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (response.status !== 200
      || response.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== 'application/json') {
    await discard(response);
    throw new Error('Invalid key history response.');
  }
  const reader = response.body?.getReader();
  if (!reader) throw new Error('Missing key history response.');
  const chunks = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > 1024 * 1024) throw new Error('Key history response too large.');
      chunks.push(value);
    }
  } finally {
    await reader.cancel();
    reader.releaseLock();
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

export async function fetchTrustList({
  issuer, fetch: fetchImpl = globalThis.fetch, allowInsecureLoopback = false,
} = {}) {
  const origin = issuerOrigin(issuer, allowInsecureLoopback === true, fetchImpl);
  if (typeof fetchImpl !== 'function') throw new TypeError('fetch must be a function.');
  const signal = AbortSignal.timeout(TIMEOUT_MS);
  let response;
  try {
    response = await fetchImpl(new URL('/freebird/exchange-sources', origin), {
      method: 'GET', headers: { Accept: 'application/json' }, redirect: 'error', signal,
    });
  } catch {
    throw new Error(signal.aborted ? 'Trust list request timed out.' : 'Trust list request failed.');
  }
  if (response.redirected || response.status !== 200
      || response.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== 'application/json') {
    await discard(response);
    throw new Error('Invalid trust list response.');
  }
  const reader = response.body?.getReader();
  if (!reader) throw new Error('Missing trust list response.');
  const chunks = [];
  let size = 0;
  try {
    for (;;) {
      let chunk;
      try {
        chunk = await reader.read();
      } catch {
        throw new Error(signal.aborted ? 'Trust list request timed out.' : 'Trust list response could not be read.');
      }
      if (chunk.done) break;
      size += chunk.value.byteLength;
      if (size > 1024 * 1024) throw new Error('Trust list response too large.');
      chunks.push(chunk.value);
    }
  } finally {
    void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)));
  } catch {
    throw new Error('Invalid trust list JSON.');
  }
}

// Require the low two bits of the final base64url character to be zero so that each 32-byte value
// has only one encoding.
function canonical(code43) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  return alphabet.indexOf(code43[42]) % 4 === 0;
}

function parseJSON(text) {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

async function discard(response) {
  try {
    await response.body?.cancel();
  } catch {
    // Ignore cancellation failures because the body may already be consumed or locked.
  }
}

// Parse `Retry-After` as seconds or an IMF-fixdate and return `undefined` for other formats.
function parseRetryAfter(value, now = Date.now()) {
  if (typeof value !== 'string') return undefined;
  const text = value.trim();
  if (/^[0-9]{1,9}$/.test(text)) return Number(text);
  if (!/^[A-Za-z]{3}, [0-9]{2} [A-Za-z]{3} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT$/.test(text)) {
    return undefined;
  }
  const when = Date.parse(text);
  return Number.isNaN(when) ? undefined : Math.max(0, Math.ceil((when - now) / 1000));
}
