// Posting `{ payload }` to `/freebird/pow/admission` exchanges a proof for an admission code
// without loading the Privacy Pass library. A scoped proof exchanges for a scoped code.
import { FreebirdError, protocolError } from './errors.mjs';
import { isAdmissionCode, parseJSON } from './protocol.mjs';
import { configure, readText, refusal, send } from './transport.mjs';

const SCOPE = /^[\x21-\x7e]{1,128}$/;
const HEX = /^[0-9a-f]+$/i;
const CHALLENGE_LIMIT = 8192;

function validateScope(scope) {
  if (scope !== undefined && (typeof scope !== 'string' || !SCOPE.test(scope))) {
    throw new TypeError('scope must be 1 to 128 visible ASCII characters with no spaces.');
  }
}

/**
 * Send one solved ALTCHA payload to obtain an admission code that can be used once.
 * The request is sent once, and the payload is kept out of error messages.
 *
 * Without `options.scope`, the result is the 43-character code, as before. With `options.scope`,
 * the payload must be a puzzle that was requested for that scope. The result is then
 * `{ admission, scope, expires? }`, where `expires` is a Unix time and is present only when the
 * code expires. The code buys one token for exactly that scope.
 */
export async function admissionFromPow(issuer, payload, options = {}) {
  if (typeof payload !== 'string' || payload.length === 0) {
    throw new TypeError('payload must be the non-empty proof-of-work result.');
  }
  const scope = options.scope;
  validateScope(scope);
  if (scope !== undefined) assertPuzzleScope(payload, scope);
  const config = configure({ ...options, issuer });
  const response = await send('admission', new URL('/freebird/pow/admission', config.origin), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ payload }),
    signal: options.signal,
  }, config);
  if (response.status !== 200) throw await refusal('admission', response);
  const text = await readText('admission', response, 1024);
  return scope === undefined ? parseAdmission('admission', text) : parseScopedAdmission(text, scope);
}

/**
 * Request a signed puzzle, solve it with a caller-supplied solver, and exchange it for admission.
 * One deadline covers the challenge request, solver, and admission exchange.
 */
export async function admissionFromPuzzle({
  issuer, solve, scope, signal, timeout, fetch, allowInsecureLoopback,
} = {}) {
  if (typeof solve !== 'function') throw new TypeError('solve must be a function.');
  validateScope(scope);
  if (signal !== undefined && !(signal instanceof AbortSignal)) {
    throw new TypeError('signal must be an AbortSignal.');
  }
  const config = configure({ issuer, timeout, fetch, allowInsecureLoopback });

  return withPuzzleDeadline(signal, config.timeout, async (active, checkAbort) => {
    const headers = { Accept: 'application/json' };
    if (scope !== undefined) headers['Freebird-Scope'] = scope;
    const response = await send('admission', new URL('/freebird/pow/challenge', config.origin), {
      method: 'GET', headers, signal: active,
    }, config);
    checkAbort();
    if (response.status !== 200) throw await refusal('admission', response);
    const text = await readText('admission', response, CHALLENGE_LIMIT);
    checkAbort();
    const challenge = parsePuzzleChallenge(text, scope);

    let solution;
    try {
      // Keep the signed challenge unchanged even if the solver modifies its input.
      const { counter, derivedKey, time } = await solve(structuredClone(challenge), { signal: active }) ?? {};
      if (Number.isSafeInteger(counter) && counter >= 0
          && typeof derivedKey === 'string' && HEX.test(derivedKey) && derivedKey.length % 2 === 0) {
        solution = { counter, derivedKey, ...(Number.isFinite(time) ? { time } : {}) };
      }
    } catch {
      // A solver's exception may include proof data; never propagate it.
    }
    checkAbort();
    if (!solution) throw protocolError('admission', 'The puzzle solver did not return a valid solution.');

    // ALTCHA v2 uses standard padded base64 of JSON, not the base64url used for admission codes.
    const bytes = new TextEncoder().encode(JSON.stringify({ challenge, solution }));
    const payload = btoa(Array.from(bytes, byte => String.fromCharCode(byte)).join(''));
    return admissionFromPow(issuer, payload, {
      scope, signal: active, timeout: config.timeout, fetch: config.fetch,
      allowInsecureLoopback: config.allowInsecureLoopback,
    });
  });
}

async function withPuzzleDeadline(callerSignal, timeout, run) {
  const deadline = new AbortController();
  const expiresAt = performance.now() + timeout;
  const signal = callerSignal ? AbortSignal.any([callerSignal, deadline.signal]) : deadline.signal;
  const abortError = () => {
    const reason = deadline.signal.aborted ? 'timeout' : 'aborted';
    return new FreebirdError(`The admission puzzle failed (${reason}).`, { stage: 'admission', reason });
  };
  const checkAbort = () => {
    // A synchronous solver may have delayed the timer callback.
    if (!signal.aborted && performance.now() >= expiresAt) deadline.abort();
    if (signal.aborted) throw abortError();
  };
  checkAbort();
  let onAbort;
  const interrupted = new Promise((_, reject) => {
    onAbort = () => reject(abortError());
    signal.addEventListener('abort', onAbort, { once: true });
  });
  const timer = setTimeout(() => deadline.abort(), timeout);
  try {
    // Passing the signal lets cooperative tasks stop; racing it also releases callers if a
    // solver or a custom fetch ignores the signal.
    const result = await Promise.race([interrupted, run(signal, checkAbort)]);
    checkAbort();
    return result;
  } finally {
    clearTimeout(timer);
    signal.removeEventListener('abort', onAbort);
  }
}

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function hasPuzzleScope(data, scope) {
  return isObject(data) && Object.keys(data).length === 1 && Object.hasOwn(data, 'scope')
    && data.scope === scope;
}

function parsePuzzleChallenge(text, scope) {
  const challenge = parseJSON(text);
  const p = challenge?.parameters;
  if (!isObject(challenge) || !isObject(p) || typeof challenge.signature !== 'string'
      || !['algorithm', 'nonce', 'salt', 'keyPrefix'].every(key => typeof p[key] === 'string')
      || !['cost', 'keyLength', 'expiresAt'].every(key => Number.isFinite(p[key]))
      || (scope !== undefined && !hasPuzzleScope(p.data, scope))) {
    throw protocolError('admission', 'Invalid puzzle challenge.');
  }
  return { parameters: p, signature: challenge.signature };
}

export function parseAdmission(stage, text) {
  const json = parseJSON(text);
  if (!json || typeof json !== 'object' || !isAdmissionCode(json.admission)) {
    throw protocolError(stage, 'Invalid admission response.');
  }
  return json.admission;
}

// The solver cannot change the scope, because the Issuer signs it into the puzzle. Checking it here
// still catches a proof that was solved for another scope before it is sent.
function assertPuzzleScope(payload, scope) {
  let data;
  try {
    data = JSON.parse(atob(payload))?.challenge?.parameters?.data;
  } catch {
    throw new TypeError('payload must be a solved proof-of-work result.');
  }
  if (!hasPuzzleScope(data, scope)) {
    throw new TypeError('payload was solved for another scope.');
  }
}

function parseScopedAdmission(text, scope) {
  const json = parseJSON(text);
  if (!json || typeof json !== 'object' || !isAdmissionCode(json.admission) || json.scope !== scope) {
    throw protocolError('admission', 'Invalid scoped admission response.');
  }
  if (json.expires === undefined) return { admission: json.admission, scope };
  if (!Number.isSafeInteger(json.expires) || json.expires <= 0 || json.expires % 3600 !== 0) {
    throw protocolError('admission', 'Invalid scoped admission expiry.');
  }
  return { admission: json.admission, scope, expires: json.expires };
}
