// Posting `{ payload }` to `/freebird/pow/admission` exchanges a proof for an admission code
// without loading the Privacy Pass library. A scoped proof exchanges for a scoped code.
import { protocolError } from './errors.mjs';
import { isAdmissionCode, parseJSON } from './protocol.mjs';
import { configure, readText, refusal, send } from './transport.mjs';

const SCOPE = /^[\x21-\x7e]{1,128}$/;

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
  if (scope !== undefined) {
    if (typeof scope !== 'string' || !SCOPE.test(scope)) {
      throw new TypeError('scope must be 1 to 128 visible ASCII characters with no spaces.');
    }
    assertPuzzleScope(payload, scope);
  }
  const config = configure({ ...options, issuer });
  const response = await send('admission', new URL('/freebird/pow/admission', config.origin), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ payload }),
  }, config);
  if (response.status !== 200) throw await refusal('admission', response);
  const text = await readText('admission', response, 1024);
  return scope === undefined ? parseAdmission('admission', text) : parseScopedAdmission(text, scope);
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
  if (!data || typeof data !== 'object' || Object.keys(data).length !== 1 || data.scope !== scope) {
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
