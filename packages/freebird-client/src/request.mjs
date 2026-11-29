// Shared request helpers for the token and credit flows. They import no Privacy Pass library, so the
// credit flow works without the type-2 peer.
import { DIRECTORY_PATH, checkDirectory, parseJSON, transportAllowed } from './protocol.mjs';
import { configure, discard, readText, refusal, send } from './transport.mjs';
import { protocolError } from './errors.mjs';

const DIRECTORY_ACCEPT = 'application/private-token-issuer-directory, application/json';
const DIRECTORY_LIMIT = 65536;
const FORBIDDEN_METHODS = ['CONNECT', 'TRACE', 'TRACK'];

export async function loadDirectory(config) {
  const directoryURL = new URL(DIRECTORY_PATH, config.origin);
  const directoryResponse = await send('directory', directoryURL, {
    headers: { Accept: DIRECTORY_ACCEPT },
  }, config);
  if (directoryResponse.status !== 200) throw await refusal('directory', directoryResponse);
  return checkDirectory(parseJSON(await readText('directory', directoryResponse, DIRECTORY_LIMIT)),
    directoryURL.href, { allowInsecureLoopback: config.allowInsecureLoopback });
}

export function protectedURL(value, allowInsecureLoopback) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new TypeError('The protected URL must be absolute.');
  }
  if (!transportAllowed(url, allowInsecureLoopback) || url.username || url.password) {
    throw new TypeError('The protected URL must use HTTPS without credentials.');
  }
  return url;
}

// Accept a string or `Uint8Array` body so that the same bytes can be sent on the retry.
export function requestInit(init = {}) {
  if (init === null || typeof init !== 'object') throw new TypeError('init must be an object.');
  const headers = new Headers(init.headers);
  if (headers.has('authorization') || headers.has('freebird-admission')) {
    throw new TypeError('init.headers must not set Authorization or Freebird-Admission.');
  }
  const body = init.body ?? undefined;
  if (body !== undefined && typeof body !== 'string' && !(body instanceof Uint8Array)) {
    throw new TypeError('init.body must be a string or Uint8Array.');
  }
  const method = (init.method ?? 'GET').toUpperCase();
  if (typeof method !== 'string' || !/^[A-Z]+$/.test(method) || FORBIDDEN_METHODS.includes(method)) {
    throw new TypeError('init.method is not allowed.');
  }
  return { method, headers, body, signal: init.signal };
}
