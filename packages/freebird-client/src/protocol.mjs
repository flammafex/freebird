// Invalid protocol data produces a `FreebirdError` with a stage. An invalid Issuer setting
// produces a `TypeError`.
// The module does not import the Privacy Pass library, so the checks can run with `node --test`.
import { protocolError } from './errors.mjs';
import { decodePaddedBase64url, equalBytes } from './encoding.mjs';

export const DIRECTORY_PATH = '/.well-known/private-token-issuer-directory';

const ADMISSION_CODE = /^[A-Za-z0-9_-]{43}$/;

// Require HTTPS unless the caller enables plain HTTP on `127.0.0.1` for tests or local development.
export function transportAllowed(url, allowInsecureLoopback = false) {
  if (url.protocol === 'https:') return true;
  return allowInsecureLoopback === true && url.protocol === 'http:' && url.hostname === '127.0.0.1';
}

export function issuerBaseURL(value, { allowInsecureLoopback = false } = {}) {
  let url;
  try {
    url = typeof value === 'string' && value.trim() ? new URL(value) : undefined;
  } catch {
    url = undefined;
  }
  if (!url || !transportAllowed(url, allowInsecureLoopback) || url.username || url.password
      || url.search || url.hash || url.pathname !== '/') {
    throw new TypeError('The Issuer must be an HTTPS origin without a path or credentials.');
  }
  return url;
}

export function parseJSON(text) {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

function decodeOr(stage, value, message) {
  try {
    return decodePaddedBase64url(value);
  } catch {
    throw protocolError(stage, message);
  }
}

// Parse one `PrivateToken` challenge so that the token request uses a single set of parameters.
// Parameter names are case-insensitive and may appear in any order.
// Reject duplicates, other schemes, and line breaks.
export function parsePrivateTokenChallenge(header) {
  if (typeof header !== 'string' || /[\r\n]/.test(header)) {
    throw protocolError('challenge', 'Missing or invalid PrivateToken challenge.');
  }
  const scheme = /^PrivateToken[ \t]+(.+)$/i.exec(header.trim());
  if (!scheme) throw protocolError('challenge', 'Expected one PrivateToken challenge.');
  const parameters = new Map();
  for (const part of scheme[1].split(',')) {
    const match = /^[ \t]*([a-z-]+)[ \t]*=[ \t]*(?:"([^"]+)"|([0-9]+))[ \t]*$/i.exec(part);
    if (!match) throw protocolError('challenge', 'Malformed PrivateToken parameter.');
    const name = match[1].toLowerCase();
    if (!['challenge', 'token-key', 'extensions', 'max-age', 'cost'].includes(name) || parameters.has(name)) {
      throw protocolError('challenge', 'Unknown or duplicate PrivateToken parameter.');
    }
    if (!['max-age', 'cost'].includes(name) && match[2] === undefined) {
      throw protocolError('challenge', 'PrivateToken binary parameters must be quoted.');
    }
    const value = match[2] ?? match[3];
    if (['max-age', 'cost'].includes(name) && !/^[0-9]+$/.test(value)) {
      throw protocolError('challenge', `Invalid PrivateToken ${name}.`);
    }
    parameters.set(name, value);
  }
  const bytes = decodeOr('challenge', parameters.get('challenge'), 'Malformed PrivateToken challenge.');
  const metadata = bytes[0] === 0xda && bytes[1] === 0x7a;
  let extensions;
  if (metadata || parameters.has('extensions')) {
    extensions = decodeOr('challenge', parameters.get('extensions'), 'Missing or malformed scope extensions.');
    scopeFromExtensions(extensions);
    if (!metadata) throw protocolError('challenge', 'Extensions require a metadata token challenge.');
  }
  // `cost` is the credits that an anonymous-credit challenge asks for (type 0xE5AD).
  const cost = parameters.has('cost') ? Number(parameters.get('cost')) : undefined;
  const maxAge = parameters.has('max-age') ? Number(parameters.get('max-age')) : undefined;
  return {
    bytes,
    spki: decodeOr('challenge', parameters.get('token-key'), 'Malformed PrivateToken token key.'),
    ...(extensions ? { extensions } : {}),
    ...(cost === undefined ? {} : { cost }),
    ...(maxAge === undefined ? {} : { maxAge }),
  };
}

export function scopeFromExtensions(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (bytes.length < 7 || bytes.length > 134 || view.getUint16(0) !== bytes.length - 2
      || view.getUint16(2) !== 0xfb01 || view.getUint16(4) !== bytes.length - 6
      || !bytes.subarray(6).every(b => b >= 0x21 && b <= 0x7e)) {
    throw protocolError('challenge', 'Expected exactly one valid Freebird scope extension.');
  }
  return new TextDecoder().decode(bytes.subarray(6));
}

export function validateExpiry(expires, now = Date.now() / 1000) {
  if (!Number.isSafeInteger(expires) || expires <= 0 || expires % 3600
      || expires <= now - 300) {
    throw protocolError('admission', 'Expiry must be a future whole-hour Unix timestamp (five-minute clock tolerance).');
  }
  return expires;
}

export function expirationExtensions(scope, expires, now = Date.now() / 1000) {
  scopeFromExtensions(scope);
  validateExpiry(expires, now);
  const bytes = new Uint8Array(scope.length + 20);
  const view = new DataView(bytes.buffer);
  view.setUint16(0, bytes.length - 2);
  view.setUint16(2, 1);
  view.setUint16(4, 16);
  view.setBigUint64(6, 3600n);
  view.setBigUint64(14, BigInt(expires));
  bytes.set(scope.subarray(2), 22);
  return bytes;
}

export function authorizationExtensions(bytes) {
  if (bytes.length >= 27 && bytes[2] === 0 && bytes[3] === 1) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const expires = view.getBigUint64(14);
    if (view.getUint16(0) !== bytes.length - 2 || view.getUint16(4) !== 16
        || view.getBigUint64(6) !== 3600n || expires <= 0n || expires % 3600n
        || expires > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw protocolError('challenge', 'Invalid expiration extension.');
    }
    const scope = new Uint8Array(bytes.length - 20);
    new DataView(scope.buffer).setUint16(0, scope.length - 2);
    scope.set(bytes.subarray(22), 2);
    return { scope: scopeFromExtensions(scope), expires: Number(expires) };
  }
  return { scope: scopeFromExtensions(bytes) };
}

// `tokenKeys` and `metadataKeys` list their own series' usable keys at `now` (Unix seconds).
// RFC 9578 Section 4 allows
// a scheduled key with a future `not-before` time before the current key, so that key is not usable yet.
export function checkDirectory(json, directoryURL, {
  allowInsecureLoopback = false, now = Date.now() / 1000, requireUsableKey = true,
} = {}) {
  const directory = new URL(directoryURL);
  if (!transportAllowed(directory, allowInsecureLoopback) || directory.username || directory.password) {
    throw protocolError('directory', 'The directory must use HTTPS without credentials.');
  }
  if (!json || typeof json !== 'object' || typeof json['issuer-request-uri'] !== 'string') {
    throw protocolError('directory', 'Invalid Issuer directory.');
  }
  // Require an absolute issuance URL on the directory's origin so that the admission code
  // is sent only to the configured Issuer.
  let requestURL;
  try {
    requestURL = new URL(json['issuer-request-uri']);
  } catch {
    throw protocolError('directory', 'The issuance URI must stay on the configured Issuer.');
  }
  if (requestURL.origin !== directory.origin || requestURL.username || requestURL.password
      || requestURL.hash) {
    throw protocolError('directory', 'The issuance URI must stay on the configured Issuer.');
  }
  if (!Array.isArray(json['token-keys'])) {
    throw protocolError('directory', 'Missing directory token keys.');
  }
  const tokenKeys = [];
  const metadataKeys = [];
  const creditKeys = [];
  for (const key of json['token-keys'].filter(key => key && [2, 55930, 58797].includes(key['token-type']))) {
    const spki = decodeOr('directory', key['token-key'], 'The directory has a malformed token key.');
    const notBefore = key['not-before'];
    if (notBefore !== undefined && !(Number.isSafeInteger(notBefore) && notBefore >= 0)) {
      throw protocolError('directory', 'The directory has a malformed not-before time.');
    }
    if (notBefore === undefined || notBefore <= now) {
      const series = { 2: tokenKeys, 55930: metadataKeys, 58797: creditKeys }[key['token-type']];
      series.push(spki);
    }
  }
  if (requireUsableKey && !tokenKeys.length && !metadataKeys.length && !creditKeys.length) {
    throw protocolError('directory', 'The directory has no usable token key.');
  }
  return { requestURL, issuerHost: directory.host, tokenKeys, metadataKeys, creditKeys };
}

export function checkChallenge(challenge, spki, directory) {
  if (![2, 55930].includes(challenge.tokenType)) {
    throw protocolError('challenge', 'Expected an RFC 9578 type-2 challenge.');
  }
  if (challenge.issuerName !== directory.issuerHost) {
    throw protocolError('challenge', 'The challenge names a different Issuer.');
  }
  const keys = challenge.tokenType === 2 ? directory.tokenKeys : directory.metadataKeys;
  if (!keys.some(key => equalBytes(key, spki))) {
    throw protocolError('challenge', 'The Origin token key is not in the Issuer directory.');
  }
}

// Check that the 43-character unpadded base64url value is the canonical encoding of a 32-byte admission code.
export function isAdmissionCode(value) {
  if (typeof value !== 'string' || !ADMISSION_CODE.test(value)) return false;
  try {
    return decodePaddedBase64url(`${value}=`).length === 32;
  } catch {
    return false;
  }
}

// Format one `PrivateToken` authorization value after checking that the type-2 token decodes to 354 bytes.
export function authorizationHeader(token) {
  const extensions = typeof token === 'object' ? token.extensions : undefined;
  token = typeof token === 'object' ? token.token : token;
  let bytes;
  try {
    bytes = decodePaddedBase64url(token);
  } catch {
    throw new TypeError('The token must be canonical padded base64url.');
  }
  if (bytes.length !== 354) throw new TypeError('The token must be a 354-byte type-2 token.');
  if (bytes[0] === 0xda && bytes[1] === 0x7a) {
    authorizationExtensions(decodePaddedBase64url(extensions));
    return `PrivateToken token="${token}", extensions="${extensions}"`;
  }
  return `PrivateToken token="${token}"`;
}

// Parse `Retry-After` as seconds or an IMF-fixdate and return `undefined` for other formats.
export function parseRetryAfter(value, now = Date.now()) {
  if (typeof value !== 'string') return undefined;
  const text = value.trim();
  if (/^[0-9]{1,9}$/.test(text)) return Number(text);
  if (!/^[A-Za-z]{3}, [0-9]{2} [A-Za-z]{3} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT$/.test(text)) {
    return undefined;
  }
  const when = Date.parse(text);
  return Number.isNaN(when) ? undefined : Math.max(0, Math.ceil((when - now) / 1000));
}
