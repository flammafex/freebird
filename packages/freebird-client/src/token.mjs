// Route Privacy Pass operations through `./privacypass.mjs` so that type-2 issuance and redemption
// use the same library.
import { FreebirdError, protocolError } from './errors.mjs';
import { decodePaddedBase64url, encodePaddedBase64url, equalBytes } from './encoding.mjs';
import { publicVerif, TokenChallenge, Extensions } from './privacypass.mjs';
import {
  DIRECTORY_PATH, authorizationHeader, checkChallenge, checkDirectory, isAdmissionCode,
  parseJSON, parsePrivateTokenChallenge, transportAllowed,
  expirationExtensions, validateExpiry,
} from './protocol.mjs';
import { configure, discard, readBytes, readText, refusal, send } from './transport.mjs';
import { encodeBatchRequests, parseBatchResponse } from './batch.mjs';

const DIRECTORY_ACCEPT = 'application/private-token-issuer-directory, application/json';
const DIRECTORY_LIMIT = 65536;
const TOKEN_REQUEST_LENGTH = 259;
const TOKEN_RESPONSE_LENGTH = 256;
const TOKEN_LENGTH = 354;
const FORBIDDEN_METHODS = ['CONNECT', 'TRACE', 'TRACK'];

export { authorizationHeader };

/**
 * Check the Issuer directory and Origin challenge before using an admission code to obtain
 * a Privacy Pass token.
 *
 * Rejecting an unverified challenge prevents the client from solving a proof or spending a code for it.
 * Pass `admission` as a code or as a function that returns a code. The function is called at most once.
 * Type 2 returns padded base64url; metadata returns { token, extensions } in that encoding.
 */
export async function obtainToken(challengeHeader, options = {}) {
  return (await obtain(challengeHeader, options, false))[0];
}

export async function obtainTokens(challengeHeader, options = {}) {
  if (!Number.isInteger(options.count) || options.count < 2 || options.count > 64) {
    throw new TypeError('count must be an integer from 2 to 64.');
  }
  return obtain(challengeHeader, options, true);
}

async function obtain(challengeHeader, options, batch) {
  const config = configure(options);
  const { admission } = options;
  if (typeof admission !== 'string' && typeof admission !== 'function') {
    throw new TypeError('admission must be an admission code string or a function that returns one.');
  }
  const { bytes, spki, extensions: suggested } = parsePrivateTokenChallenge(challengeHeader);
  let extensions = suggested;
  const challenge = parseChallenge(bytes);
  if (batch && extensions) {
    throw protocolError('issuance', 'Batching metadata tokens is not supported.');
  }
  if (options.expires !== undefined) {
    validateExpiry(options.expires);
    if (!extensions) throw protocolError('admission', 'Expiry requires a scoped metadata token.');
  }

  const directory = await loadDirectory(config);
  checkChallenge(challenge, spki, directory);
  notify(config, 'challenged');

  let code = typeof admission === 'function' ? await admission() : admission;
  let expires = options.expires;
  if (code && typeof code === 'object') {
    if (expires !== undefined && code.expires !== undefined && expires !== code.expires) {
      throw protocolError('admission', 'Admission expiry does not match the requested expiry.');
    }
    expires ??= code.expires;
    code = code.admission;
  }
  if (expires !== undefined) {
    if (!extensions) throw protocolError('admission', 'Expiry requires a scoped metadata token.');
    extensions = expirationExtensions(extensions, expires);
  }
  if (!isAdmissionCode(code)) throw protocolError('admission', 'The admission code is malformed.');
  notify(config, 'admitted');

  const clients = makeClients(extensions, batch ? options.count : 1);
  const responseType = batch ? 'application/private-token-generic-batch-response'
    : 'application/private-token-response';
  let issued;
  try {
    const requests = await Promise.all(clients.map(client =>
      tokenRequestBytes(client, challenge, spki, extensions?.length ?? 0)));
    const body = batch ? encodeBatchRequests(requests) : requests[0];
    issued = await send('issuance', directory.requestURL, {
      method: 'POST',
      headers: {
        'Content-Type': batch ? 'application/private-token-generic-batch-request'
          : 'application/private-token-request',
        Accept: responseType,
        'Freebird-Admission': code,
      },
      body,
    }, config);
  } finally {
    // Clear the code after the request because the Issuer may have spent it even if the request fails.
    code = undefined;
  }
  if (issued.status !== 200) throw await refusal('issuance', issued);

  if (batch && issued.headers.get('content-type')?.split(';')[0].trim() !== responseType) {
    await discard(issued);
    throw protocolError('issuance', 'Invalid generic batch response media type.');
  }
  const responseBytes = await readBytes('issuance', issued, batch ? 64 * 259 + 8 : TOKEN_RESPONSE_LENGTH);
  if (!batch && responseBytes.length !== TOKEN_RESPONSE_LENGTH) {
    throw protocolError('issuance', 'Invalid type-2 token response length.');
  }
  const responses = batch ? parseBatchResponse(responseBytes, clients.length) : [responseBytes];
  const tokens = await finalizeTokens('issuance', clients, responses, extensions, expires);
  notify(config, 'issued');
  return tokens;
}

async function loadDirectory(config) {
  const directoryURL = new URL(DIRECTORY_PATH, config.origin);
  const directoryResponse = await send('directory', directoryURL, {
    headers: { Accept: DIRECTORY_ACCEPT },
  }, config);
  if (directoryResponse.status !== 200) throw await refusal('directory', directoryResponse);
  return checkDirectory(parseJSON(await readText('directory', directoryResponse, DIRECTORY_LIMIT)),
    directoryURL.href, { allowInsecureLoopback: config.allowInsecureLoopback });
}

function makeClients(extensions, count) {
  return Array.from({ length: count }, () => extensions
    ? new publicVerif.ClientWithMetadata(publicVerif.PartiallyBlindRSAMode.PSS,
      Extensions.deserialize(Uint8Array.from(extensions)))
    : new publicVerif.Client(publicVerif.BlindRSAMode.PSS));
}

// Finalize each present response with its own blinding state and encode the results as
// presentable tokens: a string for type 2, or { token, extensions[, expires] } for type 0xDA7A.
async function finalizeTokens(stage, clients, responses, extensions, expires) {
  const tokens = [];
  for (const [i, response] of responses.entries()) {
    if (response === null) continue;
    let token;
    try {
      token = await clients[i].finalize(publicVerif.TokenResponse.deserialize(Uint8Array.from(response)));
    } catch {
      throw protocolError(stage, 'The token response could not be verified.');
    }
    const serialized = token.serialize();
    if (serialized.length !== TOKEN_LENGTH) throw protocolError(stage, 'Invalid token length.');
    const encoded = encodePaddedBase64url(serialized);
    tokens.push(extensions ? { token: encoded, extensions: encodePaddedBase64url(extensions),
      ...(expires === undefined ? {} : { expires }) } : encoded);
  }
  return tokens;
}

/**
 * If the protected URL returns a `401` with a `PrivateToken` challenge, use one admission code
 * to obtain a token and retry once.
 * The retry adds the `Authorization: PrivateToken` header.
 * A second `401` produces a `FreebirdError` with stage `'access'`.
 * Responses with other statuses are returned unchanged.
 */
export async function fetchWithToken(url, options = {}) {
  const config = configure(options);
  const target = protectedURL(url, config.allowInsecureLoopback);
  const init = requestInit(options.init);
  let token = options.token;
  if (token === undefined) {
    const first = await send('access', target, init, config);
    if (first.status !== 401) return first;
    const challenge = first.headers.get('WWW-Authenticate');
    await discard(first);

    token = await obtainToken(challenge, options);
  }
  const headers = new Headers(init.headers);
  headers.set('Authorization', authorizationHeader(token));
  const response = await send('access', target, { ...init, headers }, config);
  if (response.status === 401) {
    await discard(response);
    throw new FreebirdError('The Origin refused the token (HTTP 401).', {
      stage: 'access', status: 401, reason: 'http',
    });
  }
  return response;
}

/**
 * Like `fetchWithToken`, but also asks the application for new tokens in the same exchange
 * (draft-meunier-privacypass-reverse-flow-07 over the `PrivacyPass-Reverse` header, -http-00).
 * Resolves to `{ response, tokens }`. `tokens` is empty when the application gives nothing back.
 *
 * Options add `reverse: { count }`: 1 to 64 new type-2 tokens, or exactly 1 for a scoped token,
 * which keeps the redeemed token's scope and expiry. A stored `token` also needs the
 * `challenge` header it was obtained for. Each new token binds the same challenge as the
 * redeemed one, so a refunded hourly token is usable only while that challenge is (about an
 * hour); a fetch-ahead scoped token's fixed challenge keeps its refund valid until it expires.
 */
export async function fetchWithReverse(url, options = {}) {
  const config = configure(options);
  const count = options.reverse?.count ?? 1;
  if (!Number.isInteger(count) || count < 1 || count > 64) {
    throw new TypeError('reverse.count must be an integer from 1 to 64.');
  }
  const target = protectedURL(url, config.allowInsecureLoopback);
  const init = requestInit(options.init);
  if (init.headers.has('privacypass-reverse')) {
    throw new TypeError('init.headers must not set PrivacyPass-Reverse.');
  }
  let token = options.token;
  let challengeHeader = options.challenge;
  if (token !== undefined && typeof challengeHeader !== 'string') {
    throw new TypeError('A stored token needs the challenge header it was obtained for.');
  }
  if (token === undefined) {
    const first = await send('access', target, init, config);
    if (first.status !== 401) return { response: first, tokens: [] };
    challengeHeader = first.headers.get('WWW-Authenticate');
    await discard(first);
  }
  const { bytes, spki } = parsePrivateTokenChallenge(challengeHeader);
  const challenge = parseChallenge(bytes);
  // Check the exchange before spending an admission code on a token that cannot use it.
  if (challenge.tokenType === 55930 && count !== 1) {
    throw protocolError('reverse', 'A scoped token can be exchanged for exactly one token.');
  }
  token ??= await obtainToken(challengeHeader, options);
  const extensions = typeof token === 'object' ? decodePaddedBase64url(token.extensions) : undefined;
  if ((challenge.tokenType === 55930) !== Boolean(extensions)) {
    throw protocolError('reverse', 'The token does not match the challenge type.');
  }
  checkChallenge(challenge, spki, await loadDirectory(config));
  const clients = makeClients(extensions, count);
  const requests = await Promise.all(clients.map(client =>
    tokenRequestBytes(client, challenge, spki, extensions?.length ?? 0)));
  const reverseRequest = count > 1 ? encodeBatchRequests(requests) : requests[0];

  const headers = new Headers(init.headers);
  headers.set('Authorization', authorizationHeader(token));
  headers.set('PrivacyPass-Reverse', `"${encodePaddedBase64url(reverseRequest)}"`);
  const response = await send('access', target, { ...init, headers }, config);
  if (response.status === 401) {
    await discard(response);
    throw new FreebirdError('The Origin refused the token (HTTP 401).', {
      stage: 'access', status: 401, reason: 'http',
    });
  }
  const header = response.headers.get('PrivacyPass-Reverse');
  if (header === null) return { response, tokens: [] };
  const match = /^"?([A-Za-z0-9_-]+={0,2})"?$/.exec(header.trim());
  let responseBytes;
  try {
    responseBytes = decodePaddedBase64url(match[1]);
  } catch {
    throw protocolError('reverse', 'Malformed PrivacyPass-Reverse response.');
  }
  if (count === 1 && responseBytes.length !== TOKEN_RESPONSE_LENGTH) {
    throw protocolError('reverse', 'Invalid reverse response length.');
  }
  const responses = count > 1 ? parseBatchResponse(responseBytes, count) : [responseBytes];
  const expires = typeof token === 'object' ? token.expires : undefined;
  return { response, tokens: await finalizeTokens('reverse', clients, responses, extensions, expires) };
}

// Fetch only a challenge; do not spend the resulting token at the Origin.
export async function fetchToken(url, options = {}) {
  const config = configure(options);
  if (options.expires !== undefined) validateExpiry(options.expires);
  const response = await send('access', protectedURL(url, config.allowInsecureLoopback),
    { method: 'GET' }, config);
  const header = response.headers.get('WWW-Authenticate');
  const status = response.status;
  await discard(response);
  if (status !== 401) throw protocolError('challenge', 'Fetch-ahead requires an Origin challenge (HTTP 401).');
  if (!parsePrivateTokenChallenge(header).extensions) {
    throw protocolError('challenge', 'Fetch-ahead requires a scoped metadata token.');
  }
  return obtainToken(header, options);
}

function notify(config, stage) {
  config.onStage?.(stage);
}

function parseChallenge(bytes) {
  let challenge;
  try {
    // Copy the bytes because `TokenChallenge.deserialize` starts at offset zero in the backing buffer.
    challenge = TokenChallenge.deserialize(Uint8Array.from(bytes));
  } catch {
    throw protocolError('challenge', 'The Origin sent a malformed token challenge.');
  }
  if (!equalBytes(challenge.serialize(), bytes)) {
    throw protocolError('challenge', 'The Origin sent a non-canonical token challenge.');
  }
  // Reject unsupported token types before making a request to the Issuer.
  if (![2, 55930].includes(challenge.tokenType)) {
    throw protocolError('challenge', 'Expected an RFC 9578 type-2 challenge.');
  }
  return challenge;
}

async function tokenRequestBytes(client, challenge, spki, extensionLength = 0) {
  let request;
  try {
    request = await client.createTokenRequest(challenge, spki);
  } catch {
    throw protocolError('issuance', 'The token request could not be created.');
  }
  const body = request.serialize();
  if (body.length !== TOKEN_REQUEST_LENGTH + extensionLength) throw protocolError('issuance', 'Invalid token request length.');
  return body;
}

function protectedURL(value, allowInsecureLoopback) {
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
function requestInit(init = {}) {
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
