// Route Privacy Pass operations through `./privacypass.mjs` so that type-2 issuance and redemption
// use the same library.
import { FreebirdError, protocolError } from './errors.mjs';
import { decodePaddedBase64url, encodePaddedBase64url, equalBytes } from './encoding.mjs';
import { publicVerif, TokenChallenge, Extensions } from './privacypass.mjs';
import {
  authorizationExtensions, authorizationHeader, checkChallenge, isAdmissionCode,
  parsePrivateTokenChallenge, scopeFromExtensions, expirationExtensions, validateExpiry,
} from './protocol.mjs';
import { configure, discard, readBytes, refusal, send } from './transport.mjs';
import { loadDirectory, protectedURL, requestInit } from './request.mjs';
import { encodeBatchRequests, parseBatchResponse } from './batch.mjs';
import { refundMatches, tokenKeyId } from './token-store.mjs';
import { issuanceRefusalStage, issuanceURL, spendMethod, validateSpendChoice } from './spend.mjs';

const TOKEN_REQUEST_LENGTH = 259;
const TOKEN_RESPONSE_LENGTH = 256;
const TOKEN_LENGTH = 354;
// The same rule as the Issuer's app names, which the standing route uses in its path.
const VALID_APP_NAME = /^[a-z0-9][a-z0-9-]{0,63}$/;

export { authorizationHeader };

/**
 * Check the Issuer directory and Origin challenge before using an admission code to obtain
 * a Privacy Pass token.
 *
 * Rejecting an unverified challenge prevents the client from solving a proof or spending a code for it.
 * Pass exactly one of `admission`, `standing`, or `exchange` if no token is taken from `store`.
 * The function is called at most once.
 * Type 2 returns padded base64url; metadata returns { token, extensions } in that encoding.
 */
export async function obtainToken(challengeHeader, options = {}) {
  return (await obtain(challengeHeader, options, { lookup: true }))[0];
}

export async function obtainTokens(challengeHeader, options = {}) {
  if (!Number.isInteger(options.count) || options.count < 2 || options.count > 64) {
    throw new TypeError('count must be an integer from 2 to 64.');
  }
  return obtain(challengeHeader, options, {
    batch: true, save: true, receivedAt: options.challengeReceivedAt ?? Date.now() / 1000,
  });
}

async function obtain(challengeHeader, options, { batch, lookup, save, target, receivedAt, spend } = {}) {
  const config = configure(options);
  const store = options.store;
  validateSpendChoice(options, store !== undefined && lookup);
  if (store === undefined || !lookup) spend ??= spendMethod(options, config);
  const { bytes, spki, extensions: suggested, maxAge } = parsePrivateTokenChallenge(challengeHeader);
  let extensions = suggested;
  const challenge = parseChallenge(bytes);
  if (batch && extensions) {
    throw protocolError('issuance', 'Batching metadata tokens is not supported.');
  }
  if (options.expires !== undefined) {
    validateExpiry(options.expires);
    if (!extensions) throw protocolError('admission', 'Expiry requires a scoped metadata token.');
  }
  let match;
  if (store !== undefined && (lookup || save)) {
    match = storeMatch(config, challenge, suggested, target);
    if (lookup && match !== null) {
      for (;;) {
        const entry = await store.take(match);
        if (entry === null) break;
        if (entry.kind === 'refund' && !refundMatches(entry.challenge, match)) continue;
        notify(config, 'challenged');
        return [presentable(entry)];
      }
    }
    if (save && match === null) {
      throw protocolError('challenge', 'Token storage requires a named Origin.');
    }
    if (save && batch) hourlyDeadline(maxAge, receivedAt);
  }
  spend ??= spendMethod(options, config);
  if (spend.standing !== undefined && extensions) {
    throw protocolError('issuance', 'A standing token buys only type-2 tokens.');
  }

  const directory = await loadDirectory(config);
  checkChallenge(challenge, spki, directory);
  notify(config, 'challenged');

  let expires = spend.expires;
  let credential;
  if (spend.admission !== undefined) {
    const { admission } = spend;
    let code = typeof admission === 'function' ? await admission() : admission;
    if (code && typeof code === 'object') {
      if (expires !== undefined && code.expires !== undefined && expires !== code.expires) {
        throw protocolError('admission', 'Admission expiry does not match the requested expiry.');
      }
      expires ??= code.expires;
      code = code.admission;
    }
    if (!isAdmissionCode(code)) throw protocolError('admission', 'The admission code is malformed.');
    credential = { 'Freebird-Admission': code };
  }
  if (expires !== undefined) {
    if (!extensions) throw protocolError('admission', 'Expiry requires a scoped metadata token.');
    extensions = expirationExtensions(extensions, expires);
  }
  if (spend.standing === undefined && store !== undefined && save && expires === undefined) {
    hourlyDeadline(maxAge, receivedAt);
  }
  if (spend.admission !== undefined) notify(config, 'admitted');

  const tokens = await issueTokens(config, directory, challenge, spki, {
    extensions, expires, batch, count: batch ? options.count : 1, exchange: spend.exchange,
    authorize: async () => {
      if (spend.exchange?.native) return {};
      if (spend.exchange !== undefined) {
        const authorization = await exchangeAuthorization(config, spend.exchange);
        notify(config, 'admitted');
        return authorization;
      }
      if (spend.standing !== undefined) return { Authorization: spend.standing };
      const headers = credential;
      credential = undefined;
      return headers;
    },
  });
  let result = tokens;
  if (store !== undefined && save) {
    const summary = await saveTokens(store, tokens, match, suggested ? 'scoped' : 'ordinary',
      expires ?? hourlyDeadline(maxAge, receivedAt));
    result = batch ? tokens.length : [summary];
  }
  notify(config, 'issued');
  return result;
}

// Called only after B's directory and destination challenge match. Prepare and check the source
// request before calling the admission function, and do not store or expose the resulting token.
export async function exchangeAuthorization(config, exchange) {
  const { name, source } = exchange;
  const response = await send('exchange', new URL(`/freebird/exchange/${name}`, config.origin), {
    method: 'GET',
  }, config);
  if (response.status !== 401) throw await refusal('exchange', response);
  const header = response.headers.get('WWW-Authenticate');
  await discard(response);

  const invalid = () => protocolError('exchange', 'Invalid Issuer exchange challenge.');
  let challenge, spki;
  try {
    const parsed = parsePrivateTokenChallenge(header);
    spki = parsed.spki;
    challenge = parseChallenge(parsed.bytes);
    if (challenge.tokenType !== 2 || parsed.cost !== undefined
        || challenge.issuerName !== new URL(source.origin).host
        || challenge.originInfo?.length !== 1 || challenge.originInfo[0] !== new URL(config.origin).host) {
      throw invalid();
    }
  } catch {
    throw invalid();
  }
  const sourceConfig = { ...config, origin: source.origin };
  const directory = await loadDirectory(sourceConfig, { requireUsableKey: false });
  if (!directory.tokenKeys.some(key => equalBytes(key, spki))) throw invalid();
  const [token] = await issueTokens(sourceConfig, directory, challenge, spki, {
    count: 1, requestStage: 'exchange',
    authorize: async () => {
      if (source.standing !== undefined) return { Authorization: source.standing };
      const { admission } = source;
      let code;
      try {
        code = typeof admission === 'function' ? await admission() : admission;
      } catch {
        throw protocolError('admission', 'The source admission callback failed.');
      }
      if (!isAdmissionCode(code)) throw protocolError('admission', 'The source admission code is malformed.');
      return { 'Freebird-Admission': code };
    },
  });
  return { Authorization: authorizationHeader(token) };
}

async function issueTokens(config, directory, challenge, spki, {
  extensions, expires, batch, count, exchange, authorize, requestStage = 'issuance',
}) {
  const clients = makeClients(extensions, count);
  const responseType = batch ? 'application/private-token-generic-batch-response'
    : 'application/private-token-response';
  const requests = await Promise.all(clients.map(client =>
    tokenRequestBytes(client, challenge, spki, extensions?.length ?? 0, requestStage)));
  const body = batch ? encodeBatchRequests(requests) : requests[0];
  const issued = await send('issuance', issuanceURL(config, directory, exchange), {
    method: 'POST',
    headers: {
      'Content-Type': batch ? 'application/private-token-generic-batch-request'
        : 'application/private-token-request',
      Accept: responseType,
      ...await authorize(),
    },
    body,
  }, config);
  if (issued.status !== 200) throw await refusal(issuanceRefusalStage(issued, exchange), issued);

  if (batch && issued.headers.get('content-type')?.split(';')[0].trim() !== responseType) {
    await discard(issued);
    throw protocolError('issuance', 'Invalid generic batch response media type.');
  }
  const responseBytes = await readBytes('issuance', issued, batch ? 64 * 259 + 8 : TOKEN_RESPONSE_LENGTH);
  if (!batch && responseBytes.length !== TOKEN_RESPONSE_LENGTH) {
    throw protocolError('issuance', 'Invalid type-2 token response length.');
  }
  const responses = batch ? parseBatchResponse(responseBytes, clients.length) : [responseBytes];
  return finalizeTokens('issuance', clients, responses, extensions, expires);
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
  validateSpendChoice(options, token !== undefined || options.store !== undefined);
  if (token === undefined) {
    const spend = options.store === undefined ? spendMethod(options, config) : undefined;
    const first = await send('access', target, init, config);
    if (first.status !== 401) return first;
    const challenge = first.headers.get('WWW-Authenticate');
    await discard(first);

    [token] = await obtain(challenge, options, { lookup: true, target, spend });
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
 * Resolves to `{ response, tokens }`, or `{ response, stored }` with a store (a count, not credentials).
 *
 * Options add `reverse: { count }`: 1 to 64 new type-2 tokens, or exactly 1 for a scoped token,
 * which keeps the redeemed token's scope and expiry. A stored `token` also needs the
 * `challenge` header it was obtained for. Each new token binds the same challenge as the
 * redeemed one, so a refunded hourly token is usable only while that challenge is (about an
 * hour); a fetch-ahead scoped token's fixed challenge keeps its refund valid until it expires.
 */
export async function fetchWithReverse(url, options = {}) {
  const config = configure(options);
  const standing = options.reverse?.standing;
  let count = options.reverse?.count ?? 1;
  if (standing !== undefined) {
    if (options.reverse.count !== undefined && options.reverse.count !== 1) {
      throw new TypeError('A standing reverse request exchanges for exactly one token; reverse.count must be 1.');
    }
    if (typeof standing !== 'string' || !VALID_APP_NAME.test(standing)) {
      throw new TypeError('reverse.standing must be an application name (a-z, 0-9, hyphens; up to 64 bytes).');
    }
    count = 1;
  } else if (!Number.isInteger(count) || count < 1 || count > 64) {
    throw new TypeError('reverse.count must be an integer from 1 to 64.');
  }
  const target = protectedURL(url, config.allowInsecureLoopback);
  const init = requestInit(options.init);
  if (init.headers.has('privacypass-reverse')) {
    throw new TypeError('init.headers must not set PrivacyPass-Reverse.');
  }
  let token = options.token;
  let challengeHeader = options.challenge;
  const store = options.store;
  let receivedAt = options.challengeReceivedAt;
  if (store !== undefined && challengeHeader === undefined) challengeHeader = token?.challenge;
  if (token !== undefined && typeof challengeHeader !== 'string') {
    throw new TypeError('A stored token needs the challenge header it was obtained for.');
  }
  if (token === undefined) {
    const first = await send('access', target, init, config);
    if (first.status !== 401) {
      return store === undefined ? { response: first, tokens: [] } : { response: first, stored: 0 };
    }
    receivedAt = Date.now() / 1000;
    challengeHeader = first.headers.get('WWW-Authenticate');
    await discard(first);
  }
  const { bytes, spki, extensions: suggested, maxAge } = parsePrivateTokenChallenge(challengeHeader);
  const challenge = parseChallenge(bytes);
  // Check the exchange before spending an admission code on a token that cannot use it.
  if (challenge.tokenType === 55930 && count !== 1) {
    throw protocolError('reverse', 'A scoped token can be exchanged for exactly one token.');
  }
  // A standing challenge is checked before any admission code is spent, like the Origin's.
  const standingExchange = standing === undefined ? undefined
    : await fetchStandingChallenge(config, standing, await loadDirectory(config));
  let match;
  let refundDeadline;
  const supplied = token !== undefined;
  if (store !== undefined && standing === undefined) {
    match = storeMatch(config, challenge, suggested, target);
    if (match === null || !refundMatches(challengeHeader, match)) {
      throw protocolError('challenge', 'A stored refund requires a challenge naming the Origin.');
    }
    // A supplied hourly token is already bound to an earlier challenge. Do not restart its clock.
    if (supplied) {
      const expiry = token?.extensions === undefined ? undefined
        : authorizationExtensions(decodePaddedBase64url(token.extensions)).expires;
      refundDeadline = expiry ?? token?.notAfter;
      if (refundDeadline !== undefined && (!Number.isSafeInteger(refundDeadline) || refundDeadline < 0)) {
        throw protocolError('challenge', 'The stored token deadline is invalid.');
      }
    }
    if (refundDeadline === undefined && (supplied || challenge.tokenType === 2)) {
      refundDeadline = hourlyDeadline(maxAge, receivedAt);
    }
  }
  if (token === undefined) [token] = await obtain(challengeHeader, options);
  const extensions = typeof token === 'object' && (store === undefined || token.extensions !== undefined)
    ? decodePaddedBase64url(token.extensions) : undefined;
  if ((challenge.tokenType === 55930) !== Boolean(extensions)) {
    throw protocolError('reverse', 'The token does not match the challenge type.');
  }
  if (store !== undefined && standing === undefined && supplied) {
    const serialized = decodePaddedBase64url(typeof token === 'string' ? token : token.token);
    const digest = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', bytes));
    if (!equalBytes(digest, serialized.subarray(34, 66))) {
      throw protocolError('challenge', 'The token is bound to another challenge.');
    }
  }
  checkChallenge(challenge, spki, await loadDirectory(config));
  // The reverse request is the standing request for the standing challenge, or else a refund for
  // the redeemed challenge: the same challenge, key, and extensions as the redeemed token.
  const exchange = standingExchange ?? { challenge, spki, extensions, count };
  const clients = makeClients(exchange.extensions, exchange.count);
  const requests = await Promise.all(clients.map(client =>
    tokenRequestBytes(client, exchange.challenge, exchange.spki, exchange.extensions?.length ?? 0)));
  const reverseRequest = exchange.count > 1 ? encodeBatchRequests(requests) : requests[0];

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
  if (header === null) {
    return store === undefined ? { response, tokens: [] } : { response, stored: 0 };
  }
  const encoded = /^"?([A-Za-z0-9_-]+={0,2})"?$/.exec(header.trim());
  let responseBytes;
  try {
    responseBytes = decodePaddedBase64url(encoded?.[1]);
  } catch {
    throw protocolError('reverse', 'Malformed PrivacyPass-Reverse response.');
  }
  if (exchange.count === 1 && responseBytes.length !== TOKEN_RESPONSE_LENGTH) {
    throw protocolError('reverse', 'Invalid reverse response length.');
  }
  const responses = exchange.count > 1 ? parseBatchResponse(responseBytes, exchange.count) : [responseBytes];
  // A standing token has no expiry of its own, so it never inherits the redeemed token's.
  let expires;
  if (standing === undefined && typeof token === 'object') {
    expires = store === undefined ? token.expires : extensions && authorizationExtensions(extensions).expires;
  }
  const tokens = await finalizeTokens('reverse', clients, responses, exchange.extensions, expires);
  if (store !== undefined) {
    if (tokens.length > 0 && standing === undefined) {
      await saveTokens(store, tokens, match, 'refund',
        expires ?? refundDeadline ?? hourlyDeadline(maxAge, receivedAt), challengeHeader);
    } else if (tokens.length > 0) {
      await saveTokens(store, tokens,
        { issuer: config.origin, origin: config.origin, scope: `standing:${standing}` }, 'standing', null);
    }
    return { response, stored: tokens.length };
  }
  return { response, tokens };
}

// The standing challenge for `app`: a scoped 0xDA7A challenge with a `standing:<app>` scope and
// a key from the directory's metadata series. Failures stop before any token is redeemed.
async function fetchStandingChallenge(config, app, directory) {
  const url = new URL(`/freebird/standing/${app}`, config.origin);
  const response = await send('reverse', url, { method: 'GET' }, config);
  if (response.status !== 401) throw await refusal('reverse', response);
  const header = response.headers.get('WWW-Authenticate');
  await discard(response);
  const { bytes, spki, extensions } = parsePrivateTokenChallenge(header);
  const challenge = parseChallenge(bytes);
  if (challenge.tokenType !== 55930 || !extensions) {
    throw protocolError('challenge', 'The standing challenge must be a scoped metadata token.');
  }
  if (scopeFromExtensions(extensions) !== `standing:${app}`) {
    throw protocolError('challenge', 'The standing challenge names another scope.');
  }
  checkChallenge(challenge, spki, directory);
  return { challenge, spki, extensions, count: 1 };
}

// Fetch only a challenge; do not spend the resulting token at the Origin.
export async function fetchToken(url, options = {}) {
  const config = configure(options);
  const spend = spendMethod(options, config);
  if (options.expires !== undefined) validateExpiry(options.expires);
  const target = protectedURL(url, config.allowInsecureLoopback);
  const response = await send('access', target, { method: 'GET' }, config);
  const receivedAt = Date.now() / 1000;
  const header = response.headers.get('WWW-Authenticate');
  const status = response.status;
  await discard(response);
  if (status !== 401) throw protocolError('challenge', 'Fetch-ahead requires an Origin challenge (HTTP 401).');
  if (!parsePrivateTokenChallenge(header).extensions) {
    throw protocolError('challenge', 'Fetch-ahead requires a scoped metadata token.');
  }
  return (await obtain(header, options, { save: true, target, receivedAt, spend }))[0];
}

function storeMatch(config, challenge, extensions, target) {
  const issuer = new URL(config.origin);
  if (challenge.issuerName !== issuer.host) {
    throw protocolError('challenge', 'The challenge names a different Issuer.');
  }
  const hosts = challenge.originInfo;
  if (!hosts?.length) return null;
  if (target && !hosts.includes(target.host)) {
    throw protocolError('challenge', 'The challenge names another Origin.');
  }
  if (!target) {
    if (hosts.length !== 1) return null;
    // The wire challenge names a host, not a scheme. Prefer HTTPS except for a loopback
    // Issuer serving a loopback Origin over explicitly enabled plain HTTP.
    const scheme = issuer.protocol === 'http:' && /^127\.0\.0\.1(?::\d+)?$/.test(hosts[0])
      ? 'http:' : 'https:';
    try {
      target = protectedURL(`${scheme}//${hosts[0]}`, config.allowInsecureLoopback);
    } catch {
      throw protocolError('challenge', 'The challenge names an invalid Origin.');
    }
    if (target.host !== hosts[0]) throw protocolError('challenge', 'The challenge names an invalid Origin.');
  }
  return {
    issuer: issuer.origin,
    origin: target.origin,
    scope: extensions === undefined ? undefined : scopeFromExtensions(extensions),
    kinds: [extensions ? 'scoped' : 'ordinary', 'refund'],
  };
}

function hourlyDeadline(maxAge, receivedAt) {
  const deadline = Math.floor(receivedAt) + maxAge - 30;
  if (!Number.isFinite(receivedAt) || receivedAt < 0 || receivedAt > Date.now() / 1000
      || !Number.isSafeInteger(maxAge)
      || !Number.isSafeInteger(deadline) || deadline < 0) {
    throw protocolError('challenge', 'Token storage requires a valid max-age and challenge receipt time.');
  }
  return deadline;
}

function presentable({ token, extensions }) {
  if (extensions === undefined) return token;
  const { expires } = authorizationExtensions(decodePaddedBase64url(extensions));
  return { token, extensions, ...(expires === undefined ? {} : { expires }) };
}

async function saveTokens(store, tokens, { issuer, origin, scope }, kind, notAfter, challenge) {
  const summary = { kind, issuer, origin, scope, notAfter };
  for (const value of tokens) {
    const token = typeof value === 'string' ? value : value.token;
    const extensions = typeof value === 'string' ? undefined : value.extensions;
    await store.put({
      ...summary, token,
      ...(extensions === undefined ? {} : { extensions }),
      ...(challenge === undefined ? {} : { challenge }),
      ...(kind === 'standing' ? { keyId: tokenKeyId(token) } : {}),
    });
  }
  return summary;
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

async function tokenRequestBytes(client, challenge, spki, extensionLength = 0, stage = 'issuance') {
  let request;
  try {
    request = await client.createTokenRequest(challenge, spki);
  } catch {
    throw protocolError(stage, 'The token request could not be created.');
  }
  const body = request.serialize();
  if (body.length !== TOKEN_REQUEST_LENGTH + extensionLength) throw protocolError(stage, 'Invalid token request length.');
  return body;
}
