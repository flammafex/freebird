import { decodePaddedBase64url } from './encoding.mjs';
import { authorizationHeader, issuerBaseURL, scopeFromExtensions, validateExpiry } from './protocol.mjs';
import { protocolError } from './errors.mjs';

// Shared by the token and credit paths without loading the Privacy Pass RSA peer.
export function validateSpendChoice({ admission, standing, exchange }, allowNone = false) {
  const count = [admission, standing, exchange].filter(value => value !== undefined).length;
  if (count > 1 || (count === 0 && !allowNone)) {
    throw new TypeError('Give exactly one of admission, standing, or exchange.');
  }
}

function validateAdmission(admission) {
  if (typeof admission !== 'string' && typeof admission !== 'function') {
    throw new TypeError('admission must be an admission code string or a function that returns one.');
  }
}

function standingAuthorization(standing) {
  try {
    const scope = scopeFromExtensions(decodePaddedBase64url(standing.extensions));
    if (!scope.startsWith('standing:')) throw new Error();
    return authorizationHeader(standing);
  } catch {
    throw new TypeError('standing must be a standing token { token, extensions } with a standing:<app> scope.');
  }
}

export function spendMethod(options, config) {
  validateSpendChoice(options);
  if (options.exchange !== undefined) {
    const { name, source, expires: exchangeExpires } = options.exchange ?? {};
    if (typeof name !== 'string' || !/^[a-z0-9][a-z0-9-]{0,63}$/.test(name) || /[\r\n]/.test(name)) {
      throw new TypeError('exchange.name must be a source name (a-z, 0-9, hyphens; up to 64 bytes).');
    }
    if (!source || typeof source !== 'object'
        || (source.admission === undefined) === (source.standing === undefined)) {
      throw new TypeError('Give exactly one of exchange.source.admission or exchange.source.standing.');
    }
    const origin = issuerBaseURL(source.issuer, config).origin;
    let standing;
    if (source.standing !== undefined) standing = standingAuthorization(source.standing);
    else validateAdmission(source.admission);
    if (exchangeExpires !== undefined && options.expires !== undefined && exchangeExpires !== options.expires) {
      throw protocolError('admission', 'Exchange expiry does not match the requested expiry.');
    }
    const expires = exchangeExpires ?? options.expires;
    if (exchangeExpires !== undefined) validateExpiry(exchangeExpires);
    return { exchange: { name, source: { origin, admission: source.admission, standing } }, expires };
  }
  if (options.standing !== undefined) {
    if (options.expires !== undefined) throw new TypeError('expires does not apply to a standing token.');
    return { standing: standingAuthorization(options.standing) };
  }
  validateAdmission(options.admission);
  return { admission: options.admission, expires: options.expires };
}

export function issuanceRefusalStage(response, exchange) {
  return exchange !== undefined && [400, 403, 429].includes(response.status) ? 'exchange' : 'issuance';
}
