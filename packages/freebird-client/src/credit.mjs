// Anonymous credits (token type 0xE5AD, experimental). The WebAssembly module (`freebird-credit-wasm`)
// does the cryptography. This module moves bytes, keeps the wallet, and checks the Issuer's directory
// and each challenge before any admission code, standing token, or credit is spent.
//
// The wallet never touches storage. It mutates itself in place, so an app must persist
// `JSON.stringify(wallet)` after each call, including when a call throws.
import { FreebirdError, protocolError } from './errors.mjs';
import { decodePaddedBase64url, encodePaddedBase64url, equalBytes } from './encoding.mjs';
import {
  isAdmissionCode, parseJSON, parsePrivateTokenChallenge, parseRetryAfter,
} from './protocol.mjs';
import { configure, discard, readBytes, readText, refusal, send } from './transport.mjs';
import { loadDirectory, protectedURL, requestInit } from './request.mjs';
import { issuanceRefusalStage, issuanceURL, spendMethod, validateSpendChoice } from './spend.mjs';

export const CREDIT_TOKEN_TYPE = 0xe5ad;
const CHALLENGE_PATH = '/freebird/credit/challenge';
const REFUND_PATH = '/freebird/credit/refund';
const REQUEST_MEDIA = 'application/private-credential-request';
const RESPONSE_MEDIA = 'application/private-credential-response';
const RESPONSE_LIMIT = 1024;
const REFUND_LIMIT = 4096;
// The token header before the spend proof: the type (2 bytes), the challenge digest, and the key ID.
const TOKEN_HEADER = 66;
const MAX_COST = 16_777_215;
const MAX_BALANCE = 16_777_215;
const DEFAULT_REFUND_WAIT_SECONDS = 330;
const MAX_REFUND_WAIT_SECONDS = 3600;
const WALLET_FORMAT = 'freebird-credit-wallet/1';
// The message that the module throws when a credential is finalized under another context. It is
// the only error that the client handles by refetching the challenge.
const WRONG_CONTEXT = 'credit context does not match the challenge';
const WASM_FUNCTIONS = [
  'requestContext', 'creditRequest', 'finalizeCredential', 'creditBalance', 'proveSpend',
  'pendingToBytes', 'pendingFromBytes', 'finalizeRefund', 'spendNullifier', 'creditKeyId',
];

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

/**
 * The credential, its balance, and the spends whose refunds are not yet collected. Serialize it with
 * `JSON.stringify` for the app's own storage, and restore it with `CreditWallet.fromJSON`.
 *
 * The JSON holds secret credential bytes and pending spend state. Protect it like a session.
 * Methods that start with an underscore are for this module only.
 */
export class CreditWallet {
  #issuer = null;
  #origin = null;
  #publicKey = null;
  #keyId = null;
  #epoch = null;
  #credential = null;
  #balance = 0;
  #spends = [];

  /** The issuer name, or `null` for an empty wallet. */
  get issuer() {
    return this.#issuer;
  }

  /** The origin info that the credential was issued for, or `null`. */
  get origin() {
    return this.#origin;
  }

  /** Spendable credits. A spend that awaits its refund counts as spent until the refund arrives. */
  get balance() {
    return this.#balance;
  }

  /** The number of spends whose refunds are not yet finalized. */
  get pendingSpends() {
    return this.#spends.length;
  }

  /**
   * True when the stored credential can pay `cost` for this challenge: the same issuer, origin,
   * epoch context, and key, and enough credits.
   */
  covers(challenge, cost) {
    return this.#credential !== null && this.#balance >= cost
      && this.#issuer === challenge.issuerName && this.#origin === challenge.originInfo
      && equalBytes(this.#epoch, challenge.credentialContext) && equalBytes(this.#keyId, challenge.keyId);
  }

  toJSON() {
    return {
      format: WALLET_FORMAT,
      issuer: this.#issuer,
      origin: this.#origin,
      publicKey: encodeOrNull(this.#publicKey),
      keyId: encodeOrNull(this.#keyId),
      epochContext: encodeOrNull(this.#epoch),
      credential: encodeOrNull(this.#credential),
      balance: this.#balance,
      spends: this.#spends.map(entry => ({
        cost: entry.cost,
        token: encodeOrNull(entry.token),
        pending: encodeOrNull(entry.pending),
        previous: encodeOrNull(entry.previous),
      })),
    };
  }

  /** Restores a wallet from `JSON.stringify` output, or from the parsed object. Malformed input throws. */
  static fromJSON(value) {
    let json = value;
    if (typeof value === 'string') {
      json = parseJSON(value);
    }
    if (!json || typeof json !== 'object' || json.format !== WALLET_FORMAT) {
      throw new TypeError('The credit wallet has an unknown format.');
    }
    const wallet = new CreditWallet();
    const text = (field, required) => {
      if (field === null || field === undefined) {
        if (required) throw new TypeError('The credit wallet is incomplete.');
        return null;
      }
      if (typeof field !== 'string' || field.length === 0) throw new TypeError('The credit wallet is malformed.');
      return field;
    };
    const bytes = (field, length, required) => {
      const value = text(field, required);
      if (value === null) return null;
      const decoded = decodeBytes(value);
      if (length !== undefined && decoded.length !== length) throw new TypeError('The credit wallet is malformed.');
      return decoded;
    };
    const credential = bytes(json.credential, undefined, false);
    const required = credential !== null;
    wallet.#issuer = text(json.issuer, required);
    wallet.#origin = text(json.origin, required);
    wallet.#publicKey = bytes(json.publicKey, undefined, required);
    wallet.#keyId = bytes(json.keyId, 32, required);
    wallet.#epoch = bytes(json.epochContext, 32, required);
    wallet.#credential = credential;
    if (!Number.isSafeInteger(json.balance) || json.balance < 0 || json.balance > MAX_BALANCE) {
      throw new TypeError('The credit wallet balance is malformed.');
    }
    wallet.#balance = credential === null ? 0 : json.balance;
    if (!Array.isArray(json.spends)) throw new TypeError('The credit wallet is malformed.');
    wallet.#spends = json.spends.map(spend => {
      if (!spend || typeof spend !== 'object' || !Number.isInteger(spend.cost)
          || spend.cost < 1 || spend.cost > MAX_COST) {
        throw new TypeError('The credit wallet is malformed.');
      }
      const token = bytes(spend.token, undefined, true);
      if (token.length <= TOKEN_HEADER) throw new TypeError('The credit wallet is malformed.');
      return {
        cost: spend.cost,
        token,
        pending: bytes(spend.pending, undefined, true),
        previous: bytes(spend.previous, undefined, true),
      };
    });
    return wallet;
  }

  // Internal: the module's own state transitions.

  _credential() {
    return this.#credential;
  }

  _publicKey() {
    return this.#publicKey;
  }

  _entries() {
    return this.#spends.slice();
  }

  _adopt({ issuer, origin, publicKey, keyId, epoch, credential, balance }) {
    this.#issuer = issuer;
    this.#origin = origin;
    this.#publicKey = publicKey;
    this.#keyId = keyId;
    this.#epoch = epoch;
    this.#credential = credential;
    this.#balance = balance;
  }

  // Record a spend before the request is sent: the credential is gone until its refund is final.
  _spend(entry) {
    this.#credential = null;
    this.#balance = 0;
    this.#spends.push(entry);
  }

  // Finish a spend with the credential that the refund produced, or the previous one if the Issuer
  // never recorded the spend.
  _resolve(entry, credential, balance) {
    this.#spends = this.#spends.filter(spend => spend !== entry);
    this.#credential = credential;
    this.#balance = balance;
  }
}

/**
 * Fetch a credential for the Issuer's current epoch and key. `wasm` is the loaded module. Give
 * `admission` (a code, or a function that returns one), `standing`, or `exchange`, and
 * optionally `wallet` (a `CreditWallet`, which is created if absent). The Issuer's challenge must
 * match `expected` when that is given. For direct admission, if the credential is finalized
 * under another epoch, the challenge is fetched once more and the admission function is called again.
 *
 * The Issuer spends an admission code even when the client cannot finalize the response, so a
 * retry needs a fresh code: pass `admission` as a function.
 *
 * @returns {Promise<CreditWallet>} The wallet, which is updated in place.
 */
export async function obtainCredential(options = {}, exchangeAuthorization) {
  const config = configure(options);
  const wasm = requireWasm(options.wasm);
  const wallet = requireWallet(options.wallet ?? new CreditWallet());
  return issueCredential(config, wasm, wallet, spendMethod(options, config), exchangeAuthorization, options.expected);
}

async function issueCredential(config, wasm, wallet, spend, exchangeAuthorization, expected) {
  const authorize = creditAdmission(config, spend, exchangeAuthorization);
  for (let attempt = 1; ; attempt++) {
    const retry = await issueOnce(config, wasm, wallet, spend.exchange, authorize, expected);
    if (!retry) return wallet;
    // A retry would spend another source token and could call the source admission twice.
    if (spend.exchange !== undefined || attempt >= 2) {
      throw new FreebirdError('The credit context changed during issuance; try again later.', {
        stage: 'issuance', reason: 'protocol',
      });
    }
  }
}

/**
 * Send the request. If the Origin answers `401` with a credit challenge, check it, obtain a credential
 * if the wallet cannot pay for the cost, spend `cost` credits as a token, and retry with
 * `Authorization`. The refund comes back in `PrivacyPass-Reverse` on the response. If it does not, or the
 * response was lost, the refund is collected from the Issuer, waiting up to `refundWaitSeconds`.
 *
 * Resolves to `{ response, wallet, refund }`. `refund` is `'refunded'` when the wallet holds the new
 * balance, or `'pending'` when the spend awaits its refund (call `collectRefunds` later). `response` is `null`
 * when the response was lost. Any other response is returned unchanged.
 * Pass `admission`, `standing`, or `exchange` when the wallet may need a credential.
 */
export async function fetchWithCredits(url, options = {}, exchangeAuthorization) {
  const config = configure(options);
  const wasm = requireWasm(options.wasm);
  const wallet = requireWallet(options.wallet);
  const couldCover = wallet.balance > 0 || wallet.pendingSpends > 0;
  validateSpendChoice(options, couldCover);
  const spend = !couldCover || options.exchange !== undefined ? spendMethod(options, config) : undefined;
  const wait = refundWait(options);
  const target = protectedURL(url, config.allowInsecureLoopback);
  const init = requestInit(options.init);
  const first = await send('access', target, init, config);
  if (first.status !== 401) return { response: first, wallet, refund: 'none' };
  const challenge = creditChallengeOrNull(first.headers.get('WWW-Authenticate'));
  if (!challenge) return { response: first, wallet, refund: 'none' };
  await discard(first);

  const cost = challenge.cost;
  if (!Number.isInteger(cost) || cost < 1 || cost > MAX_COST) {
    throw protocolError('challenge', 'The Origin credit challenge names an invalid cost.');
  }
  if (!challenge.originInfo.split(',').includes(target.host)) {
    throw protocolError('challenge', 'The Origin credit challenge names another origin.');
  }
  const directory = await loadDirectory(config);
  checkCreditChallenge(challenge, directory);
  const described = await describeChallenge(challenge, wasm);

  if (!wallet.covers(described, cost) && wallet.pendingSpends > 0) {
    // A refund that is already available restores the balance without a new admission.
    await collectRefunds({ ...options, refundWaitSeconds: 0 });
  }
  if (!wallet.covers(described, cost)) {
    await issueCredential(config, wasm, wallet, spend ?? spendMethod(options, config), exchangeAuthorization, described);
  }

  const spent = fromWasm('access', () => wasm.proveSpend(wallet.issuer, wallet._credential(), cost));
  const token = concat(new Uint8Array([0xe5, 0xad]), described.digest, described.keyId, spent.proof);
  const entry = {
    cost,
    token,
    pending: fromWasm('access', () => wasm.pendingToBytes(spent.pending)),
    previous: wallet._credential(),
  };
  // The spend is recorded before the request is sent, so a lost response cannot reuse the credential.
  wallet._spend(entry);

  const headers = new Headers(init.headers);
  headers.set('Authorization', `PrivateToken token="${encodePaddedBase64url(token)}"`);
  const sleep = options.sleep ?? defaultSleep;
  let response;
  try {
    response = await send('access', target, { ...init, headers }, config);
  } catch (error) {
    // The response was lost, so ask the Issuer whether the spend was recorded.
    const outcome = await collectOne(config, wasm, wallet, entry, { wait, sleep });
    if (outcome === 'restored') throw error;
    return { response: null, wallet, refund: outcome };
  }
  const header = response.headers.get('PrivacyPass-Reverse');
  if (header !== null) {
    const refund = readReverse(header);
    if (refund) {
      try {
        finalizeOne(wasm, wallet, entry, refund);
        return { response, wallet, refund: 'refunded' };
      } catch {
        // A refund that does not finalize is collected from the Issuer below.
      }
    }
  }
  const outcome = await collectOne(config, wasm, wallet, entry, { wait, sleep });
  if (outcome === 'restored') {
    await discard(response);
    throw new FreebirdError(`The Origin refused the credit token (HTTP ${response.status}).`, {
      stage: 'access', status: response.status, reason: 'http',
    });
  }
  return { response, wallet, refund: outcome };
}

/**
 * Collect the refunds of every pending spend in the wallet, for example after a page reload.
 * Resolves to the number of refunds that were finalized. Each spend waits up to `refundWaitSeconds`.
 */
export async function collectRefunds(options = {}) {
  const config = configure(options);
  const wasm = requireWasm(options.wasm);
  const wallet = requireWallet(options.wallet);
  const wait = refundWait(options);
  const sleep = options.sleep ?? defaultSleep;
  let collected = 0;
  for (const entry of wallet._entries()) {
    if (await collectOne(config, wasm, wallet, entry, { wait, sleep }) === 'refunded') collected += 1;
  }
  return collected;
}

// Ask the Issuer for the refund of one spend. The result is `'refunded'`, `'restored'` (the Issuer never
// recorded the spend, so the previous credential is back), or `'pending'` (the refund was not ready
// within the wait).
async function collectOne(config, wasm, wallet, entry, { wait, sleep }) {
  const url = new URL(REFUND_PATH, config.origin);
  let waited = 0;
  for (;;) {
    const response = await send('refund', url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ token: encodePaddedBase64url(entry.token) }),
    }, config);
    if (response.status === 200) {
      const text = await readText('refund', response, REFUND_LIMIT);
      let refund;
      try {
        refund = decodePaddedBase64url(parseJSON(text)?.refund);
      } catch {
        throw protocolError('refund', 'The refund response is malformed.');
      }
      finalizeOne(wasm, wallet, entry, refund);
      return 'refunded';
    }
    if (response.status === 425) {
      const delay = Math.max(1, parseRetryAfter(response.headers.get('retry-after')) ?? 1);
      await discard(response);
      if (waited + delay > wait) return 'pending';
      await sleep(delay * 1000);
      waited += delay;
      continue;
    }
    if (response.status === 404) {
      await discard(response);
      const previous = entry.previous;
      wallet._resolve(entry, previous, fromWasm('refund', () => wasm.creditBalance(previous)));
      return 'restored';
    }
    throw await refusal('refund', response);
  }
}

function finalizeOne(wasm, wallet, entry, refund) {
  const proof = entry.token.subarray(TOKEN_HEADER);
  const finalized = fromWasm('refund', () => wasm.finalizeRefund(
    wallet.issuer,
    wasm.pendingFromBytes(entry.pending),
    wallet._publicKey(),
    proof,
    refund,
  ));
  wallet._resolve(entry, finalized.credential, finalized.balance);
}

// One issuance attempt. Returns `true` when the credential finalized under another context.
async function issueOnce(config, wasm, wallet, exchange, authorize, expected) {
  const directory = await loadDirectory(config);
  const issued = await fetchIssuerChallenge(config);
  checkCreditChallenge(issued, directory);
  const challenge = await describeChallenge(issued, wasm);
  if (expected !== undefined && !sameChallenge(challenge, expected)) {
    throw protocolError('challenge', "The Issuer's credit challenge does not match the Origin's.");
  }
  const { state, request } = fromWasm('issuance', () => wasm.creditRequest(
    challenge.issuerName,
    challenge.originInfo,
    challenge.credentialContext,
    challenge.keyId,
  ));
  const body = concat(new Uint8Array([0xe5, 0xad, challenge.keyId[31]]), request);
  const response = await send('issuance', issuanceURL(config, directory, exchange), {
    method: 'POST',
    headers: { 'Content-Type': REQUEST_MEDIA, Accept: RESPONSE_MEDIA, ...await authorize() },
    body,
  }, config);
  if (response.status !== 200) throw await refusal(issuanceRefusalStage(response, exchange), response);
  if (response.headers.get('content-type')?.split(';')[0].trim() !== RESPONSE_MEDIA) {
    await discard(response);
    throw protocolError('issuance', 'Invalid credit response media type.');
  }
  const bytes = await readBytes('issuance', response, RESPONSE_LIMIT);
  let finalized;
  try {
    finalized = wasm.finalizeCredential(state, challenge.publicKey, bytes);
  } catch (error) {
    if (error?.message === WRONG_CONTEXT) return true;
    throw protocolError('issuance', 'The credential response could not be verified.');
  }
  wallet._adopt({
    issuer: challenge.issuerName,
    origin: challenge.originInfo,
    publicKey: challenge.publicKey,
    keyId: challenge.keyId,
    epoch: challenge.credentialContext,
    credential: finalized.credential,
    balance: finalized.balance,
  });
  return false;
}

async function fetchIssuerChallenge(config) {
  const response = await send('challenge', new URL(CHALLENGE_PATH, config.origin), { method: 'GET' }, config);
  if (response.status !== 401) throw await refusal('challenge', response);
  const header = response.headers.get('WWW-Authenticate');
  await discard(response);
  return creditFields(parsePrivateTokenChallenge(header));
}

// A credit challenge from the Origin, or `null` for any other challenge, which the caller returns unchanged.
function creditChallengeOrNull(header) {
  let parsed;
  try {
    parsed = parsePrivateTokenChallenge(header);
  } catch {
    return null;
  }
  if (parsed.bytes[0] !== 0xe5 || parsed.bytes[1] !== 0xad) return null;
  return creditFields(parsed);
}

function creditFields(parsed) {
  const { bytes } = parsed;
  if (bytes.length < 2 || bytes[0] !== 0xe5 || bytes[1] !== 0xad) {
    throw protocolError('challenge', 'Expected an anonymous-credit challenge.');
  }
  return {
    ...parseCreditTokenChallenge(bytes),
    bytes,
    publicKey: parsed.spki,
    ...(parsed.cost === undefined ? {} : { cost: parsed.cost }),
  };
}

// Parse the TokenChallenge of draft-schlesinger-privacypass-act-01 section 7, and reject any encoding
// that does not re-encode to the same bytes. Credentials need a 32-byte credential context.
function parseCreditTokenChallenge(bytes) {
  const malformed = () => protocolError('challenge', 'The Origin sent a malformed credit challenge.');
  let offset = 2;
  const take = count => {
    if (offset + count > bytes.length) throw malformed();
    const part = bytes.slice(offset, offset + count);
    offset += count;
    return part;
  };
  const length16 = () => {
    const [high, low] = take(2);
    return (high << 8) | low;
  };
  const issuer = take(length16());
  const redemption = take(take(1)[0]);
  const origin = take(length16());
  const credential = take(take(1)[0]);
  if (offset !== bytes.length) throw malformed();
  const challenge = {
    issuerName: decodeText(issuer, malformed),
    redemptionContext: redemption,
    originInfo: decodeText(origin, malformed),
    credentialContext: credential,
  };
  if (challenge.issuerName.length === 0 || redemption.length !== 0 && redemption.length !== 32
      || credential.length !== 32) {
    throw malformed();
  }
  if (!equalBytes(serializeCreditChallenge(challenge), bytes)) throw malformed();
  return challenge;
}

function serializeCreditChallenge({ issuerName, redemptionContext, originInfo, credentialContext }) {
  const issuer = encoder.encode(issuerName);
  const origin = encoder.encode(originInfo);
  return concat(
    new Uint8Array([0xe5, 0xad]),
    u16(issuer.length), issuer,
    new Uint8Array([redemptionContext.length]), redemptionContext,
    u16(origin.length), origin,
    new Uint8Array([credentialContext.length]), credentialContext,
  );
}

function decodeText(bytes, malformed) {
  try {
    return decoder.decode(bytes);
  } catch {
    throw malformed();
  }
}

function checkCreditChallenge(challenge, directory) {
  if (challenge.issuerName !== directory.issuerHost) {
    throw protocolError('challenge', 'The challenge names a different Issuer.');
  }
  if (!directory.creditKeys.some(key => equalBytes(key, challenge.publicKey))) {
    throw protocolError('challenge', 'The token key is not in the Issuer directory.');
  }
}

// The key ID and digest that the wallet and the token use: the key ID is the module's SHA-256 of the
// key, and the digest is SHA-256 of the challenge bytes.
async function describeChallenge(challenge, wasm) {
  const keyId = Uint8Array.from(fromWasm('challenge', () => wasm.creditKeyId(challenge.publicKey)));
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', challenge.bytes));
  return { ...challenge, keyId, digest };
}

function sameChallenge(left, right) {
  return left.issuerName === right.issuerName && left.originInfo === right.originInfo
    && equalBytes(left.credentialContext, right.credentialContext) && equalBytes(left.keyId, right.keyId);
}

function creditAdmission(config, { admission, standing, exchange, expires }, exchangeAuthorization) {
  if (exchange !== undefined) {
    if (expires !== undefined) throw protocolError('admission', 'Expiry requires a scoped metadata token.');
    if (exchange.native) return async () => ({});
    if (!exchangeAuthorization) throw new TypeError('Exchange requires the main freebird-client entry point.');
    return () => exchangeAuthorization(config, exchange);
  }
  if (standing !== undefined) return async () => ({ Authorization: standing });
  return async () => {
    const code = typeof admission === 'function' ? await admission() : admission;
    if (!isAdmissionCode(code)) throw protocolError('admission', 'The admission code is malformed.');
    return { 'Freebird-Admission': code };
  };
}

function requireWasm(value) {
  if (value === null || typeof value !== 'object' || WASM_FUNCTIONS.some(name => typeof value[name] !== 'function')) {
    throw new TypeError('wasm must be the loaded freebird-credit-wasm module.');
  }
  return value;
}

function requireWallet(value) {
  if (!(value instanceof CreditWallet)) throw new TypeError('wallet must be a CreditWallet.');
  return value;
}

function refundWait(options) {
  const wait = options.refundWaitSeconds ?? DEFAULT_REFUND_WAIT_SECONDS;
  if (!Number.isInteger(wait) || wait < 0 || wait > MAX_REFUND_WAIT_SECONDS) {
    throw new TypeError(`refundWaitSeconds must be an integer from 0 to ${MAX_REFUND_WAIT_SECONDS}.`);
  }
  return wait;
}

function readReverse(value) {
  const match = /^"?([A-Za-z0-9_-]+={0,2})"?$/.exec(value.trim());
  if (!match) return undefined;
  try {
    return decodePaddedBase64url(match[1]);
  } catch {
    return undefined;
  }
}

// Call the module and turn its fixed error messages into protocol errors for the stage.
function fromWasm(stage, call) {
  try {
    return call();
  } catch (error) {
    if (error?.message === WRONG_CONTEXT) throw error;
    throw protocolError(stage, typeof error?.message === 'string' && error.message
      ? error.message : 'The credit operation failed.');
  }
}

function encodeOrNull(bytes) {
  return bytes === null ? null : encodePaddedBase64url(bytes);
}

function decodeBytes(value) {
  try {
    return decodePaddedBase64url(value);
  } catch {
    throw new TypeError('The credit wallet is malformed.');
  }
}

function concat(...parts) {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function u16(value) {
  return new Uint8Array([value >> 8, value & 0xff]);
}

function defaultSleep(milliseconds) {
  return new Promise(resolve => setTimeout(resolve, milliseconds));
}
