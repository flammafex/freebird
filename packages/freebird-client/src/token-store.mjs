import { FreebirdError } from './errors.mjs';
import { decodePaddedBase64url } from './encoding.mjs';
import {
  authorizationExtensions, issuerBaseURL, parsePrivateTokenChallenge, scopeFromExtensions,
} from './protocol.mjs';
import { configure, discard, readText, send } from './transport.mjs';
import { CreditWallet } from './credit.mjs';

const KINDS = ['ordinary', 'scoped', 'standing', 'refund'];
const STANDING_SCOPE = /^standing:[a-z0-9][a-z0-9-]{0,63}$/;
const HISTORY_FORMAT = 'freebird-key-history-v1';
const HISTORY_LIMIT = 4 * 1024 * 1024;
const HISTORY_GRACE = 86_400;
const nowSeconds = () => Date.now() / 1000;
const valid = (entry, now) => entry.notAfter === null || entry.notAfter > now;
const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
const sha256 = async bytes => new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', bytes));

/** @typedef {{kind: 'ordinary'|'scoped'|'standing'|'refund', issuer: string, origin: string,
 * scope?: string, token: string, extensions?: string, challenge?: string,
 * notAfter: number|null, keyId?: string}} StoredToken */

export function storageError(message = 'The token store operation failed.') {
  return new FreebirdError(message, { stage: 'storage' });
}

function normalizeOrigin(value) {
  // This normalizes data only; every network request separately checks the transport options.
  return issuerBaseURL(value, { allowInsecureLoopback: true }).origin;
}

export function tokenKeyId(token) {
  // token_type + nonce + challenge_digest precede the 32-byte token_key_id.
  return hex(decodePaddedBase64url(token).subarray(66, 98));
}

// The refund's bound challenge must name the same parties, type and scope as the entry.
// Read the challenge framing without loading the optional RSA peer in the store backends.
export function refundMatches(header, { issuer, origin, scope }) {
  try {
    const { bytes, extensions } = parsePrivateTokenChallenge(header);
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const issuerEnd = 4 + view.getUint16(2);
    const contextLength = view.getUint8(issuerEnd);
    const originStart = issuerEnd + 1 + contextLength + 2;
    const originLength = view.getUint16(originStart - 2);
    const decode = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
    return [0, 32].includes(contextLength) && originStart + originLength === bytes.length
      && view.getUint16(0) === (scope === undefined ? 2 : 55930)
      && decode.decode(bytes.subarray(4, issuerEnd)) === new URL(issuer).host
      && decode.decode(bytes.subarray(originStart)).split(',').includes(new URL(origin).host)
      && (extensions === undefined ? undefined : scopeFromExtensions(extensions)) === scope;
  } catch {
    return false;
  }
}

/** Return a validated copy, dropping any fields outside the stored format. */
export function storedEntry(entry) {
  try {
    const { kind, scope, token, extensions, challenge, notAfter, keyId } = entry;
    const issuer = normalizeOrigin(entry.issuer);
    const origin = normalizeOrigin(entry.origin);
    const bytes = decodePaddedBase64url(token);
    if (!KINDS.includes(kind) || bytes.length !== 354) throw new Error();
    const type = bytes[0] * 256 + bytes[1];
    if (type === 2) {
      if (!['ordinary', 'refund'].includes(kind) || scope !== undefined || extensions !== undefined) {
        throw new Error();
      }
    } else if (type === 55930) {
      const metadata = authorizationExtensions(decodePaddedBase64url(extensions));
      if (kind === 'ordinary' || metadata.scope !== scope
          || (metadata.expires !== undefined && metadata.expires !== notAfter)
          || (kind === 'standing' && !STANDING_SCOPE.test(scope))) throw new Error();
    } else throw new Error();
    if (kind === 'standing' ? notAfter !== null || keyId === undefined
      : !Number.isSafeInteger(notAfter) || notAfter < 0) throw new Error();
    if (keyId !== undefined && keyId !== hex(bytes.subarray(66, 98))) throw new Error();
    if (kind === 'refund' ? !refundMatches(challenge, { issuer, origin, scope })
      : challenge !== undefined && typeof challenge !== 'string') throw new Error();
    return { kind, issuer, origin, scope, token, notAfter,
      ...(extensions === undefined ? {} : { extensions }),
      ...(challenge === undefined ? {} : { challenge }),
      ...(keyId === undefined ? {} : { keyId }),
    };
  } catch {
    throw new TypeError('The stored token entry is invalid.');
  }
}

function matcher(match, exact) {
  if (match === null || typeof match !== 'object') throw new TypeError('The token match is invalid.');
  const { issuer, origin, scope, kinds } = match;
  if (scope !== undefined && (typeof scope !== 'string' || !/^[!-~]{1,128}$/.test(scope))
      || kinds !== undefined && (!Array.isArray(kinds) || !Array.from(kinds).every(kind => KINDS.includes(kind)))) {
    throw new TypeError('The token match is invalid.');
  }
  const wantedIssuer = exact || issuer !== undefined ? normalizeOrigin(issuer) : undefined;
  const wantedOrigin = exact || origin !== undefined ? normalizeOrigin(origin) : undefined;
  const matchScope = exact || Object.hasOwn(match, 'scope');
  const wantedKinds = kinds?.slice();
  return entry => (wantedIssuer === undefined || entry.issuer === wantedIssuer)
    && (wantedOrigin === undefined || entry.origin === wantedOrigin)
    && (!matchScope || entry.scope === scope)
    && (wantedKinds === undefined || wantedKinds.includes(entry.kind));
}

// Verify the shape and chain of the Issuer's TLS-served history before using it to discard a token.
async function metadataHistory(doc, issuerName) {
  if (doc?.format !== HISTORY_FORMAT || doc['issuer-name'] !== issuerName || !Array.isArray(doc.keys)) {
    throw new Error();
  }
  const encoder = new TextEncoder();
  const name = encoder.encode(issuerName);
  const domain = encoder.encode(`${HISTORY_FORMAT}\0`);
  const prefix = new Uint8Array(domain.length + 2 + name.length);
  prefix.set(domain);
  new DataView(prefix.buffer).setUint16(domain.length, name.length);
  prefix.set(name, domain.length + 2);
  let previous = prefix;
  let lastTime = -1;
  let lastType = -1;
  const seen = new Set();
  const metadata = [];
  for (const item of doc.keys) {
    const { 'token-type': type, 'not-before': notBefore, 'token-key': key, chain } = item;
    if (![2, 55930].includes(type) || !Number.isSafeInteger(notBefore) || notBefore < 0 || notBefore % 3600
        || notBefore < lastTime || (notBefore === lastTime && type <= lastType)) throw new Error();
    const spki = decodePaddedBase64url(key);
    const id = hex(await sha256(spki));
    const unique = `${type}:${id}`;
    if (seen.has(unique)) throw new Error();
    seen.add(unique);
    if (type === 55930) metadata.push({ id, notBefore });
    const input = new Uint8Array(previous.length + 14 + spki.length);
    input.set(previous);
    const view = new DataView(input.buffer, previous.length);
    view.setUint16(0, type);
    view.setBigUint64(2, BigInt(notBefore));
    view.setUint32(10, spki.length);
    input.set(spki, previous.length + 14);
    previous = await sha256(input);
    if (hex(previous) !== chain) throw new Error();
    lastTime = notBefore;
    lastType = type;
  }
  if (doc.head !== (doc.keys.length === 0 ? null : hex(previous))) throw new Error();
  return metadata;
}

async function fetchHistory(issuer, transport) {
  try {
    const config = configure({ ...transport, issuer });
    const response = await send('directory', new URL('/freebird/key-history', config.origin),
      { method: 'GET', headers: { Accept: 'application/json' } }, config);
    if (response.status !== 200) {
      await discard(response);
      return null;
    }
    const doc = JSON.parse(await readText('directory', response, HISTORY_LIMIT));
    return await metadataHistory(doc, new URL(issuer).host);
  } catch {
    // The actual Issuer spend remains authoritative if the history is unavailable.
    return null;
  }
}

// Shared token contract. Mutations select by value and commit before returning any credential.
export class TokenStore {
  #transport;

  constructor({ fetch, timeout, allowInsecureLoopback } = {}) {
    this.#transport = { fetch, timeout, allowInsecureLoopback };
  }

  async put(entry) {
    await this._put(storedEntry(entry));
  }

  async take(match) {
    const matches = matcher(match, true);
    let history;
    for (;;) {
      const entry = await this._select(entries => {
        const now = nowSeconds();
        const remove = [];
        let best = null;
        for (const candidate of entries) {
          if (!valid(candidate, now)) remove.push(candidate.token);
          else if (matches(candidate) && (best === null
            || (candidate.notAfter ?? Infinity) < (best.notAfter ?? Infinity))) best = candidate;
        }
        if (best !== null) remove.push(best.token);
        return { remove, value: best };
      });
      if (entry?.kind !== 'standing') return entry;
      history ??= await fetchHistory(entry.issuer, this.#transport);
      if (history === null) return entry;
      const index = history.findIndex(key => key.id === entry.keyId);
      const next = history[index + 1];
      if (index >= 0 && (next === undefined || next.notBefore > nowSeconds() - HISTORY_GRACE)) return entry;
      // A retired key was definitely rejected by the history check. Try the next candidate.
    }
  }

  async list() {
    return (await this._entries()).map(({ kind, issuer, origin, scope, notAfter }) =>
      ({ kind, issuer, origin, scope, notAfter }));
  }

  async count(match = {}) {
    const matches = matcher(match, false);
    const entries = await this._entries();
    const now = nowSeconds();
    return entries.filter(entry => valid(entry, now) && matches(entry)).length;
  }

  async prune() {
    return this._select(entries => {
      const now = nowSeconds();
      const remove = [];
      for (const entry of entries) {
        if (!valid(entry, now)) remove.push(entry.token);
      }
      return { remove, value: remove.length };
    });
  }
}

export class MemoryTokenStore extends TokenStore {
  #tokens = new Map();
  #wallet;

  async _put(entry) { this.#tokens.set(entry.token, entry); }
  async _entries() { return Array.from(this.#tokens.values()); }
  async _select(select) {
    const { remove, value } = select(this.#tokens.values());
    for (const token of remove) this.#tokens.delete(token);
    return value;
  }
  async clear() {
    this.#tokens.clear();
    this.#wallet = undefined;
  }
  async _getWallet() { return this.#wallet; }
  async _putWallet(record) { this.#wallet = record; }
}

export async function saveWallet(store, wallet) {
  if (!(wallet instanceof CreditWallet)) throw new TypeError('wallet must be a CreditWallet.');
  await store._putWallet(JSON.stringify(wallet));
}

export async function loadWallet(store) {
  const record = await store._getWallet();
  return record === undefined ? null : CreditWallet.fromJSON(record);
}

const TOKENS = 'tokens';
const RECORDS = 'records';
const WALLET = 'credit-wallet';

export class IndexedDBTokenStore extends TokenStore {
  #name;

  constructor({ name, ...transport } = {}) {
    super(transport);
    if (typeof name !== 'string' || !name.trim()) throw new TypeError('The IndexedDB store needs a name.');
    this.#name = name;
  }

  async #open() {
    return new Promise((resolve, reject) => {
      const request = globalThis.indexedDB.open(this.#name, 1);
      request.onupgradeneeded = () => {
        request.result.createObjectStore(TOKENS, { keyPath: 'token' });
        request.result.createObjectStore(RECORDS);
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = request.onblocked = () => {
        // A blocked request can still finish after the caller has received the error.
        request.onsuccess = () => request.result.close();
        reject(storageError());
      };
    });
  }

  async #run(names, mode, operation) {
    let db;
    try {
      db = await this.#open();
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(names, mode);
        let result;
        tx.oncomplete = () => resolve(result);
        tx.onabort = () => reject(storageError());
        operation(tx, value => { result = value; });
      });
    } catch {
      throw storageError();
    } finally {
      db?.close();
    }
  }

  async _put(entry) {
    await this.#run(TOKENS, 'readwrite', tx => tx.objectStore(TOKENS).put(entry));
  }

  async _entries() {
    return this.#run(TOKENS, 'readonly', (tx, finish) => {
      const request = tx.objectStore(TOKENS).getAll();
      request.onsuccess = () => finish(request.result);
    });
  }

  async _select(select) {
    // `getAll` and every deletion run in one readwrite transaction, including across tabs.
    // No network await holds a transaction open; take checks a standing key after committing.
    return this.#run(TOKENS, 'readwrite', (tx, finish) => {
      const tokens = tx.objectStore(TOKENS);
      const request = tokens.getAll();
      request.onsuccess = () => {
        const { remove, value } = select(request.result);
        for (const token of remove) tokens.delete(token);
        finish(value);
      };
    });
  }

  async clear() {
    await this.#run([TOKENS, RECORDS], 'readwrite', tx => {
      tx.objectStore(TOKENS).clear();
      tx.objectStore(RECORDS).clear();
    });
  }

  async _getWallet() {
    return this.#run(RECORDS, 'readonly', (tx, finish) => {
      const request = tx.objectStore(RECORDS).get(WALLET);
      request.onsuccess = () => finish(request.result);
    });
  }

  async _putWallet(record) {
    await this.#run(RECORDS, 'readwrite', tx => tx.objectStore(RECORDS).put(record, WALLET));
  }
}
