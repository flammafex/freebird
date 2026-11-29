// In-memory Issuer and Origin for the credit client tests. Issuance, spend verification, and refunds
// run the real `freebird-crypto::credit` code through the test helper. Each failure the tests need
// (a lost response, a refusal, a refund that is not ready, an epoch change) is scripted.
import { randomBytes } from 'node:crypto';
import * as helper from './credit-issuer.mjs';

export const ISSUER = 'issuer.test';
export const ORIGIN = 'origin.test';
const ISSUER_URL = `https://${ISSUER}`;
const ORIGIN_URL = `https://${ORIGIN}`;
const CHALLENGE_PATH = '/freebird/credit/challenge';
const REFUND_PATH = '/freebird/credit/refund';
const ISSUE_PATH = '/private-token/issue';
const DIRECTORY_PATH = '/.well-known/private-token-issuer-directory';

export const b64 = bytes => Buffer.from(bytes).toString('base64').replaceAll('+', '-').replaceAll('/', '_');
const unb64 = text => Uint8Array.from(Buffer.from(text.replaceAll('-', '+').replaceAll('_', '/'), 'base64'));
const concat = (...parts) => Uint8Array.from(Buffer.concat(parts.map(part => Buffer.from(part))));
const u16 = value => Uint8Array.from([value >> 8, value & 0xff]);

/** The TokenChallenge of draft-schlesinger-privacypass-act-01 section 7 with an empty redemption context. */
export function challengeBytes(originInfo, context) {
  const issuer = Buffer.from(ISSUER);
  const origin = Buffer.from(originInfo);
  return concat(Buffer.from([0xe5, 0xad]), u16(issuer.length), issuer, Buffer.from([0]),
    u16(origin.length), origin, Buffer.from([context.length]), context);
}

export class CreditMock {
  /**
   * @param {{ wasm: object, key: { secret: string, public: Uint8Array }, cost?: number, originInfo?: string }} options
   */
  constructor({ wasm, key, cost = 5, originInfo = ORIGIN }) {
    this.wasm = wasm;
    this.key = key;
    this.cost = cost;
    this.originInfo = originInfo;
    // The context the Issuer signs with, and the context that challenges name. They differ only
    // while `staleChallengeOnce` is set, which simulates a challenge fetched just before an epoch change.
    this.context = randomBytes(32);
    this.challengeContext = this.context;
    this.previousContext = undefined;
    this.staleChallengeOnce = false;
    this.keyId = Uint8Array.from(wasm.creditKeyId(key.public));
    this.recorded = new Map();
    // How the Origin treats each spend: `fixed` returns the refund; `lost` records the spend and drops
    // the response; `unrecorded` drops the request; `refused` answers 401; `nofrefund` answers 503.
    this.origin = 'fixed';
    // Scripted refund answers, consumed in order: `early` (425), `ok`, `unknown` (404), `forbidden` (403).
    this.refundScript = [];
    this.admissions = [];
    // A standing token is accepted in place of an admission code when its exact `Authorization` value is set.
    this.standing = undefined;
    this.standings = 0;
    this.issued = 0;
    this.directoryHasKey = true;
    this.requests = [];
  }

  /** Starts a new epoch: later challenges and issuances use the new context. */
  rollEpoch() {
    this.previousContext = this.context;
    this.context = randomBytes(32);
    this.challengeContext = this.context;
  }

  issuerChallengeHeader(context = this.challengeContext) {
    const bytes = challengeBytes(this.originInfo, context);
    return `PrivateToken challenge="${b64(bytes)}", token-key="${b64(this.key.public)}"`;
  }

  originChallengeHeader() {
    const bytes = challengeBytes(this.originInfo, this.context);
    return `PrivateToken challenge="${b64(bytes)}", token-key="${b64(this.key.public)}", cost=${this.cost}, max-age=3600`;
  }

  directory() {
    // With `directoryHasKey` off, the directory lists another key, so the Origin's key is not listed.
    const listed = this.directoryHasKey ? this.key.public : randomBytes(34);
    const keys = [{ 'token-type': 58797, 'token-key': b64(listed) }];
    return JSON.stringify({ 'issuer-request-uri': `${ISSUER_URL}${ISSUE_PATH}`, 'token-keys': keys });
  }

  /** A `fetch` for the client's `fetch` option. */
  fetch = async (input, init = {}) => {
    const url = new URL(input);
    const method = (init.method ?? 'GET').toUpperCase();
    this.requests.push(`${method} ${url.origin}${url.pathname}`);
    if (url.origin === ISSUER_URL && url.pathname === DIRECTORY_PATH) {
      return new Response(this.directory(), { status: 200, headers: { 'content-type': 'application/private-token-issuer-directory' } });
    }
    if (url.origin === ISSUER_URL && url.pathname === CHALLENGE_PATH) {
      const stale = this.staleChallengeOnce;
      this.staleChallengeOnce = false;
      const header = this.issuerChallengeHeader(stale ? this.previousContext : this.challengeContext);
      return new Response(null, { status: 401, headers: { 'WWW-Authenticate': header } });
    }
    if (url.origin === ISSUER_URL && url.pathname === ISSUE_PATH) {
      return this.issue(init);
    }
    if (url.origin === ISSUER_URL && url.pathname === REFUND_PATH) {
      return this.refund(init);
    }
    if (url.origin === ORIGIN_URL) {
      return this.serveOrigin(init);
    }
    throw new Error(`unexpected request ${method} ${url}`);
  };

  issue(init) {
    const headers = new Headers(init.headers);
    const body = Buffer.from(init.body);
    if (headers.get('content-type') !== 'application/private-credential-request') {
      return new Response(null, { status: 415 });
    }
    const code = headers.get('freebird-admission');
    if (code !== null) {
      this.admissions.push(code);
    } else if (this.standing !== undefined && headers.get('authorization') === this.standing) {
      this.standings += 1;
    } else {
      return new Response(null, { status: 403 });
    }
    if (body[0] !== 0xe5 || body[1] !== 0xad || body[2] !== this.keyId[31]) {
      return new Response(null, { status: 422 });
    }
    // The Issuer signs under its own current context, which a stale client challenge does not change.
    const signing = Uint8Array.from(this.wasm.requestContext(ISSUER, this.originInfo, this.context, this.keyId));
    const response = helper.issue(this.key, ISSUER, body.subarray(3), 100, signing);
    this.issued += 1;
    return new Response(response, {
      status: 200,
      headers: { 'content-type': 'application/private-credential-response' },
    });
  }

  serveOrigin(init) {
    const headers = new Headers(init?.headers);
    const authorization = headers.get('authorization');
    if (authorization === null) {
      return new Response(null, { status: 401, headers: { 'WWW-Authenticate': this.originChallengeHeader() } });
    }
    const token = unb64(/token="([^"]+)"/.exec(authorization)[1]);
    const proof = token.subarray(66);
    if (this.origin === 'unrecorded') throw new TypeError('fetch failed');
    if (this.origin === 'refused') {
      return new Response(null, { status: 401, headers: { 'WWW-Authenticate': this.originChallengeHeader() } });
    }
    const keyIdOfToken = token.subarray(34, 66);
    if (!Buffer.from(keyIdOfToken).equals(Buffer.from(this.keyId))) {
      return new Response(null, { status: 401, headers: { 'WWW-Authenticate': this.originChallengeHeader() } });
    }
    const context = Uint8Array.from(this.wasm.requestContext(ISSUER, this.originInfo, this.context, this.keyId));
    const spent = helper.verify(this.key, ISSUER, proof, context, 0);
    this.recorded.set(Buffer.from(spent.nullifier).toString('hex'), spent.refund);
    if (this.origin === 'lost') throw new TypeError('fetch failed');
    if (this.origin === 'nofrefund') return new Response('upstream error', { status: 503 });
    return new Response('ok', { status: 200, headers: { 'PrivacyPass-Reverse': `"${b64(spent.refund)}"` } });
  }

  refund(init) {
    const body = JSON.parse(init.body);
    const token = unb64(body.token);
    const nullifier = Buffer.from(this.wasm.spendNullifier(token.subarray(66))).toString('hex');
    const scripted = this.refundScript.shift();
    if (scripted === 'early') {
      return new Response(null, { status: 425, headers: { 'Retry-After': '1' } });
    }
    if (scripted === 'unknown' || (scripted === undefined && !this.recorded.has(nullifier))) {
      return new Response(null, { status: 404 });
    }
    if (scripted === 'forbidden') return new Response(null, { status: 403 });
    const refund = this.recorded.get(nullifier);
    return new Response(JSON.stringify({ refund: b64(refund) }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  }
}
