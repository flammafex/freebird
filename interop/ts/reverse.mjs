// Live reverse-flow check against a running Freebird Issuer and Origin on loopback.
//
// Usage: node reverse.mjs <issuer-base> <origin-base> <app-key-file> [--standing <app-name>]
//
// With `--standing`, the script also obtains a standing token for the named application through the
// reverse flow, and spends it at the Issuer in place of an admission code.
//
// The script plays the client with `@cloudflare/privacypass-ts` 0.9.0 and plays the application,
// and nginx in front of it, with `packages/freebird-server`: it redeems a token at the Origin, then
// asks the Issuer's `/freebird/app/reverse` for the client's reverse request, as an application
// does after nginx's `auth_request` has spent the token. It prints fixed status lines only.
import assert from 'node:assert/strict';
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { Extensions, publicVerif, TokenChallenge } from '@cloudflare/privacypass-ts';
import {
  parsePrivateTokenChallenge, checkDirectory, checkChallenge, scopeFromExtensions,
} from '../../packages/freebird-client/src/protocol.mjs';
import { requestAdmission, reverseIssue, FreebirdError } from '../../packages/freebird-server/src/index.mjs';
import { loopbackBase } from './issue.mjs';

const PSS = publicVerif.BlindRSAMode.PSS;
const padded = bytes => Buffer.from(bytes).toString('base64').replaceAll('+', '-').replaceAll('/', '_');

function get(base, path, headers = {}) {
  return new Promise((done, fail) => {
    const req = http.request(new URL(path, base), { agent: false, headers }, res => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('end', () => done({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
      res.on('error', fail);
    });
    req.on('error', fail);
    req.end();
  });
}

function post(base, path, headers, body) {
  return new Promise((done, fail) => {
    const req = http.request(new URL(path, base), { method: 'POST', agent: false, headers }, res => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('end', () => done({ status: res.statusCode, body: Buffer.concat(chunks) }));
      res.on('error', fail);
    });
    req.on('error', fail);
    req.end(body);
  });
}

// A request whose responses are ordinary tokens for the Origin's current challenge and key.
async function blindRequests(challenge, spki, count) {
  const clients = Array.from({ length: count }, () => new publicVerif.Client(PSS));
  const requests = [];
  for (const client of clients) requests.push((await client.createTokenRequest(challenge, spki)).serialize());
  return { clients, requests };
}

function genericBatch(requests) {
  const body = Buffer.concat(requests.map(r => Buffer.from(r)));
  assert.ok(body.length < 16384);
  return Buffer.concat([Buffer.from([0x40 | (body.length >> 8), body.length & 0xff]), body]);
}

function batchResponses(bytes, count) {
  const width = 1 << (bytes[0] >> 6);
  const body = bytes.subarray(width);
  const out = [];
  for (let offset = 0; offset < body.length; offset += 259) {
    assert.deepEqual([...body.subarray(offset, offset + 3)], [1, 0, 2]);
    out.push(body.subarray(offset + 3, offset + 259));
  }
  assert.equal(out.length, count);
  return out;
}

async function finalize(clients, responses) {
  const tokens = [];
  for (const [i, response] of responses.entries()) {
    tokens.push((await clients[i].finalize(new publicVerif.TokenResponse(Uint8Array.from(response)))).serialize());
  }
  return tokens;
}

export async function main([issuerArg, originArg, keyFile, ...rest]) {
  assert.ok(rest.length === 0 || (rest.length === 2 && rest[0] === '--standing'));
  const issuer = loopbackBase(issuerArg);
  const origin = loopbackBase(originArg);
  const key = (await readFile(keyFile, 'utf8')).trim();
  const app = { issuer: issuer.origin, key, allowInsecureLoopback: true };

  // The Origin's challenge and the Issuer's directory, checked as the client package checks them.
  const first = await get(origin, '/private-token/protected');
  assert.equal(first.status, 401);
  const { bytes, spki } = parsePrivateTokenChallenge(first.headers['www-authenticate']);
  const challenge = TokenChallenge.deserialize(Uint8Array.from(bytes));
  const directoryResponse = await get(issuer, '/.well-known/private-token-issuer-directory');
  const doc = JSON.parse(directoryResponse.body);
  const advertised = new URL(doc['issuer-request-uri']);
  const directory = checkDirectory(doc, new URL('/.well-known/private-token-issuer-directory', advertised).href);
  checkChallenge(challenge, spki, directory);

  // One ordinary token, bought with an app-admission code.
  const code = await requestAdmission(app);
  const bought = await blindRequests(challenge, spki, 1);
  const issued = await post(issuer, '/private-token/issue', {
    'Content-Type': 'application/private-token-request', 'Freebird-Admission': code,
  }, bought.requests[0]);
  assert.equal(issued.status, 200);
  const [token] = await finalize(bought.clients, [issued.body]);
  const authorization = `PrivateToken token="${padded(token)}"`;

  // Redeem it (nginx's auth_request), then refund it (the application) for the same challenge.
  assert.equal((await get(origin, '/private-token/protected', { Authorization: authorization })).status, 200);
  const refund = await blindRequests(challenge, spki, 1);
  const request = `"${padded(refund.requests[0])}"`;
  const header = await reverseIssue({ ...app, authorization, request });
  const [refunded] = await finalize(refund.clients, [Buffer.from(header.slice(1, -1), 'base64url')]);
  console.log('reverse: refund 200; finalization ok');

  // A retry returns the identical response; the same token with another request is refused.
  assert.equal(await reverseIssue({ ...app, authorization, request }), header);
  const other = await blindRequests(challenge, spki, 1);
  await assert.rejects(reverseIssue({ ...app, authorization, request: `"${padded(other.requests[0])}"` }),
    error => error instanceof FreebirdError && error.status === 409);
  console.log('reverse: retry identical; other request 409');

  // The refunded token redeems once, and its own redemption can return three tokens in a batch.
  const refundedAuthorization = `PrivateToken token="${padded(refunded)}"`;
  assert.equal((await get(origin, '/private-token/protected', { Authorization: refundedAuthorization })).status, 200);
  assert.equal((await get(origin, '/private-token/protected', { Authorization: refundedAuthorization })).status, 401);
  const tooMany = await blindRequests(challenge, spki, 4);
  await assert.rejects(reverseIssue({ ...app, authorization: refundedAuthorization,
    request: `"${padded(genericBatch(tooMany.requests))}"` }), error => error.status === 400);
  const three = await blindRequests(challenge, spki, 3);
  const batchHeader = await reverseIssue({ ...app, authorization: refundedAuthorization,
    request: `"${padded(genericBatch(three.requests))}"` });
  const tokens = await finalize(three.clients, batchResponses(Buffer.from(batchHeader.slice(1, -1), 'base64url'), 3));
  for (const each of tokens) {
    assert.equal((await get(origin, '/private-token/protected',
      { Authorization: `PrivateToken token="${padded(each)}"` })).status, 200);
  }
  console.log('reverse: batch of 3 redeemed; batch of 4 400');

  // A token the Issuer never signed is refused.
  const forged = Buffer.from(token);
  forged[forged.length - 1] ^= 1;
  await assert.rejects(reverseIssue({ ...app, authorization: `PrivateToken token="${padded(forged)}"`, request }),
    error => error.status === 403);
  console.log('reverse: forged token 403');

  if (rest.length) {
    await standingPhase(app, rest[1], { issuer, origin, directory, challenge, spki });
  }
}

// The standing exchange: the Issuer's standing challenge, a standing request sent through the reverse
// flow, and a spend of the resulting token in place of an admission code.
async function standingPhase(app, name, { issuer, origin, directory, challenge, spki }) {
  assert.match(name, /^[a-z0-9][a-z0-9-]{0,63}$/);

  // Obtain: the challenge is checked as the client checks challenges, and its scope is the app's.
  const standingResponse = await get(issuer, `/freebird/standing/${name}`);
  assert.equal(standingResponse.status, 401);
  const parsed = parsePrivateTokenChallenge(standingResponse.headers['www-authenticate']);
  const standingChallenge = TokenChallenge.deserialize(Uint8Array.from(parsed.bytes));
  checkChallenge(standingChallenge, parsed.spki, directory);
  assert.equal(scopeFromExtensions(parsed.extensions), `standing:${name}`);

  // A fresh ordinary token, redeemed at the Origin, authorizes the reverse request.
  const code = await requestAdmission(app);
  const bought = await blindRequests(challenge, spki, 1);
  const issued = await post(issuer, '/private-token/issue', {
    'Content-Type': 'application/private-token-request', 'Freebird-Admission': code,
  }, bought.requests[0]);
  assert.equal(issued.status, 200);
  const [token] = await finalize(bought.clients, [issued.body]);
  const authorization = `PrivateToken token="${padded(token)}"`;
  assert.equal((await get(origin, '/private-token/protected', { Authorization: authorization })).status, 200);

  const client = new publicVerif.ClientWithMetadata(publicVerif.PartiallyBlindRSAMode.PSS,
    Extensions.deserialize(Uint8Array.from(parsed.extensions)));
  const standingRequest = (await client.createTokenRequest(standingChallenge, parsed.spki)).serialize();
  const header = await reverseIssue({ ...app, authorization, request: `"${padded(standingRequest)}"` });
  const standing = await client.finalize(publicVerif.TokenResponse.deserialize(
    Uint8Array.from(Buffer.from(header.slice(1, -1), 'base64url'))));
  const standingAuthorization = `PrivateToken token="${padded(standing.serialize())}", extensions="${padded(parsed.extensions)}"`;
  console.log('reverse: standing token issued');

  // Spend: the standing token replaces the admission code, buys a type-2 token, and then is refused.
  const spend = await blindRequests(challenge, spki, 1);
  const spent = await post(issuer, '/private-token/issue', {
    'Content-Type': 'application/private-token-request',
    Accept: 'application/private-token-response',
    Authorization: standingAuthorization,
  }, spend.requests[0]);
  assert.equal(spent.status, 200);
  const [bought2] = await finalize(spend.clients, [spent.body]);
  assert.equal((await get(origin, '/private-token/protected',
    { Authorization: `PrivateToken token="${padded(bought2)}"` })).status, 200);
  const reuse = await blindRequests(challenge, spki, 1);
  const reused = await post(issuer, '/private-token/issue', {
    'Content-Type': 'application/private-token-request',
    Accept: 'application/private-token-response',
    Authorization: standingAuthorization,
  }, reuse.requests[0]);
  assert.equal(reused.status, 403);
  console.log('reverse: standing admission 200; reuse 403');
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).catch(() => {
    console.error('reverse flow check failed');
    process.exit(1);
  });
}
