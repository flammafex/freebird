// Live app redemption on loopback. Prints fixed status lines only.
// Usage: node app-redeem.mjs <issuer-loopback> <origin-loopback> <scoped-code-file> <scope> <unscoped-code-file>
import assert from 'node:assert/strict';
import { open } from 'node:fs/promises';
import http from 'node:http';
import { Extensions, publicVerif, TokenChallenge } from '@cloudflare/privacypass-ts';
import {
  authorizationHeader, checkChallenge, checkDirectory, isAdmissionCode, parsePrivateTokenChallenge,
  scopeFromExtensions,
} from '../../packages/freebird-client/src/protocol.mjs';
import { fetchChallenge, redeemToken } from '../../packages/freebird-server/src/index.mjs';
import { loopbackBase } from './issue.mjs';

const DIRECTORY = '/.well-known/private-token-issuer-directory';
const padded = bytes => Buffer.from(bytes).toString('base64').replaceAll('+', '-').replaceAll('/', '_');

// Only the explicit loopback Issuer receives these requests; no proxies or redirects.
function request(issuer, path, limit, headers, payload) {
  return new Promise((resolve, reject) => {
    const req = http.request(new URL(path, issuer), {
      method: payload ? 'POST' : 'GET', agent: false, headers, signal: AbortSignal.timeout(10_000),
    }, async response => {
      try {
        const chunks = [];
        let size = 0;
        for await (const chunk of response) {
          size += chunk.length;
          assert.ok(size <= limit);
          chunks.push(chunk);
        }
        resolve({ status: response.statusCode, headers: response.headers, body: Buffer.concat(chunks) });
      } catch (error) {
        reject(error);
      }
    });
    req.on('error', reject);
    req.end(payload);
  });
}

async function admissionCode(path) {
  const file = await open(path, 'r');
  try {
    const info = await file.stat();
    assert.ok(info.isFile() && (info.mode & 0o077) === 0 && info.size <= 4096);
    const code = (await file.readFile('utf8')).trim();
    assert.ok(isAdmissionCode(code));
    return code;
  } finally {
    await file.close();
  }
}

async function issuerDirectory(issuer) {
  const mediaType = 'application/private-token-issuer-directory';
  const response = await request(issuer, DIRECTORY, 65536, { Accept: mediaType });
  assert.equal(response.status, 200);
  assert.equal(response.headers['content-type'], mediaType);
  const doc = JSON.parse(response.body);
  // Validate the advertised HTTPS identity without using it for transport.
  const advertised = new URL(doc['issuer-request-uri']);
  assert.equal(advertised.pathname, '/private-token/issue');
  return checkDirectory(doc, new URL(DIRECTORY, advertised).href);
}

async function issue(issuer, directory, header, code, scope) {
  const { bytes, spki, extensions } = parsePrivateTokenChallenge(header);
  // The deserializers need standalone backing buffers.
  const challenge = TokenChallenge.deserialize(Uint8Array.from(bytes));
  assert.equal(challenge.tokenType, scope === undefined ? 2 : 0xda7a);
  checkChallenge(challenge, spki, directory);
  if (scope !== undefined) assert.equal(scopeFromExtensions(extensions), scope);
  const client = scope === undefined ? new publicVerif.Client(publicVerif.BlindRSAMode.PSS)
    : new publicVerif.ClientWithMetadata(publicVerif.PartiallyBlindRSAMode.PSS,
      Extensions.deserialize(Uint8Array.from(extensions)));
  const tokenRequest = await client.createTokenRequest(challenge, spki);
  const issued = await request(issuer, '/private-token/issue', 256, {
    'Content-Type': 'application/private-token-request',
    Accept: 'application/private-token-response',
    'Freebird-Admission': code,
  }, tokenRequest.serialize());
  assert.equal(issued.status, 200);
  assert.equal(issued.headers['content-type'], 'application/private-token-response');
  assert.equal(issued.body.length, 256);
  const token = await client.finalize(publicVerif.TokenResponse.deserialize(Uint8Array.from(issued.body)));
  return authorizationHeader({
    token: padded(token.serialize()), ...(extensions === undefined ? {} : { extensions: padded(extensions) }),
  });
}

async function main(args) {
  assert.ok(Number(process.versions.node.split('.')[0]) >= 20 && args.length === 5);
  const [issuerArg, origin, scopedFile, scope, unscopedFile] = args;
  const issuer = loopbackBase(issuerArg);
  loopbackBase(origin);
  const scopedCode = await admissionCode(scopedFile);
  const unscopedCode = await admissionCode(unscopedFile);
  const directory = await issuerDirectory(issuer);

  const scoped = await fetchChallenge({ origin, scope });
  const scopedAuth = await issue(issuer, directory, scoped, scopedCode, scope);
  const wrongScope = scope === 'other' ? 'different' : 'other';
  assert.equal(await redeemToken({ origin, authorization: scopedAuth, scope: wrongScope }), false);
  assert.equal(await redeemToken({ origin, authorization: scopedAuth, scope }), true);
  assert.equal(await redeemToken({ origin, authorization: scopedAuth, scope }), false);

  const unscoped = await fetchChallenge({ origin });
  const unscopedAuth = await issue(issuer, directory, unscoped, unscopedCode);
  assert.equal(await redeemToken({ origin, authorization: unscopedAuth }), true);
  assert.equal(await redeemToken({ origin, authorization: unscopedAuth }), false);

  console.log('app redemption: scoped wrong-scope false; redeemed true; replay false');
  console.log('app redemption: unscoped redeemed true; replay false');
}

main(process.argv.slice(2)).catch(() => {
  console.error('app redemption: failed');
  process.exitCode = 1;
});
