import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import http from 'node:http';
import { webcrypto as crypto } from 'node:crypto';
import { RSAPBSSA } from '@cloudflare/blindrsa-ts';
import { Extensions, Token, publicVerif } from '@cloudflare/privacypass-ts';
import { exchange, fixtureUrl, hex, issuer, origin, scopeExtensions, testKeys, unhex } from './public-metadata.mjs';
import { main } from './issue.mjs';

const json = async url => JSON.parse(await readFile(url));

test('privacypass-ts reproduces the committed type 0xDA7A exchange', async () => {
  const keys = await testKeys();
  const { exchange: x } = await json(fixtureUrl);
  assert.equal(hex(keys.spki), x.token_key);
  const request = publicVerif.ExtendedTokenRequest.deserialize(unhex(x.extended_token_request));
  assert.equal(hex(request.serialize()), x.extended_token_request);
  assert.equal(hex(request.extensions.serialize()), x.extensions);
  // Blind signing is deterministic, so the issuer reproduces the committed response exactly.
  assert.equal(hex((await issuer(keys).issue(request)).serialize()), x.token_response);
  const extensions = Extensions.deserialize(unhex(x.extensions));
  const token = Token.deserialize(publicVerif.PARTIALLY_BLIND_RSA, unhex(x.token));
  assert.equal(await origin(extensions).verify(token, keys.publicKey), true);
  assert.equal(await origin(scopeExtensions('ballot:43')).verify(token, keys.publicKey), false);
});

test('privacypass-ts completes a fresh exchange with the test key', async () => {
  const fresh = await exchange(await testKeys(), 'pool:7');
  assert.equal(fresh.extensions, `000afb010006${hex(new TextEncoder().encode('pool:7'))}`);
});

test('metadata opt-in harness issues and redeems at a scoped loopback URL', async () => {
  const keys = await testKeys();
  const { exchange: x } = await json(fixtureUrl);
  const extensions = Extensions.deserialize(unhex(x.extensions));
  const padded = bytes => Buffer.from(bytes).toString('base64').replaceAll('+', '-').replaceAll('/', '_');
  let spent = false;
  let redemptions = 0;
  const server = http.createServer(async (req, res) => {
    try {
      if (req.url.includes('directory')) {
        res.setHeader('Content-Type', 'application/private-token-issuer-directory');
        res.end(JSON.stringify({
          'issuer-request-uri': 'https://issuer.example/private-token/issue',
          'token-keys': [{ 'token-type': 55930, 'token-key': padded(keys.spki) }],
        }));
      } else if (req.url === '/private-token/issue') {
        assert.equal(req.headers['freebird-admission'], 'A'.repeat(43));
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const request = publicVerif.ExtendedTokenRequest.deserialize(Uint8Array.from(Buffer.concat(chunks)));
        const response = await issuer(keys).issue(request);
        res.end(response.serialize());
      } else if (!req.headers.authorization || spent) {
        res.setHeader('WWW-Authenticate', `PrivateToken challenge="${padded(unhex(x.token_challenge))}", token-key="${padded(keys.spki)}", extensions="${padded(unhex(x.extensions))}"`);
        res.writeHead(401).end();
      } else {
        const match = /^PrivateToken token="([^"]+)", extensions="([^"]+)"$/.exec(req.headers.authorization);
        assert.equal(match[2], padded(unhex(x.extensions)));
        const token = Token.deserialize(publicVerif.PARTIALLY_BLIND_RSA,
          Uint8Array.from(Buffer.from(match[1], 'base64url')));
        assert.ok(await origin(extensions).verify(token, keys.publicKey));
        spent = true;
        redemptions++;
        res.end('ok');
      }
    } catch {
      res.writeHead(500).end();
    }
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const dir = await mkdtemp(join(tmpdir(), 'freebird-metadata-'));
  try {
    const file = join(dir, 'admission');
    await writeFile(file, 'A'.repeat(43), { mode: 0o600 });
    const base = `http://127.0.0.1:${server.address().port}`;
    await main([base, `${base}/scoped`, file, dir, '--metadata', x.scope]);
    assert.equal(redemptions, 1);
  } finally {
    await new Promise(resolve => server.close(resolve));
    await rm(dir, { recursive: true });
  }
});

// Imports a CFRG vector key from its primes for blindrsa-ts.
async function vectorKey(v) {
  const big = text => BigInt(`0x${text}`);
  const b64 = value => {
    let text = value.toString(16);
    if (text.length % 2) text = `0${text}`;
    return Buffer.from(text, 'hex').toString('base64url');
  };
  const [p, q, d] = [big(v.p), big(v.q), big(v.d)];
  const inverse = (a, m) => {
    let [r0, r1, s0, s1] = [a % m, m, 1n, 0n];
    while (r1) { const k = r0 / r1; [r0, r1, s0, s1] = [r1, r0 - k * r1, s1, s0 - k * s1]; }
    return ((s0 % m) + m) % m;
  };
  const jwk = { kty: 'RSA', n: b64(big(v.n)), e: b64(big(v.e)), d: b64(d), p: b64(p), q: b64(q),
    dp: b64(d % (p - 1n)), dq: b64(d % (q - 1n)), qi: b64(inverse(q, p)), alg: 'PS384', ext: true };
  return crypto.subtle.importKey('jwk', jwk, { name: 'RSA-PSS', hash: 'SHA-384' }, true, ['sign']);
}

test('blindrsa-ts reproduces the CFRG partially blind RSA blind signatures', async () => {
  const fixture = await json(new URL('../../common/test-fixtures/privacy-pass/partially-blind-rsa-02-b.json', import.meta.url));
  const suite = RSAPBSSA.SHA384.PSS.Deterministic();
  for (const v of fixture.vectors) {
    const signature = await suite.blindSign(await vectorKey(v), unhex(v.blind_msg), unhex(v.info));
    assert.equal(hex(signature), v.blind_sig, `vector ${v.vector}`);
  }
});
