// An independent check of the request proof that the package sends instead of the application key,
// following the protocol contract's encoding.
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes } from 'node:crypto';

export const newKey = (name = 'app') => `fba_${name}.${randomBytes(32).toString('base64url')}`;

const PROOF = /^Freebird-App app="([a-z0-9-]+)", time="(\d+)", nonce="([A-Za-z0-9_-]{22})", mac="([A-Za-z0-9_-]{43})"$/;

/** Asserts that `authorization` proves possession of `key` for this request, now. */
export function assertProof(authorization, key, { path, scope, expires, body = '' }) {
  assert.ok(!authorization.includes(key.slice(-43)), 'the secret must not be sent');
  const [, name, time, nonce, mac] = PROOF.exec(authorization) ?? assert.fail(authorization);
  const [, keyName, secret] = /^fba_([a-z0-9-]+)\.(.{43})$/.exec(key);
  assert.equal(name, keyName);
  assert.ok(Math.abs(Number(time) - Date.now() / 1000) < 5);
  const u16 = value => {
    const bytes = Buffer.from(value);
    return Buffer.concat([Buffer.from([bytes.length >> 8, bytes.length & 255]), bytes]);
  };
  const optional = value => value === undefined ? Buffer.of(0) : Buffer.concat([Buffer.of(1), u16(value)]);
  const stamp = Buffer.alloc(8);
  stamp.writeBigUInt64BE(BigInt(time));
  const message = Buffer.concat([
    Buffer.from('freebird-app-request-v1'), u16(name), stamp, Buffer.from(nonce, 'base64url'),
    u16('POST'), u16(path), optional(scope), optional(expires === undefined ? undefined : String(expires)),
    createHash('sha256').update(body).digest(),
  ]);
  const macKey = createHmac('sha256', Buffer.from(secret, 'base64url')).update('freebird-app-mac-v1').digest();
  assert.equal(mac, createHmac('sha256', macKey).update(message).digest('base64url'));
  return nonce;
}
