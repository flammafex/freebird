import { createHash } from 'node:crypto';
import { encodePaddedBase64url as encode } from '../src/encoding.mjs';

export const issuer = 'https://issuer.example:8443';
export const origin = 'https://origin.example';
export const match = { issuer, origin };
export const now = () => Math.floor(Date.now() / 1000);
export const sha256 = bytes => createHash('sha256').update(bytes).digest();

export function entry(nonce, extra = {}) {
  const { kind = 'ordinary', scope, keyId, notAfter = now() + 120, ...overrides } = extra;
  const bytes = Buffer.alloc(354);
  bytes.writeUInt16BE(scope === undefined ? 2 : 55930);
  bytes[2] = nonce;
  if (keyId) Buffer.from(keyId, 'hex').copy(bytes, 66);
  let extensions;
  if (scope !== undefined) {
    const ext = Buffer.alloc(6 + scope.length);
    ext.writeUInt16BE(ext.length - 2);
    ext.writeUInt16BE(0xfb01, 2);
    ext.writeUInt16BE(scope.length, 4);
    ext.write(scope, 6);
    extensions = encode(ext);
  }
  return { ...match, kind, scope, notAfter, token: encode(bytes), keyId, extensions, ...overrides };
}

export function challenge({ issuerName = new URL(issuer).host, originName = new URL(origin).host } = {}) {
  const bytes = Buffer.alloc(7 + issuerName.length + originName.length);
  bytes.writeUInt16BE(2);
  bytes.writeUInt16BE(issuerName.length, 2);
  bytes.write(issuerName, 4);
  bytes.writeUInt16BE(originName.length, 5 + issuerName.length);
  bytes.write(originName, 7 + issuerName.length);
  return `PrivateToken challenge="${encode(bytes)}", token-key="AA==", max-age=3600`;
}

export function history(name, keys) {
  const length = Buffer.alloc(2);
  length.writeUInt16BE(Buffer.byteLength(name));
  let previous = Buffer.concat([Buffer.from('freebird-key-history-v1\0'), length, Buffer.from(name)]);
  const rows = keys.map(([type, notBefore, spki]) => {
    const prefix = Buffer.alloc(14);
    prefix.writeUInt16BE(type);
    prefix.writeBigUInt64BE(BigInt(notBefore), 2);
    prefix.writeUInt32BE(spki.length, 10);
    previous = sha256(Buffer.concat([previous, prefix, spki]));
    return { 'token-type': type, 'not-before': notBefore, 'token-key': encode(spki), chain: previous.toString('hex') };
  });
  return { format: 'freebird-key-history-v1', 'issuer-name': name, keys: rows, head: rows.at(-1)?.chain ?? null };
}
