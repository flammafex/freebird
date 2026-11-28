import { createHash, createPublicKey, constants, verify, hkdfSync } from 'node:crypto';

const FORMAT = 'freebird-key-history-v1';
const hash = bytes => createHash('sha256').update(bytes).digest();
const fail = () => { throw new Error('Invalid key history or token.'); };

function decode(value) {
  if (typeof value !== 'string' || !value.length
      || !/^(?:[A-Za-z0-9_-]{4})*(?:[A-Za-z0-9_-]{2}==|[A-Za-z0-9_-]{3}=)?$/.test(value)) fail();
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.toString('base64').replaceAll('+', '-').replaceAll('/', '_') !== value) fail();
  return bytes;
}

// Kept separate so the wire-format chain can be tested with the published non-SPKI vector.
export function historyChain(issuerName, entries) {
  const name = Buffer.from(issuerName, 'utf8');
  if (name.length > 65535) fail();
  const length = Buffer.alloc(2);
  length.writeUInt16BE(name.length);
  let previous = Buffer.concat([Buffer.from(`${FORMAT}\0`), length, name]);
  return entries.map(({ spki, notBefore, tokenType = 2 }) => {
    const prefix = Buffer.alloc(14);
    prefix.writeUInt16BE(tokenType);
    prefix.writeBigUInt64BE(BigInt(notBefore), 2);
    prefix.writeUInt32BE(spki.length, 10);
    previous = hash(Buffer.concat([previous, prefix, spki]));
    return previous.toString('hex');
  });
}

export function verifyKeyHistory(doc, { issuerName, previousHead } = {}) {
  if (typeof issuerName !== 'string' || !issuerName.length || doc?.format !== FORMAT
      || doc['issuer-name'] !== issuerName || !Array.isArray(doc.keys)) fail();
  let last = -1;
  let lastType = -1;
  const seen = new Set();
  const keys = doc.keys.map(entry => {
    const notBefore = entry?.['not-before'];
    const tokenType = entry?.['token-type'];
    if (![2, 55930].includes(tokenType) || !Number.isSafeInteger(notBefore)
        || notBefore < 0 || notBefore % 3600 || notBefore < last
        || (notBefore === last && tokenType <= lastType)) fail();
    last = notBefore;
    lastType = tokenType;
    const spki = decode(entry['token-key']);
    const publicKey = createPublicKey({ key: spki, format: 'der', type: 'spki' });
    if (!['rsa', 'rsa-pss'].includes(publicKey.asymmetricKeyType)) fail();
    const keyId = hash(spki).toString('hex');
    if (seen.has(`${tokenType}:${keyId}`)) fail();
    seen.add(`${tokenType}:${keyId}`);
    return { keyId, spki: Uint8Array.from(spki), notBefore, tokenType };
  });
  const chains = historyChain(issuerName, keys);
  if (chains.some((chain, i) => chain !== doc.keys[i].chain)
      || doc.head !== (chains.at(-1) ?? null)
      || (previousHead !== undefined && !chains.includes(previousHead))) fail();
  return {
    head: doc.head,
    keys: keys.map((key, i) => ({ ...key,
      issuanceEnd: keys.slice(i + 1).find(next => next.tokenType === key.tokenType)?.notBefore ?? null })),
  };
}

export function verifyTokenOffline(token, history, { at, extensions } = {}) {
  const bytes = typeof token === 'string' ? decode(token)
    : token instanceof Uint8Array ? Buffer.from(token) : fail();
  if (bytes.length !== 354 || ![2, 55930].includes(bytes.readUInt16BE(0))) fail();
  const tokenType = bytes.readUInt16BE(0);
  const keyId = bytes.subarray(66, 98).toString('hex');
  const key = history.keys.find(entry => entry.keyId === keyId && (entry.tokenType ?? 2) === tokenType);
  if (!key || (at !== undefined && (!Number.isFinite(at) || at < key.notBefore))) fail();
  const publicKey = createPublicKey({ key: Buffer.from(key.spki), format: 'der', type: 'spki' });
  let expires;
  if (tokenType === 55930) {
    const info = typeof extensions === 'string' ? decode(extensions)
      : extensions instanceof Uint8Array ? Buffer.from(extensions) : fail();
    if (info.length < 7 || info.readUInt16BE(0) !== info.length - 2) fail();
    let offset = 2;
    if (info.readUInt16BE(offset) === 1) {
      if (info.length < 27 || info.readUInt16BE(4) !== 16 || info.readBigUInt64BE(6) !== 3600n) fail();
      const expiry = info.readBigUInt64BE(14);
      if (expiry <= 0n || expiry % 3600n || expiry > BigInt(Number.MAX_SAFE_INTEGER)) fail();
      expires = Number(expiry);
      if (at !== undefined && at >= expires) fail();
      offset = 22;
    }
    const scopeLength = info.length - offset - 4;
    if (scopeLength < 1 || scopeLength > 128 || info.readUInt16BE(offset) !== 0xfb01
        || info.readUInt16BE(offset + 2) !== scopeLength
        || !info.subarray(offset + 4).every(b => b >= 0x21 && b <= 0x7e)) fail();
    if (!verifyPartiallyBlind(publicKey, bytes.subarray(0, 98), info, bytes.subarray(98))) fail();
  } else if (!verify('sha384', bytes.subarray(0, 98), {
    key: publicKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 48,
  }, bytes.subarray(98))) fail();
  if (expires === undefined && at !== undefined
      && key.issuanceEnd !== null && at >= key.issuanceEnd + 300) fail();
  return { keyId, notBefore: key.notBefore, issuanceEnd: key.issuanceEnd,
    ...(expires === undefined ? {} : { expires }) };
}

// Draft partially-blind-rsa-02: metadata-dependent exponent and prefixed message.
export function verifyPartiallyBlind(publicKey, message, info, signature) {
  // rsa-pss KeyObjects cannot export a JWK. Read the modulus from their exported SPKI.
  const der = publicKey.export({ format: 'der', type: 'spki' });
  function field(bytes, offset, tag) {
    if (bytes[offset++] !== tag) fail();
    let length = bytes[offset++];
    if (length & 128) {
      const count = length & 127;
      if (!count || count > 4 || offset + count > bytes.length) fail();
      length = 0;
      for (let i = 0; i < count; i++) length = length * 256 + bytes[offset++];
    }
    if (offset + length > bytes.length) fail();
    return { bytes: bytes.subarray(offset, offset + length), end: offset + length };
  }
  const sequence = field(der, 0, 0x30).bytes;
  const algorithm = field(sequence, 0, 0x30);
  const bits = field(sequence, algorithm.end, 0x03).bytes;
  if (bits[0] !== 0) fail();
  const rsa = field(bits, 1, 0x30).bytes;
  let n = field(rsa, 0, 0x02).bytes;
  if (n[0] === 0) n = n.subarray(1);
  if (n.length !== 256 || !(n[0] & 128)) fail();
  const expanded = Buffer.from(hkdfSync('sha384',
    Buffer.concat([Buffer.from('key'), Buffer.from(info), Buffer.of(0)]),
    n, Buffer.from('PBRSA'), 144));
  expanded[0] &= 63;
  expanded[127] |= 1;
  const exponent = expanded.subarray(0, 128);
  const derived = createPublicKey({ key: {
    kty: 'RSA', n: n.toString('base64url'), e: exponent.toString('base64url'),
  }, format: 'jwk' });
  const length = Buffer.alloc(4);
  length.writeUInt32BE(info.length);
  return verify('sha384', Buffer.concat([Buffer.from('msg'), length, Buffer.from(info), Buffer.from(message)]),
    { key: derived, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 48 }, signature);
}
