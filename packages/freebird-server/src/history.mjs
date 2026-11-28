import { createHash, createPublicKey, constants, verify } from 'node:crypto';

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
  return entries.map(({ spki, notBefore }) => {
    const prefix = Buffer.alloc(14);
    prefix.writeUInt16BE(2);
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
  const seen = new Set();
  const keys = doc.keys.map(entry => {
    const notBefore = entry?.['not-before'];
    if (entry?.['token-type'] !== 2 || !Number.isSafeInteger(notBefore)
        || notBefore < 0 || notBefore % 3600 || notBefore <= last) fail();
    last = notBefore;
    const spki = decode(entry['token-key']);
    const publicKey = createPublicKey({ key: spki, format: 'der', type: 'spki' });
    if (!['rsa', 'rsa-pss'].includes(publicKey.asymmetricKeyType)) fail();
    const keyId = hash(spki).toString('hex');
    if (seen.has(keyId)) fail();
    seen.add(keyId);
    return { keyId, spki: Uint8Array.from(spki), notBefore };
  });
  const chains = historyChain(issuerName, keys);
  if (chains.some((chain, i) => chain !== doc.keys[i].chain)
      || doc.head !== (chains.at(-1) ?? null)
      || (previousHead !== undefined && !chains.includes(previousHead))) fail();
  return {
    head: doc.head,
    keys: keys.map((key, i) => ({ ...key, issuanceEnd: keys[i + 1]?.notBefore ?? null })),
  };
}

export function verifyTokenOffline(token, history, { at } = {}) {
  const bytes = typeof token === 'string' ? decode(token)
    : token instanceof Uint8Array ? Buffer.from(token) : fail();
  if (bytes.length !== 354 || bytes.readUInt16BE(0) !== 2) fail();
  const keyId = bytes.subarray(66, 98).toString('hex');
  const key = history.keys.find(entry => entry.keyId === keyId);
  if (!key || (at !== undefined && (!Number.isFinite(at) || at < key.notBefore
      || (key.issuanceEnd !== null && at >= key.issuanceEnd + 300)))) fail();
  const publicKey = createPublicKey({ key: Buffer.from(key.spki), format: 'der', type: 'spki' });
  if (!verify('sha384', bytes.subarray(0, 98), {
    key: publicKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 48,
  }, bytes.subarray(98))) fail();
  return { keyId, notBefore: key.notBefore, issuanceEnd: key.issuanceEnd };
}
