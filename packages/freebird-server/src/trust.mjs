import { createHash } from 'node:crypto';
import { isIP } from 'node:net';

const FORMAT = 'freebird-exchange-sources-v1';
const KEY_ID = /^[0-9a-f]{64}$/;
const fail = () => { throw new Error('Invalid exchange trust list.'); };
const shape = (value, keys) => value !== null && typeof value === 'object'
  && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
const integer = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;

function uint(value, bytes) {
  const result = Buffer.alloc(bytes);
  if (bytes === 8) result.writeBigUInt64BE(BigInt(value));
  else result.writeUIntBE(value, 0, bytes);
  return result;
}

function text(input) {
  const bytes = Buffer.from(input, 'utf8');
  return Buffer.concat([uint(bytes.length, 2), bytes]);
}

function optional(value, bytes) {
  return value === null ? Buffer.of(0) : Buffer.concat([Buffer.of(1), uint(value, bytes)]);
}

// Match PublicName::parse and valid_directory_url in the Rust encoder. These fields are
// bound verbatim, not normalized by the URL parser before hashing.
function validPublicName(name) {
  if (typeof name !== 'string') return false;
  const match = /^([a-z0-9.-]{1,253})(?::([0-9]{1,5}))?$/.exec(name);
  return match?.[0] === name && (match[2] === undefined || integer(Number(match[2]), 1, 65535))
    && match[1].split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
}

function validDirectory(directory) {
  if (typeof directory !== 'string' || directory.length > 2048 || /[^\x21-\x7e]|[\\#]/.test(directory)) {
    return false;
  }
  const match = /^(https|http):\/\/([^/?]+)/.exec(directory);
  if (!match || match[2].includes('@')) return false;
  let url;
  try {
    url = new URL(directory);
  } catch {
    return false;
  }
  if (match[1] === 'https') return Boolean(url.hostname);
  const authority = /^(\[[^\]]+\]|[^:]+):[0-9]+$/.exec(match[2]);
  if (!authority) return false;
  const host = authority[1];
  return host.startsWith('[')
    ? isIP(host.slice(1, -1)) === 6 && url.hostname === '[::1]'
    : isIP(host) === 4 && host.startsWith('127.');
}

const SOURCE_KEYS = [
  'name', 'issuer-name', 'directory', 'rate', 'output', 'expires',
  'cutoff', 'notice-hours', 'active', 'token-keys',
];

function encodeSource(source, previous, hash) {
  if (!shape(source, SOURCE_KEYS)) fail();
  const { name, 'issuer-name': issuerName, directory, rate, output, expires,
    cutoff, 'notice-hours': notice, active, 'token-keys': ids } = source;
  // JSON numbers outside JS's safe integer range cannot be verified losslessly.
  if (typeof name !== 'string' || /[^a-z0-9-]/.test(name) || !/^[a-z0-9][a-z0-9-]{0,63}$/.test(name)
      || name <= previous || !validPublicName(issuerName) || !validDirectory(directory)
      || !integer(rate, 1, 64) || (cutoff !== null && !integer(cutoff, 0, Number.MAX_SAFE_INTEGER))
      || (notice !== 'default' && !integer(notice, 0, 720))
      || typeof active !== 'boolean' || !Array.isArray(ids) || (!active && ids.length > 0)) fail();

  const scoped = typeof output === 'string' && output.startsWith('scoped:')
    && output.length > 7 && output.length <= 135 && !/[^\x21-\x7e]/.test(output);
  if (scoped ? rate !== 1 || (expires !== null && (!integer(expires, 1, Number.MAX_SAFE_INTEGER) || expires % 3600))
    : expires !== null || !(output === 'ordinary' || (output === 'credit' && rate === 1))) fail();
  const noticeHours = notice === 'default' ? null : notice;
  hash.update(text(name)).update(text(issuerName)).update(text(directory)).update(uint(rate, 2))
    .update(text(output)).update(optional(expires, 8)).update(optional(cutoff, 8))
    .update(optional(noticeHours, 2)).update(Buffer.of(Number(active))).update(uint(ids.length, 4));
  const keyIds = [];
  let last = '';
  for (const id of ids) {
    if (typeof id !== 'string' || id.length !== 64 || !KEY_ID.test(id) || id <= last) fail();
    hash.update(Buffer.from(id, 'hex'));
    keyIds.push(id);
    last = id;
  }
  return { name, issuerName, directory, rate, output, expires, cutoff, noticeHours, active, keyIds };
}

export function verifyTrustList(doc, { issuerName, previousHead } = {}) {
  if (typeof issuerName !== 'string' || issuerName.length === 0 || issuerName.length > 65535
      || /[^a-zA-Z0-9.\-_:\[\]]/.test(issuerName)
      || !shape(doc, ['format', 'issuer-name', 'versions', 'head']) || doc.format !== FORMAT
      || doc['issuer-name'] !== issuerName || !Array.isArray(doc.versions)) fail();
  let prefix = Buffer.concat([Buffer.from(`${FORMAT}\0`), text(issuerName)]);
  let head = null;
  let extendsPrevious = previousHead === undefined;
  const versions = [];
  for (const entry of doc.versions) {
    if (!shape(entry, ['version', 'sources', 'chain']) || entry.version !== versions.length + 1
        || !Array.isArray(entry.sources)) fail();
    const hash = createHash('sha256').update(prefix).update(uint(entry.version, 8))
      .update(uint(entry.sources.length, 4));
    const sources = [];
    let previous = '';
    for (const source of entry.sources) {
      const normalized = encodeSource(source, previous, hash);
      sources.push(normalized);
      previous = normalized.name;
    }
    prefix = hash.digest();
    head = prefix.toString('hex');
    if (entry.chain !== head) fail();
    if (head === previousHead) extendsPrevious = true;
    versions.push({ version: entry.version, sources, chain: head });
  }
  if (head !== doc.head || !extendsPrevious) fail();
  return { head, versions, latest: versions.at(-1) ?? null };
}
