import { protocolError } from './errors.mjs';

const invalid = () => { throw protocolError('issuance', 'Malformed generic batch.'); };

// RFC 9000 variable-length integer; lengths here are bounded by 64 type-2 entries.
export function frameBatch(body) {
  if (!(body instanceof Uint8Array) || body.length > 64 * 259) invalid();
  const width = body.length < 64 ? 1 : body.length < 16384 ? 2 : 4;
  const out = new Uint8Array(width + body.length);
  let n = body.length;
  for (let i = width - 1; i >= 0; i--) { out[i] = n % 256; n = Math.floor(n / 256); }
  out[0] |= width === 1 ? 0 : width === 2 ? 64 : 128;
  out.set(body, width);
  return out;
}

export function batchPayload(bytes) {
  if (!(bytes instanceof Uint8Array) || !bytes.length) invalid();
  const width = 2 ** (bytes[0] >> 6);
  if (bytes.length < width) invalid();
  let length = bytes[0] & 63;
  for (let i = 1; i < width; i++) length = length * 256 + bytes[i];
  if (!Number.isSafeInteger(length) || length !== bytes.length - width) invalid();
  return bytes.subarray(width);
}

export function encodeBatchRequests(requests) {
  if (!requests.length || requests.length > 64) invalid();
  const body = new Uint8Array(requests.length * 259);
  requests.forEach((request, i) => {
    if (request.length !== 259 || request[0] !== 0 || request[1] !== 2) invalid();
    body.set(request, i * 259);
  });
  return frameBatch(body);
}

export function parseBatchResponse(bytes, count) {
  const body = batchPayload(bytes);
  const responses = [];
  for (let offset = 0; offset < body.length;) {
    const present = body[offset++];
    if (present === 0) responses.push(null);
    else {
      if (present !== 1 || body[offset] !== 0 || body[offset + 1] !== 2
          || body.length - offset < 258) invalid();
      responses.push(body.slice(offset + 2, offset + 258));
      offset += 258;
    }
    if (responses.length > count) invalid();
  }
  if (responses.length !== count) invalid();
  return responses;
}
