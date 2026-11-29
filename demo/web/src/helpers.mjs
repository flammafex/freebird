// Use these helpers to check demo settings and format status messages.
// `main.mjs` imports the protocol steps from `packages/freebird-client` so that the demo uses
// the same checks as other clients.

export function issuerBaseURL(value) {
  if (typeof value !== 'string' || !value.trim()) {
    throw new Error('Set the freebird-issuer meta tag to the Issuer HTTPS origin.');
  }
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.username || url.password || url.search
      || url.hash || url.pathname !== '/') {
    throw new Error('The Issuer must be an HTTPS origin without a path or credentials.');
  }
  return url;
}

export function statusMessage(stage, status) {
  if (status === 403 && stage === 'Admission') {
    return 'Admission refused (403): the proof is invalid, expired or already used. Start again.';
  }
  if (status === 403) return `${stage} refused (403): the admission is invalid, expired or used. Start again.`;
  if (status === 422) return `${stage} refused (422): the Issuer key changed or does not match. Start again.`;
  if (status === 429) return `${stage} busy (429). Wait a moment, then start again.`;
  if (status === 401) return `${stage} refused (401): the token is invalid, expired or already spent. Start again.`;
  return `${stage} failed (HTTP ${status}). Start again.`;
}

// Read the `freebird-batch` meta tag. A missing, malformed, or out-of-range value means 1, which
// turns batching off. The accepted range is 1 to 64, the Issuer's `batch_size` range.
export function batchSizeFromMeta(value) {
  return typeof value === 'string' && /^(?:[1-9]|[1-5][0-9]|6[0-4])$/.test(value) ? Number(value) : 1;
}

// Hold unused tokens in memory only. Taking a token removes it, so it is never offered twice.
export class TokenStore {
  #tokens = [];

  get size() {
    return this.#tokens.length;
  }

  add(tokens) {
    this.#tokens.push(...tokens);
  }

  take() {
    return this.#tokens.shift();
  }

  clear() {
    this.#tokens = [];
  }
}

// The status line after a successful access. With batching off, the message is unchanged.
export function accessMessage(batch, left) {
  if (batch <= 1) return 'Access granted (200).';
  if (left === 0) return 'Access granted (200). No tokens left.';
  return `Access granted (200). ${left} token${left === 1 ? '' : 's'} left.`;
}
