// Apply the same timeout to the protocol requests and reject redirects.
// Omit browser credentials and referrers, and bypass the cache for each request.
import { FreebirdError, protocolError } from './errors.mjs';
import { issuerBaseURL, parseRetryAfter } from './protocol.mjs';

export const DEFAULT_TIMEOUT_MS = 30_000;
const MAX_TIMEOUT_MS = 120_000;

/** Validate the caller's options before returning the settings that requests use. */
export function configure(options = {}) {
  if (options === null || typeof options !== 'object') {
    throw new TypeError('Options must be an object.');
  }
  const allowInsecureLoopback = options.allowInsecureLoopback === true;
  const issuer = issuerBaseURL(options.issuer, { allowInsecureLoopback });
  const timeout = options.timeout ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isInteger(timeout) || timeout < 1 || timeout > MAX_TIMEOUT_MS) {
    throw new TypeError(`timeout must be an integer from 1 to ${MAX_TIMEOUT_MS} milliseconds.`);
  }
  const fetchImpl = options.fetch ?? globalThis.fetch;
  if (typeof fetchImpl !== 'function') throw new TypeError('No fetch implementation is available.');
  if (options.onStage !== undefined && typeof options.onStage !== 'function') {
    throw new TypeError('onStage must be a function.');
  }
  return {
    origin: issuer.origin,
    allowInsecureLoopback,
    timeout,
    fetch: fetchImpl,
    onStage: options.onStage,
  };
}

export async function send(stage, url, init, config) {
  // Call `fetch` directly because native browser implementations reject `config` as the `this` value.
  const { fetch } = config;
  const timer = AbortSignal.timeout(config.timeout);
  const signal = init.signal ? AbortSignal.any([init.signal, timer]) : timer;
  try {
    return await fetch(url, {
      ...init,
      signal,
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
    });
  } catch {
    // Keep only the failure category so that URLs and upstream text stay out of the error message.
    const reason = timer.aborted ? 'timeout' : init.signal?.aborted ? 'aborted' : 'network';
    throw new FreebirdError(`The ${stage} request failed (${reason}).`, { stage, reason });
  }
}

export async function discard(response) {
  try {
    await response.body?.cancel();
  } catch {
    // Ignore cancellation failures because the body may already be consumed or locked.
  }
}

/**
 * Discard the refusal body so that it cannot appear in the error.
 * Keep the status and the parsed `Retry-After` delay if a `429` or `503` response included one.
 */
export async function refusal(stage, response) {
  const { status } = response;
  const retryAfter = status === 429 || status === 503
    ? parseRetryAfter(response.headers.get('retry-after'))
    : undefined;
  await discard(response);
  return new FreebirdError(`The ${stage} request was refused (HTTP ${status}).`, {
    stage, status, retryAfter, reason: 'http',
  });
}

export async function readText(stage, response, limit) {
  let reader;
  let size = 0;
  let text = '';
  try {
    reader = response.body?.getReader();
    if (!reader) return '';
    const decoder = new TextDecoder();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return text + decoder.decode();
      size += value.byteLength;
      if (size > limit) {
        // Do not wait for the other side to acknowledge cancellation.
        void reader.cancel().catch(() => {});
        break;
      }
      text += decoder.decode(value, { stream: true });
    }
  } catch {
    throw new FreebirdError(`The ${stage} response could not be read.`, { stage, reason: 'network' });
  } finally {
    reader?.releaseLock();
  }
  throw protocolError(stage, `The ${stage} response is too large.`);
}

export async function readBytes(stage, response, limit) {
  let buffer;
  try {
    buffer = await response.arrayBuffer();
  } catch {
    throw new FreebirdError(`The ${stage} response could not be read.`, { stage, reason: 'network' });
  }
  if (buffer.byteLength > limit) throw protocolError(stage, `The ${stage} response is too large.`);
  return new Uint8Array(buffer);
}
