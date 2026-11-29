// A test-only Issuer for the credit tests. The Rust example `credit_test_issuer` holds the key and
// runs the issuance and refund code of `freebird-crypto::credit`. It is never part of the client package.
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../../../', import.meta.url));

/** Returns `undefined` when the helper can run, or the reason it cannot. */
export function issuerHelperUnavailable() {
  const probe = spawnSync('cargo', ['--version'], { encoding: 'utf8' });
  return probe.status === 0 ? undefined : 'cargo is not installed';
}

function run(args) {
  const result = spawnSync('cargo', [
    'run', '--quiet', '--locked', '-p', 'freebird-crypto', '--example', 'credit_test_issuer', '--', ...args,
  ], { cwd: ROOT, encoding: 'utf8', timeout: 600_000 });
  if (result.status !== 0) throw new Error(`credit_test_issuer failed: ${result.stderr.trim()}`);
  return result.stdout;
}

const hex = bytes => Buffer.from(bytes).toString('hex');
const unhex = text => Uint8Array.from(Buffer.from(text, 'hex'));
const field = (text, name) => new RegExp(`^${name}=([0-9a-f]*)$`, 'm').exec(text)[1];

/** A fresh Issuer key: `secret` stays in the test process, and `public` is the directory's key. */
export function generateIssuer() {
  const out = run(['generate']);
  return { secret: field(out, 'secret'), public: unhex(field(out, 'public')) };
}

/** Issues `credits` under `context` for a canonical credit request. Returns the response bytes. */
export function issue(key, issuerName, request, credits, context) {
  return unhex(run(['issue', key.secret, issuerName, hex(request), String(credits), hex(context)]).trim());
}

/** Verifies a spend proof and returns `{ nullifier, charge, refund }` with the refund for `t` credits. */
export function verify(key, issuerName, proof, context, t) {
  const out = run(['verify', key.secret, issuerName, hex(proof), hex(context), String(t)]);
  return {
    nullifier: unhex(field(out, 'nullifier')),
    charge: Number(field(out, 'charge')),
    refund: unhex(field(out, 'refund')),
  };
}
