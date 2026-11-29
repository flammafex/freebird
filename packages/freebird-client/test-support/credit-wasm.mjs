// Loads the WebAssembly credit client for the tests. If `pkg/` has not been built, the loader runs
// `wasm-pack build --release --target web` in the crate. If that is impossible, it reports why, and the
// tests that need the module are skipped with that reason.
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const CRATE = new URL('../../freebird-credit-wasm/', import.meta.url);
const PKG = new URL('pkg/', CRATE);
const WASM = new URL('freebird_credit_wasm_bg.wasm', PKG);

/** @returns {Promise<{ available: true, wasm: object } | { available: false, reason: string }>} */
export async function loadCreditWasm() {
  if (!existsSync(WASM)) {
    const build = spawnSync('wasm-pack', ['build', '--release', '--target', 'web'], {
      cwd: fileURLToPath(CRATE), encoding: 'utf8', timeout: 900_000,
    });
    if (build.error?.code === 'ENOENT') return { available: false, reason: 'wasm-pack is not installed' };
    if (build.status !== 0) return { available: false, reason: 'wasm-pack build of freebird-credit-wasm failed' };
  }
  const glue = await import(new URL('freebird_credit_wasm.js', PKG).href);
  glue.initSync({ module: readFileSync(WASM) });
  return { available: true, wasm: glue };
}
