import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { chmod, mkdtemp, open, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';
import { FileTokenStore } from 'freebird-client/node';
import { CreditWallet } from '../src/credit.mjs';
import { loadWallet, saveWallet } from '../src/token-store.mjs';
import { entry, match, now } from '../test-support/store-fixtures.mjs';

const exec = promisify(execFile);

async function setup(t) {
  const parent = await mkdtemp(join(tmpdir(), 'freebird-node-store-'));
  t.after(() => rm(parent, { recursive: true, force: true }));
  const path = join(parent, 'private', 'tokens.json');
  return { path, store: new FileTokenStore({ path }) };
}

test('file token store creates private modes and replaces the file atomically', async t => {
  const { path, store } = await setup(t);
  const first = entry(1);
  const second = entry(2);
  await store.put(first);
  assert.equal((await stat(dirname(path))).mode & 0o777, 0o700);
  assert.equal((await stat(path)).mode & 0o777, 0o600);
  const old = await open(path);
  try {
    await store.put(second);
    assert.notEqual((await stat(path)).ino, (await old.stat()).ino);
    assert.equal(JSON.parse(await old.readFile('utf8')).tokens.length, 1);
    assert.equal(await new FileTokenStore({ path }).count(), 2);
    assert.equal(JSON.parse(await readFile(path, 'utf8')).version, 1);
    assert.equal((await stat(path)).mode & 0o777, 0o600);
  } finally {
    await old.close();
  }
  await chmod(path, 0o644);
  await assert.rejects(store.clear(), /regular file with mode 0600/);
  await chmod(path, 0o600);
  await chmod(dirname(path), 0o755);
  await assert.rejects(store.count(), /directory must have mode 0700/);
  assert.equal((await stat(dirname(path))).mode & 0o777, 0o755);
});

test('corrupt or unknown file formats are errors and cannot be silently overwritten', async t => {
  const { path, store } = await setup(t);
  await store.put(entry(1));
  for (const [content, message] of [
    ['{ "sensitive"', /file is corrupt/],
    [JSON.stringify({ version: 1, tokens: [{}], records: {} }), /file is corrupt/],
    [JSON.stringify({ version: 42, tokens: [], records: {} }), /unknown file version/],
  ]) {
    await writeFile(path, content, { mode: 0o600 });
    for (const op of [() => store.list(), () => store.clear(), () => store.put(entry(2)), () => store.take(match)]) {
      await assert.rejects(op, { stage: 'storage', message });
    }
    assert.equal(await readFile(path, 'utf8'), content);
  }
});

test('two Node processes racing a take cannot both get the token, even after a stale lock', async t => {
  const { path, store } = await setup(t);
  await store.put(entry(1));
  const dead = (await exec(process.execPath, ['-e', 'console.log(process.pid)'])).stdout;
  await writeFile(`${path}.lock`, dead, { flag: 'wx', mode: 0o600 });
  const code = `
    import { FileTokenStore } from ${JSON.stringify(new URL('../src/node-store.mjs', import.meta.url).href)};
    const store = new FileTokenStore({ path: process.argv[1] });
    const taken = await store.take(${JSON.stringify(match)});
    console.log(taken === null ? 'empty' : 'taken');
  `;
  const outputs = await Promise.all(Array.from({ length: 2 }, () => exec(process.execPath,
    ['--input-type=module', '--eval', code, path], { timeout: 15_000 })));
  assert.deepEqual(outputs.map(result => result.stdout.trim()).sort(), ['empty', 'taken']);
  assert.equal(await store.count(), 0);
  await assert.rejects(stat(`${path}.lock`), { code: 'ENOENT' });
  await assert.rejects(stat(`${path}.lock.reap`), { code: 'ENOENT' });
});

test('file token and wallet mutations preserve the other namespace', async t => {
  const { path, store } = await setup(t);
  await Promise.all([store.put(entry(1)), saveWallet(store, new CreditWallet())]);
  const reopened = new FileTokenStore({ path });
  assert.equal((await reopened.list()).length, 1);
  assert.equal((await reopened.take(match)).kind, 'ordinary');
  assert.ok(await loadWallet(reopened) instanceof CreditWallet);
  await reopened.put(entry(2, { notAfter: now() - 1 }));
  assert.equal(await reopened.prune(), 1);
  assert.ok(await loadWallet(reopened) instanceof CreditWallet);
  await reopened.clear();
  assert.equal(await loadWallet(store), null);
});
