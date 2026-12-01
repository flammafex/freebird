// Node-only backend. Keep these imports out of the browser entry point.
import { randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { link, lstat, mkdir, open, rename, unlink } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { CreditWallet } from './credit.mjs';
import { storedEntry, storageError, TokenStore } from './token-store.mjs';

const VERSION = 1;
const LOCK_WAIT_MS = 10_000;
const READ_FLAGS = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
const CREATE_FLAGS = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL;

function empty() {
  return { version: VERSION, tokens: [], records: {} };
}

async function unlinkIfPresent(path) {
  try {
    await unlink(path);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
}

async function readPrivateFile(path) {
  let file;
  try {
    file = await open(path, READ_FLAGS);
  } catch (error) {
    if (error.code === 'ENOENT') return undefined;
    throw error;
  }
  try {
    const stat = await file.stat();
    if (!stat.isFile() || (stat.mode & 0o7777) !== 0o600) {
      throw storageError('The token store requires a regular file with mode 0600.');
    }
    return await file.readFile('utf8');
  } finally {
    await file.close();
  }
}

async function prepareFile(directory, content, sync) {
  const path = join(directory, `.freebird-${randomUUID()}`);
  const file = await open(path, CREATE_FLAGS, 0o600);
  try {
    try {
      await file.chmod(0o600);
      await file.writeFile(content);
      if (sync) await file.sync();
    } finally {
      await file.close();
    }
    return path;
  } catch (error) {
    await unlinkIfPresent(path);
    throw error;
  }
}

async function deadOwner(path) {
  const text = await readPrivateFile(path);
  if (text === undefined) return false;
  const pid = Number(text);
  if (!/^[1-9][0-9]*\n?$/.test(text) || !Number.isSafeInteger(pid) || pid > 0x7fffffff) {
    throw storageError('The token store lock is invalid.');
  }
  try {
    process.kill(pid, 0);
    return false;
  } catch (error) {
    if (error.code === 'EPERM') return false;
    if (error.code === 'ESRCH') return true;
    throw error;
  }
}

async function lock(path, pending, deadline) {
  for (;;) {
    try {
      // Publish the O_EXCL-created lock inode atomically, already containing its owner's PID.
      // A crash between creation and writing can never leave an empty lock at the live name.
      await link(pending, path);
      return;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
    }
    if (performance.now() >= deadline) throw storageError('The token store lock timed out.');
    if (await deadOwner(path)) {
      // Serialize stale-lock removal itself. Otherwise two reapers could both see the dead PID
      // and the slower one could unlink a new live owner's lock. A dead reaper is recoverable too.
      const recovery = `${path}.reap`;
      await lock(recovery, pending, deadline);
      try {
        if (await deadOwner(path)) await unlink(path);
      } finally {
        await unlink(recovery);
      }
    } else {
      await delay(15);
    }
  }
}

export class FileTokenStore extends TokenStore {
  #path;
  #directory;

  constructor({ path, ...transport } = {}) {
    super(transport);
    if (typeof path !== 'string' || !path.trim() || path.includes('\0')) {
      throw new TypeError('The file token store needs a path.');
    }
    this.#path = resolve(path);
    this.#directory = dirname(this.#path);
  }

  async #run(operation) {
    try {
      try {
        await mkdir(this.#directory, { mode: 0o700, recursive: true });
      } catch (error) {
        if (error.code !== 'EEXIST') throw error;
      }
      const stat = await lstat(this.#directory);
      if (!stat.isDirectory() || (stat.mode & 0o7777) !== 0o700) {
        throw storageError('The token store directory must have mode 0700.');
      }
      return await operation();
    } catch (error) {
      if (error?.stage === 'storage') throw error;
      throw storageError();
    }
  }

  async #read() {
    const text = await readPrivateFile(this.#path);
    if (text === undefined) return empty();
    try {
      const data = JSON.parse(text);
      if (!data || typeof data !== 'object' || !Object.hasOwn(data, 'version')) throw new Error();
      if (data.version !== VERSION) throw storageError('The token store has an unknown file version.');
      if (!Array.isArray(data.tokens) || !data.records || typeof data.records !== 'object'
          || Array.isArray(data.records)) throw new Error();
      const tokens = data.tokens.map(storedEntry);
      if (new Set(tokens.map(entry => entry.token)).size !== tokens.length) throw new Error();
      const wallet = data.records.wallet;
      if (wallet !== undefined) {
        if (typeof wallet !== 'string') throw new Error();
        CreditWallet.fromJSON(wallet);
      }
      return { version: VERSION, tokens, records: wallet === undefined ? {} : { wallet } };
    } catch (error) {
      if (error?.stage === 'storage') throw error;
      throw storageError('The token store file is corrupt.');
    }
  }

  async #write(data) {
    const temporary = await prepareFile(this.#directory, `${JSON.stringify(data)}\n`, true);
    try {
      await rename(temporary, this.#path);
    } finally {
      await unlinkIfPresent(temporary);
    }
    const directory = await open(this.#directory, constants.O_RDONLY | constants.O_DIRECTORY);
    try {
      await directory.sync();
    } finally {
      await directory.close();
    }
  }

  async #update(update) {
    return this.#run(async () => {
      const path = `${this.#path}.lock`;
      const pending = await prepareFile(this.#directory, `${process.pid}\n`, false);
      try {
        await lock(path, pending, performance.now() + LOCK_WAIT_MS);
        try {
          const data = await this.#read();
          const { changed, value } = update(data);
          if (changed) await this.#write(data);
          return value;
        } finally {
          await unlink(path);
        }
      } finally {
        await unlinkIfPresent(pending);
      }
    });
  }

  async _put(entry) {
    await this.#update(data => {
      const index = data.tokens.findIndex(token => token.token === entry.token);
      if (index === -1) data.tokens.push(entry);
      else data.tokens[index] = entry;
      return { changed: true };
    });
  }

  async _entries() {
    return this.#run(async () => (await this.#read()).tokens);
  }

  async _select(select) {
    return this.#update(data => {
      const { remove, value } = select(data.tokens);
      if (remove.length === 0) return { changed: false, value };
      const removed = new Set(remove);
      data.tokens = data.tokens.filter(entry => !removed.has(entry.token));
      return { changed: true, value };
    });
  }

  async clear() {
    await this.#update(data => {
      Object.assign(data, empty());
      return { changed: true };
    });
  }

  async _getWallet() {
    return this.#run(async () => (await this.#read()).records.wallet);
  }

  async _putWallet(record) {
    await this.#update(data => {
      data.records.wallet = record;
      return { changed: true };
    });
  }
}
