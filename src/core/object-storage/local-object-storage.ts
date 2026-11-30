import { promises as fs } from 'fs';
import type { FileHandle } from 'fs/promises';
import { resolve, sep } from 'path';

import {
  ObjectDeleteResult,
  ObjectReadResult,
  ObjectStorage,
} from './object-storage';

/**
 * Filesystem driver. For one development instance only: it is not shared
 * between instances (config rejects it when NODE_ENV=production).
 */
export class LocalObjectStorage implements ObjectStorage {
  private readonly root: string;

  constructor(rootDir: string) {
    this.root = resolve(rootDir);
  }

  async read(key: string): Promise<ObjectReadResult> {
    const file = this.resolveKey(key);
    if (file === null) return { kind: 'not_found' };
    let handle: FileHandle | undefined;
    try {
      // Open first, so a missing file is known before any streaming starts.
      handle = await fs.open(file, 'r');
      // open() succeeds on a directory; EISDIR would surface mid-stream.
      if (!(await handle.stat()).isFile()) {
        await handle.close();
        return { kind: 'not_found' };
      }
      return { kind: 'found', body: handle.createReadStream() };
    } catch (err) {
      await handle?.close().catch(() => undefined);
      return this.mapError(err);
    }
  }

  async delete(key: string): Promise<ObjectDeleteResult> {
    const file = this.resolveKey(key);
    if (file === null) return { kind: 'not_found' };
    try {
      await fs.unlink(file);
      return { kind: 'found' };
    } catch (err) {
      return this.mapError(err);
    }
  }

  /** Absolute path inside the root, or null when the key escapes it. */
  private resolveKey(key: string): string | null {
    const file = resolve(this.root, key);
    return file.startsWith(this.root + sep) ? file : null;
  }

  private mapError(err: unknown):
    | { kind: 'not_found' }
    | {
        kind: 'unavailable';
        errorName: string;
      } {
    if ((err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT') {
      return { kind: 'not_found' };
    }
    return {
      kind: 'unavailable',
      errorName: (err as Error | undefined)?.name ?? 'UnknownError',
    };
  }
}
