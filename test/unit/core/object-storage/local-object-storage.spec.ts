import { promises as fs } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { Readable } from 'stream';

import { LocalObjectStorage } from '@/core/object-storage/local-object-storage';

const collect = async (stream: Readable): Promise<Buffer> => {
  const chunks: Buffer[] = [];
  for await (const chunk of stream) {
    chunks.push(Buffer.from(chunk as Buffer));
  }
  return Buffer.concat(chunks);
};

describe('LocalObjectStorage', () => {
  let base: string;
  let root: string;
  let storage: LocalObjectStorage;

  beforeEach(async () => {
    base = await fs.mkdtemp(join(tmpdir(), 'mnt-storage-'));
    root = join(base, 'root');
    await fs.mkdir(root);
    storage = new LocalObjectStorage(root);
  });

  afterEach(async () => {
    await fs.rm(base, { recursive: true, force: true });
  });

  it('read found streams the bytes', async () => {
    const bytes = Buffer.from([1, 2, 3, 250, 251]);
    await fs.mkdir(join(root, 'photos'));
    await fs.writeFile(join(root, 'photos/a.webp'), bytes);

    const result = await storage.read('photos/a.webp');

    expect(result.kind).toBe('found');
    if (result.kind !== 'found') return;
    expect((await collect(result.body)).equals(bytes)).toBe(true);
  });

  it('read missing is not_found', async () => {
    expect(await storage.read('photos/missing.webp')).toEqual({
      kind: 'not_found',
    });
  });

  it('keys escaping the root are not_found and touch nothing outside', async () => {
    await fs.writeFile(join(base, 'x'), 'secret');

    for (const key of ['../x', '/etc/passwd', 'a/../../x', '']) {
      expect(await storage.read(key)).toEqual({ kind: 'not_found' });
      expect(await storage.delete(key)).toEqual({ kind: 'not_found' });
    }
    expect(await fs.readFile(join(base, 'x'), 'utf8')).toBe('secret');
  });

  it('read of a directory key is not_found', async () => {
    await fs.mkdir(join(root, 'photos'));

    expect(await storage.read('photos')).toEqual({ kind: 'not_found' });
    expect(await storage.read('photos/')).toEqual({ kind: 'not_found' });
  });

  it('unreadable root is unavailable', async () => {
    const fileRoot = join(base, 'afile');
    await fs.writeFile(fileRoot, 'x');

    expect(await new LocalObjectStorage(fileRoot).read('a.webp')).toEqual({
      kind: 'unavailable',
      errorName: 'Error',
    });
  });

  it('delete existing is found and removes the file', async () => {
    await fs.writeFile(join(root, 'a.webp'), 'x');

    expect(await storage.delete('a.webp')).toEqual({ kind: 'found' });
    await expect(fs.access(join(root, 'a.webp'))).rejects.toThrow();
  });

  it('delete missing is not_found', async () => {
    expect(await storage.delete('a.webp')).toEqual({ kind: 'not_found' });
  });
});
