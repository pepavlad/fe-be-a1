import {
  DeleteObjectCommand,
  GetObjectCommand,
  HeadObjectCommand,
  S3Client,
} from '@aws-sdk/client-s3';
import { Readable } from 'stream';

import { S3ObjectStorage } from '@/core/object-storage/s3-object-storage';

const errorWith = (props: Record<string, unknown>) =>
  Object.assign(new Error('secret detail'), props);

describe('S3ObjectStorage', () => {
  let send: jest.Mock<Promise<unknown>, [unknown]>;
  let storage: S3ObjectStorage;

  beforeEach(() => {
    send = jest.fn<Promise<unknown>, [unknown]>();
    storage = new S3ObjectStorage({ send } as unknown as S3Client, 'bucket');
  });

  describe('read', () => {
    it('returns the body stream when found', async () => {
      const body = Readable.from([Buffer.from('x')]);
      send.mockResolvedValue({ Body: body });

      const result = await storage.read('a/b.webp');

      expect(result).toEqual({ kind: 'found', body });
      const command = send.mock.calls[0][0] as GetObjectCommand;
      expect(command).toBeInstanceOf(GetObjectCommand);
      expect(command.input).toEqual({ Bucket: 'bucket', Key: 'a/b.webp' });
    });

    it('is unavailable when the response has no readable body', async () => {
      send.mockResolvedValue({});

      expect(await storage.read('k')).toEqual({
        kind: 'unavailable',
        errorName: 'EmptyBody',
      });
    });

    it('maps NoSuchKey to not_found', async () => {
      send.mockRejectedValue(errorWith({ name: 'NoSuchKey' }));

      expect(await storage.read('k')).toEqual({ kind: 'not_found' });
    });

    it('maps NoSuchBucket to unavailable, not not_found', async () => {
      send.mockRejectedValue(
        errorWith({ name: 'NoSuchBucket', $metadata: { httpStatusCode: 404 } }),
      );
      await expect(storage.read('k')).resolves.toEqual({
        kind: 'unavailable',
        errorName: 'NoSuchBucket',
      });
    });

    it('maps an HTTP 404 to not_found', async () => {
      send.mockRejectedValue(
        errorWith({ name: 'Whatever', $metadata: { httpStatusCode: 404 } }),
      );

      expect(await storage.read('k')).toEqual({ kind: 'not_found' });
    });

    it('maps other errors to unavailable with the error name only', async () => {
      send.mockRejectedValue(errorWith({ name: 'TimeoutError' }));

      expect(await storage.read('k')).toEqual({
        kind: 'unavailable',
        errorName: 'TimeoutError',
      });
    });
  });

  describe('delete', () => {
    it('heads first and does not delete when the object is missing', async () => {
      send.mockRejectedValue(errorWith({ name: 'NotFound' }));

      expect(await storage.delete('k')).toEqual({ kind: 'not_found' });
      expect(send).toHaveBeenCalledTimes(1);
      const command = send.mock.calls[0][0] as HeadObjectCommand;
      expect(command).toBeInstanceOf(HeadObjectCommand);
      expect(command.input).toEqual({ Bucket: 'bucket', Key: 'k' });
    });

    it('deletes after a successful head', async () => {
      send.mockResolvedValue({});

      expect(await storage.delete('k')).toEqual({ kind: 'found' });
      expect(send).toHaveBeenCalledTimes(2);
      expect(send.mock.calls[0][0]).toBeInstanceOf(HeadObjectCommand);
      const command = send.mock.calls[1][0] as DeleteObjectCommand;
      expect(command).toBeInstanceOf(DeleteObjectCommand);
      expect(command.input).toEqual({ Bucket: 'bucket', Key: 'k' });
    });

    it('is unavailable when head fails otherwise, without deleting', async () => {
      send.mockRejectedValue(errorWith({ name: 'TimeoutError' }));

      expect(await storage.delete('k')).toEqual({
        kind: 'unavailable',
        errorName: 'TimeoutError',
      });
      expect(send).toHaveBeenCalledTimes(1);
    });

    it('is unavailable when the delete command fails', async () => {
      send
        .mockResolvedValueOnce({})
        .mockRejectedValueOnce(errorWith({ name: 'InternalError' }));

      expect(await storage.delete('k')).toEqual({
        kind: 'unavailable',
        errorName: 'InternalError',
      });
    });
  });
});
