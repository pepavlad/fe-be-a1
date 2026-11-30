import {
  DeleteObjectCommand,
  GetObjectCommand,
  HeadObjectCommand,
  S3Client,
} from '@aws-sdk/client-s3';
import { Readable } from 'stream';

import {
  ObjectDeleteResult,
  ObjectReadResult,
  ObjectStorage,
} from './object-storage';

type Failure =
  | { kind: 'not_found' }
  | { kind: 'unavailable'; errorName: string };

/** S3-compatible driver (AWS S3, MinIO, ...). Never throws. */
export class S3ObjectStorage implements ObjectStorage {
  constructor(
    private readonly client: S3Client,
    private readonly bucket: string,
  ) {}

  async read(key: string): Promise<ObjectReadResult> {
    try {
      const res = await this.client.send(
        new GetObjectCommand({ Bucket: this.bucket, Key: key }),
      );
      if (!(res.Body instanceof Readable)) {
        return { kind: 'unavailable', errorName: 'EmptyBody' };
      }
      return { kind: 'found', body: res.Body };
    } catch (err) {
      return this.mapError(err);
    }
  }

  /**
   * DeleteObject answers 204 for a missing key, so HeadObject runs first to
   * tell `found` from `not_found`.
   */
  async delete(key: string): Promise<ObjectDeleteResult> {
    try {
      await this.client.send(
        new HeadObjectCommand({ Bucket: this.bucket, Key: key }),
      );
      await this.client.send(
        new DeleteObjectCommand({ Bucket: this.bucket, Key: key }),
      );
      return { kind: 'found' };
    } catch (err) {
      return this.mapError(err);
    }
  }

  private mapError(err: unknown): Failure {
    const e = err as
      | { name?: string; $metadata?: { httpStatusCode?: number } }
      | undefined;
    // A wrong bucket is a configuration fault, not a missing object.
    if (e?.name === 'NoSuchBucket') {
      return { kind: 'unavailable', errorName: 'NoSuchBucket' };
    }
    if (
      e?.name === 'NoSuchKey' ||
      e?.name === 'NotFound' ||
      e?.$metadata?.httpStatusCode === 404
    ) {
      return { kind: 'not_found' };
    }
    return { kind: 'unavailable', errorName: e?.name ?? 'UnknownError' };
  }
}
