import { S3ClientConfig } from '@aws-sdk/client-s3';

import { ConfigService } from '@/core/config/config.service';

/** Fixed, no env: a stalled store must fail the read (503), not hang it. */
const S3_CONNECTION_TIMEOUT_MS = 3000;
const S3_REQUEST_TIMEOUT_MS = 10000;

export function s3ClientConfig(config: ConfigService): S3ClientConfig {
  const accessKeyId = config.get('OBJECT_STORAGE_S3_ACCESS_KEY_ID');
  const secretAccessKey = config.get('OBJECT_STORAGE_S3_SECRET_ACCESS_KEY');
  return {
    region: config.get('OBJECT_STORAGE_S3_REGION'),
    endpoint: config.get('OBJECT_STORAGE_S3_ENDPOINT') || undefined,
    forcePathStyle:
      String(config.get('OBJECT_STORAGE_S3_FORCE_PATH_STYLE')) === 'true',
    credentials:
      accessKeyId && secretAccessKey
        ? { accessKeyId, secretAccessKey }
        : undefined,
    requestHandler: {
      connectionTimeout: S3_CONNECTION_TIMEOUT_MS,
      requestTimeout: S3_REQUEST_TIMEOUT_MS,
    },
  };
}
