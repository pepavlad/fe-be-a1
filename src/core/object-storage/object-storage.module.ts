import { S3Client } from '@aws-sdk/client-s3';
import { Module } from '@nestjs/common';

import { ConfigModule } from '@/core/config/config.module';
import { ConfigService } from '@/core/config/config.service';

import { LocalObjectStorage } from './local-object-storage';
import { OBJECT_STORAGE, ObjectStorage } from './object-storage';
import { S3ObjectStorage } from './s3-object-storage';

@Module({
  imports: [ConfigModule],
  providers: [
    {
      provide: OBJECT_STORAGE,
      inject: [ConfigService],
      useFactory: (config: ConfigService): ObjectStorage => {
        const driver = config.get('OBJECT_STORAGE_DRIVER');
        if (driver === 'local') {
          return new LocalObjectStorage(config.get('OBJECT_STORAGE_LOCAL_DIR'));
        }
        if (driver === 's3') {
          const accessKeyId = config.get('OBJECT_STORAGE_S3_ACCESS_KEY_ID');
          const secretAccessKey = config.get(
            'OBJECT_STORAGE_S3_SECRET_ACCESS_KEY',
          );
          const client = new S3Client({
            region: config.get('OBJECT_STORAGE_S3_REGION'),
            endpoint: config.get('OBJECT_STORAGE_S3_ENDPOINT') || undefined,
            forcePathStyle:
              String(config.get('OBJECT_STORAGE_S3_FORCE_PATH_STYLE')) ===
              'true',
            credentials:
              accessKeyId && secretAccessKey
                ? { accessKeyId, secretAccessKey }
                : undefined,
          });
          return new S3ObjectStorage(
            client,
            config.get('OBJECT_STORAGE_S3_BUCKET'),
          );
        }
        throw new Error(`OBJECT_STORAGE_DRIVER=${driver} is not supported`);
      },
    },
  ],
  exports: [OBJECT_STORAGE],
})
export class ObjectStorageModule {}
