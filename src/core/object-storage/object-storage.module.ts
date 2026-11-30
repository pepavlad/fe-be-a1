import { S3Client } from '@aws-sdk/client-s3';
import { Module } from '@nestjs/common';

import { ConfigModule } from '@/core/config/config.module';
import { ConfigService } from '@/core/config/config.service';

import { LocalObjectStorage } from './local-object-storage';
import { OBJECT_STORAGE, ObjectStorage } from './object-storage';
import { s3ClientConfig } from './s3-client-config';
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
          const client = new S3Client(s3ClientConfig(config));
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
