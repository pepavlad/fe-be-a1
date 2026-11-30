import { Module } from '@nestjs/common';

import { ConfigModule } from '@/core/config/config.module';
import { ConfigService } from '@/core/config/config.service';

import { LocalObjectStorage } from './local-object-storage';
import { OBJECT_STORAGE, ObjectStorage } from './object-storage';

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
        // Task 4 adds the s3 driver.
        throw new Error(`OBJECT_STORAGE_DRIVER=${driver} is not implemented`);
      },
    },
  ],
  exports: [OBJECT_STORAGE],
})
export class ObjectStorageModule {}
