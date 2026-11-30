import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { ThrottlerModule } from '@/core/throttler/throttler.module';
import { ObjectStorageModule } from '@/core/object-storage/object-storage.module';

import { ProfileThrottlerGuard } from './guards/profile-throttler.guard';
import { HashingService } from './hashing.service';
import { User } from './entities/user.entity';
import { ProfileService } from './profile.service';
import { UsersAuditService } from './users-audit.service';
import { UsersController } from './users.controller';
import { UsersService } from './users.service';

@Module({
  imports: [
    TypeOrmModule.forFeature([User]),
    ObjectStorageModule,
    ThrottlerModule,
  ],
  controllers: [UsersController],
  providers: [
    UsersService,
    HashingService,
    ProfileService,
    UsersAuditService,
    ProfileThrottlerGuard,
  ],
  // Public API. The entity and its repository stay private.
  exports: [UsersService, HashingService],
})
export class UsersModule {}
