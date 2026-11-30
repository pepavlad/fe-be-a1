import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { ObjectStorageModule } from '@/core/object-storage/object-storage.module';

import { HashingService } from './hashing.service';
import { User } from './entities/user.entity';
import { ProfileService } from './profile.service';
import { UsersAuditService } from './users-audit.service';
import { UsersController } from './users.controller';
import { UsersService } from './users.service';

@Module({
  imports: [TypeOrmModule.forFeature([User]), ObjectStorageModule],
  controllers: [UsersController],
  providers: [UsersService, HashingService, ProfileService, UsersAuditService],
  // Public API. The entity and its repository stay private.
  exports: [UsersService, HashingService],
})
export class UsersModule {}
