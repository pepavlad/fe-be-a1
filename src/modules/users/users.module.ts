import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { HashingService } from './hashing.service';
import { User } from './entities/user.entity';
import { UsersService } from './users.service';

@Module({
  imports: [TypeOrmModule.forFeature([User])],
  providers: [UsersService, HashingService],
  // Public API. The entity and its repository stay private.
  exports: [UsersService, HashingService],
})
export class UsersModule {}
