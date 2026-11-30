import { Inject, Injectable } from '@nestjs/common';

import { ConfigService } from '@/core/config/config.service';
import { OBJECT_STORAGE } from '@/core/object-storage/object-storage';
import type { ObjectStorage } from '@/core/object-storage/object-storage';

import { UsersService } from './users.service';
import { PhotoOpenResult, SafeProfile, UserStatus } from './users.types';
import { toSafeProfile } from './utils/safe-profile';

/** Read side of the profile: the safe profile and the photo stream. */
@Injectable()
export class ProfileService {
  private readonly publicApiBaseUrl: string;

  constructor(
    private readonly users: UsersService,
    @Inject(OBJECT_STORAGE) private readonly storage: ObjectStorage,
    config: ConfigService,
  ) {
    this.publicApiBaseUrl = config.get('PUBLIC_API_BASE_URL');
  }

  async getProfile(userId: string): Promise<SafeProfile | null> {
    const row = await this.users.findProfileById(userId);

    return row === null ? null : toSafeProfile(row, this.publicApiBaseUrl);
  }

  /**
   * `inconsistent`: the row has a key but the store has no object. The caller
   * answers 503 and reports it; the key is never returned.
   */
  async openPhoto(userId: string): Promise<PhotoOpenResult> {
    const row = await this.users.findPhotoById(userId);
    if (
      row === null ||
      row.photoKey === null ||
      row.status === UserStatus.Deleting ||
      row.status === UserStatus.Deleted
    ) {
      return { kind: 'not_found' };
    }

    const result = await this.storage.read(row.photoKey);
    switch (result.kind) {
      case 'found':
        return { kind: 'found', body: result.body };
      case 'not_found':
        return { kind: 'inconsistent' };
      case 'unavailable':
        return { kind: 'unavailable', errorName: result.errorName };
    }
  }
}
