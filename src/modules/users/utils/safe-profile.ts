import { SafeProfile, UserProfileRow, UserStatus } from '../users.types';

/**
 * The only shape of a user that leaves the API on a profile read. `photoKey`
 * never does: it is replaced by a URL, and only while the photo is visible.
 */
export function toSafeProfile(
  row: UserProfileRow,
  publicApiBaseUrl: string,
): SafeProfile {
  const hidden =
    row.status === UserStatus.Deleting || row.status === UserStatus.Deleted;
  const base = publicApiBaseUrl.replace(/\/+$/, '');

  return {
    id: row.id,
    email: row.email,
    displayName: row.displayName,
    photoUrl:
      row.photoKey === null || hidden
        ? null
        : `${base}/users/${encodeURIComponent(row.id)}/photo`,
    status: row.status,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}
