/** DB and storage helpers for the users e2e suite. */
import { promises as fs } from 'fs';
import { dirname, join } from 'path';
import { DataSource } from 'typeorm';

/** A minimal valid 1×1 lossless WebP. */
export const WEBP_BYTES = Buffer.from(
  'UklGRhoAAABXRUJQVlA4TA0AAAAvAAAAEAcQERGIiP4HAA==',
  'base64',
);

/** Raw `UPDATE users` of the given profile columns; `updated_at` is left alone. */
export async function setProfile(
  ds: DataSource,
  userId: string,
  fields: {
    status?: string;
    displayName?: string | null;
    photoKey?: string | null;
  },
): Promise<void> {
  const columns: Record<string, string | null | undefined> = {
    status: fields.status,
    display_name: fields.displayName,
    photo_key: fields.photoKey,
  };
  const sets: string[] = [];
  const values: (string | null)[] = [];
  for (const [column, value] of Object.entries(columns)) {
    if (value === undefined) continue;
    values.push(value);
    sets.push(`"${column}" = $${values.length}`);
  }
  if (sets.length === 0) return;
  values.push(userId);
  await ds.query(
    `UPDATE users SET ${sets.join(', ')} WHERE id = $${values.length}`,
    values,
  );
}

function storageRoot(): string {
  const root = process.env.OBJECT_STORAGE_LOCAL_DIR;
  if (root === undefined || root === '') {
    throw new Error('OBJECT_STORAGE_LOCAL_DIR is not set');
  }
  return root;
}

/** Writes an object for the local storage driver of the e2e app. */
export async function putPhoto(key: string, bytes: Buffer): Promise<void> {
  const file = join(storageRoot(), key);
  await fs.mkdir(dirname(file), { recursive: true });
  await fs.writeFile(file, bytes);
}

/** Empties the local storage dir, so an object never outlives its test. */
export async function clearPhotos(): Promise<void> {
  const root = storageRoot();
  for (const entry of await fs.readdir(root)) {
    await fs.rm(join(root, entry), { recursive: true, force: true });
  }
}

/** Removes every role of a user (e.g. the default `user`) and bumps the policy version. */
export async function clearRoles(
  ds: DataSource,
  userId: string,
): Promise<void> {
  await ds.query('DELETE FROM user_roles WHERE user_id = $1', [userId]);
  await ds.query('UPDATE rbac_policy_state SET version = version + 1');
}
