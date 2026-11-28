import { CustomDecorator, SetMetadata } from '@nestjs/common';

export const RECEIPT_HEADER_KEY = 'access:receipt';

const HEADER_NAME = /^[a-z0-9][a-z0-9-]*$/;

/**
 * Marks a route as accepting a receipt header instead of a session. Lives in
 * core so any module can declare it without depending on rbac, like
 * `public.decorator.ts`. The name is stored trimmed and lowercased.
 */
export const AcceptReceipt = (header: string): CustomDecorator => {
  const name = header.trim().toLowerCase();
  if (!HEADER_NAME.test(name)) {
    throw new Error(`AcceptReceipt: invalid header name "${header}"`);
  }
  return SetMetadata(RECEIPT_HEADER_KEY, name);
};
