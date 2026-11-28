import { SetMetadata } from '@nestjs/common';

export const RECEIPT_HEADER_KEY = 'access:receipt';

const HEADER_NAME = /^[a-z0-9][a-z0-9-]*$/;

/**
 * Marks a handler as accepting a receipt header instead of a session: when the
 * header is non-empty, `AccessGuard` skips access, CSRF and RBAC, so the
 * handler itself must verify the receipt. Method-only on purpose (a
 * `MethodDecorator`, so a class target is a compile error): on a class it
 * would open the bypass on every handler, including ones that never verify a
 * receipt. Lives in core so any module can declare it without depending on
 * rbac, like `public.decorator.ts`. The name is stored trimmed and lowercased.
 */
export const AcceptReceipt = (header: string): MethodDecorator => {
  const name = header.trim().toLowerCase();
  if (!HEADER_NAME.test(name)) {
    throw new Error(`AcceptReceipt: invalid header name "${header}"`);
  }
  const decorator = SetMetadata(RECEIPT_HEADER_KEY, name);
  return (target, key, descriptor) => decorator(target, key, descriptor);
};
