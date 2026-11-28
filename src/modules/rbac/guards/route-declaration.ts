import { Reflector } from '@nestjs/core';

import { IS_PUBLIC_KEY } from '@/core/access/public.decorator';
import { RECEIPT_HEADER_KEY } from '@/core/access/receipt.decorator';

import { PERMISSION_KEY } from '../decorators/require-permission.decorator';
import { RequiredPermission } from '../rbac.types';

export type RouteDeclaration =
  | { kind: 'public' }
  | {
      kind: 'protected';
      required: RequiredPermission | null;
      receiptHeader: string | null;
    }
  | { kind: 'invalid'; reason: 'missing' | 'public_conflict' };

/**
 * Classifies a route's access declaration. Public together with a permission
 * pair or a receipt on the same target is invalid; a handler's `@Public()`
 * makes it public; otherwise a handler pair wins over a class pair, a receipt
 * is read from the handler only (class receipt metadata is ignored), and a
 * class `@Public()` only applies when nothing else is declared.
 */
export function resolveDeclaration(
  reflector: Reflector,
  // eslint-disable-next-line @typescript-eslint/no-unsafe-function-type
  handler: Function,
  // eslint-disable-next-line @typescript-eslint/no-unsafe-function-type
  cls: Function,
): RouteDeclaration {
  // eslint-disable-next-line @typescript-eslint/no-unsafe-function-type
  const read = <T>(key: string, target: Function): T | undefined =>
    reflector.get<T | undefined>(key, target) ?? undefined;

  const hPublic = read<boolean>(IS_PUBLIC_KEY, handler) === true;
  const hPair = read<RequiredPermission>(PERMISSION_KEY, handler);
  const hReceipt = read<string>(RECEIPT_HEADER_KEY, handler);
  const cPublic = read<boolean>(IS_PUBLIC_KEY, cls) === true;
  const cPair = read<RequiredPermission>(PERMISSION_KEY, cls);

  if ((hPublic && (hPair || hReceipt)) || (cPublic && cPair)) {
    return { kind: 'invalid', reason: 'public_conflict' };
  }
  if (hPublic) return { kind: 'public' };

  const required = hPair ?? cPair ?? null;
  // Handler only: a class receipt would open handlers that never verify one.
  const receiptHeader = hReceipt ?? null;
  if (required || receiptHeader) {
    return { kind: 'protected', required, receiptHeader };
  }
  return cPublic ? { kind: 'public' } : { kind: 'invalid', reason: 'missing' };
}
