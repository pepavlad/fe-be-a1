import { TransformFnParams } from 'class-transformer';

export function normalizeEmail(raw: string): string {
  return raw.trim().toLowerCase();
}

/** `@Transform` callback: normalizes strings, leaves any other type for the validators to reject. */
export function transformEmail({ value }: TransformFnParams): unknown {
  return typeof value === 'string' ? normalizeEmail(value) : value;
}
