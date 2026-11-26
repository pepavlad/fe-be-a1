import type { ExecutionContext } from '@nestjs/common';

import { CsrfRejectedError } from '@/modules/auth/auth.errors';
import { CsrfGuard } from '@/modules/auth/guards/csrf.guard';

function run(
  req: { method?: string; origin?: string; csrf?: string },
  frontendOrigin: string | null = 'https://app.example',
) {
  const headers: Record<string, string> = {};
  if (req.origin !== undefined) headers.origin = req.origin;
  if (req.csrf !== undefined) headers['x-csrf-protection'] = req.csrf;
  const request = {
    method: req.method ?? 'POST',
    protocol: 'https',
    host: 'api.example',
    headers,
  };
  const ctx = {
    switchToHttp: () => ({ getRequest: () => request }),
  } as unknown as ExecutionContext;
  return new CsrfGuard({ frontendOrigin } as never).canActivate(ctx);
}

describe('CsrfGuard', () => {
  it('allows a request without Origin', () => {
    expect(run({})).toBe(true);
  });

  it('allows the same origin', () => {
    expect(run({ origin: 'https://api.example' })).toBe(true);
  });

  it('allows the trusted origin with header 1', () => {
    expect(run({ origin: 'https://app.example', csrf: '1' })).toBe(true);
  });

  it.each([undefined, 'true'])(
    'rejects the trusted origin with header %p',
    (csrf) => {
      expect(() => run({ origin: 'https://app.example', csrf })).toThrow(
        CsrfRejectedError,
      );
    },
  );

  it.each(['https://app.example.evil.com', 'https://APP.example'])(
    'rejects %s',
    (origin) => {
      expect(() => run({ origin, csrf: '1' })).toThrow(CsrfRejectedError);
    },
  );

  it('rejects when no frontend origin is configured', () => {
    expect(() =>
      run({ origin: 'https://app.example', csrf: '1' }, null),
    ).toThrow(CsrfRejectedError);
  });

  it.each(['GET', 'HEAD', 'OPTIONS'])(
    'does not check the safe method %s',
    (method) => {
      expect(run({ method, origin: 'https://evil.example' })).toBe(true);
    },
  );

  it.each(['POST', 'PUT', 'PATCH', 'DELETE'])(
    'rejects %s from an untrusted origin',
    (method) => {
      expect(() => run({ method, origin: 'https://evil.example' })).toThrow(
        CsrfRejectedError,
      );
    },
  );

  it.each(['PUT', 'PATCH', 'DELETE'])(
    'applies the same rules to %s',
    (method) => {
      expect(run({ method, origin: 'https://api.example' })).toBe(true);
      expect(run({ method, origin: 'https://app.example', csrf: '1' })).toBe(
        true,
      );
      expect(run({ method })).toBe(true);
    },
  );

  it("rejects Origin 'null' (sandboxed or opaque origin)", () => {
    expect(() => run({ origin: 'null', csrf: '1' })).toThrow(CsrfRejectedError);
  });

  it('rejects an empty Origin when no frontend origin is configured', () => {
    expect(() => run({ origin: '', csrf: '1' }, null)).toThrow(
      CsrfRejectedError,
    );
  });

  it("rejects the trusted origin with header ' 1'", () => {
    expect(() => run({ origin: 'https://app.example', csrf: ' 1' })).toThrow(
      CsrfRejectedError,
    );
  });
});
