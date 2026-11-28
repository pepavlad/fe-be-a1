import { Reflector } from '@nestjs/core';

import {
  AcceptReceipt,
  RECEIPT_HEADER_KEY,
} from '@/core/access/receipt.decorator';

describe('AcceptReceipt', () => {
  it('stores the trimmed, lowercased header name', () => {
    class Probe {
      @AcceptReceipt(' Deletion-Receipt ')
      handler(this: void): void {}
    }
    expect(
      new Reflector().get<string>(RECEIPT_HEADER_KEY, Probe.prototype.handler),
    ).toBe('deletion-receipt');
  });

  it.each(['bad header', ''])('rejects invalid name %p', (name) => {
    expect(() => AcceptReceipt(name)).toThrow(
      `AcceptReceipt: invalid header name "${name}"`,
    );
  });

  it('is handler-only: a class target does not type-check', () => {
    // @ts-expect-error AcceptReceipt is a MethodDecorator
    @AcceptReceipt('x-receipt')
    class Probe {}
    expect(Probe).toBeDefined();
  });
});
