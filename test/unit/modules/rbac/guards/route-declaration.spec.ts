import { Reflector } from '@nestjs/core';

import { AcceptReceipt } from '@/core/access/receipt.decorator';
import { Public } from '@/core/access/public.decorator';
import { RequirePermission } from '@/modules/rbac/decorators/require-permission.decorator';
import { resolveDeclaration } from '@/modules/rbac/guards/route-declaration';

const pair = { permission: 'docs', action: 'read' };

class HandlerPublic {
  @Public()
  h() {}
  @Public()
  @RequirePermission('docs', 'read')
  withPair() {}
  @Public()
  @AcceptReceipt('Deletion-Receipt')
  withReceipt() {}
}

@Public()
class ClassPublic {
  bare() {}
  @RequirePermission('docs', 'read')
  withPair() {}
  @AcceptReceipt('deletion-receipt')
  withReceipt() {}
}

@Public()
@RequirePermission('docs', 'read')
class ClassPublicPair {
  h() {}
}

@RequirePermission('docs', 'read')
class ClassPair {
  bare() {}
  @RequirePermission('docs', 'write')
  override() {}
}

class Plain {
  @AcceptReceipt('x-receipt')
  @RequirePermission('docs', 'read')
  both() {}
  bare() {}
}

const r = new Reflector();
const resolve = (c: new () => object, m: string) =>
  resolveDeclaration(r, (c.prototype as Record<string, () => void>)[m], c);

describe('resolveDeclaration', () => {
  it('handler public', () => {
    expect(resolve(HandlerPublic, 'h')).toEqual({ kind: 'public' });
  });
  it('class public, bare handler', () => {
    expect(resolve(ClassPublic, 'bare')).toEqual({ kind: 'public' });
  });
  it('class public + handler pair is protected', () => {
    expect(resolve(ClassPublic, 'withPair')).toEqual({
      kind: 'protected',
      required: pair,
      receiptHeader: null,
    });
  });
  it('class public + handler receipt is protected', () => {
    expect(resolve(ClassPublic, 'withReceipt')).toEqual({
      kind: 'protected',
      required: null,
      receiptHeader: 'deletion-receipt',
    });
  });
  it('handler public + handler pair is public_conflict', () => {
    expect(resolve(HandlerPublic, 'withPair')).toEqual({
      kind: 'invalid',
      reason: 'public_conflict',
    });
  });
  it('handler public + handler receipt is public_conflict', () => {
    expect(resolve(HandlerPublic, 'withReceipt')).toEqual({
      kind: 'invalid',
      reason: 'public_conflict',
    });
  });
  it('class public + class pair is public_conflict', () => {
    expect(resolve(ClassPublicPair, 'h')).toEqual({
      kind: 'invalid',
      reason: 'public_conflict',
    });
  });
  it('class pair, bare handler', () => {
    expect(resolve(ClassPair, 'bare')).toEqual({
      kind: 'protected',
      required: pair,
      receiptHeader: null,
    });
  });
  it('handler pair overrides class pair', () => {
    expect(resolve(ClassPair, 'override')).toEqual({
      kind: 'protected',
      required: { permission: 'docs', action: 'write' },
      receiptHeader: null,
    });
  });
  it('receipt + pair', () => {
    expect(resolve(Plain, 'both')).toEqual({
      kind: 'protected',
      required: pair,
      receiptHeader: 'x-receipt',
    });
  });
  it('bare', () => {
    expect(resolve(Plain, 'bare')).toEqual({
      kind: 'invalid',
      reason: 'missing',
    });
  });
});
