import { ReadinessRegistry } from '@/core/health/readiness.registry';

describe('ReadinessRegistry', () => {
  it('has no failing checks when empty', () => {
    expect(new ReadinessRegistry().failing()).toEqual([]);
  });

  it('lists failing names in registration order, live', () => {
    const registry = new ReadinessRegistry();
    let b = false;
    registry.register('a', () => false);
    registry.register('b', () => b);
    registry.register('c', () => true);
    expect(registry.failing()).toEqual(['a', 'b']);
    b = true;
    expect(registry.failing()).toEqual(['a']);
  });
});
