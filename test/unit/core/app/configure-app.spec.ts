import { fastifyAdapterOptions } from '@/core/app/configure-app';

describe('fastifyAdapterOptions', () => {
  it('allows route params up to 256 chars (ids are 1-128, validated later)', () => {
    expect(fastifyAdapterOptions().maxParamLength).toBe(256);
  });
});
