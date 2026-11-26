import Fastify, { type FastifyInstance } from 'fastify';

import { acceptEmptyJsonBody } from '@/core/app/json-body';

describe('acceptEmptyJsonBody', () => {
  let fastify: FastifyInstance;

  beforeEach(async () => {
    fastify = Fastify();
    acceptEmptyJsonBody(fastify);
    fastify.post('/echo', (req) => ({
      isUndefined: req.body === undefined,
      body: req.body ?? null,
    }));
    await fastify.ready();
  });

  afterEach(() => fastify.close());

  const post = (payload: string | undefined) =>
    fastify.inject({
      method: 'POST',
      url: '/echo',
      headers: { 'content-type': 'application/json' },
      payload,
    });

  it('parses an empty application/json body as undefined', async () => {
    const res = await post(undefined);

    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ isUndefined: true, body: null });
  });

  it('parses a non-empty body as JSON', async () => {
    const res = await post('{"a":1}');

    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ isUndefined: false, body: { a: 1 } });
  });

  it('keeps the 400 for malformed JSON', async () => {
    const res = await post('{"a":');

    expect(res.statusCode).toBe(400);
    expect(res.json()).toMatchObject({ code: 'FST_ERR_CTP_INVALID_JSON_BODY' });
  });

  it('still rejects whitespace-only bodies as malformed', async () => {
    expect((await post('  ')).statusCode).toBe(400);
  });

  it('keeps prototype-poisoning protection', async () => {
    const res = await post('{"__proto__":{"admin":true}}');

    expect(res.statusCode).toBe(400);
  });

  it('honours the instance body limit', async () => {
    const small = Fastify({ bodyLimit: 10 });
    acceptEmptyJsonBody(small);
    small.post('/echo', () => ({}));

    const res = await small.inject({
      method: 'POST',
      url: '/echo',
      headers: { 'content-type': 'application/json' },
      payload: JSON.stringify({ long: 'x'.repeat(20) }),
    });

    expect(res.statusCode).toBe(413);
    await small.close();
  });
});
