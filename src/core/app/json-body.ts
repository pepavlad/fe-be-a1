import type { FastifyInstance } from 'fastify';

const JSON_CONTENT_TYPE = 'application/json';

/**
 * Lets a body-less `Content-Type: application/json` request through as
 * `body === undefined`, so a no-body POST (logout, refresh) is answered by the
 * route and an empty body by ValidationPipe, instead of Fastify's
 * FST_ERR_CTP_EMPTY_JSON_BODY. Non-empty bodies keep Fastify's default JSON
 * parser (prototype-poisoning protection, 400 on malformed JSON).
 *
 * Nest installs its own JSON parser during `app.init()`, so call this after
 * `init()` and before the server is ready. Shared by main.ts and the e2e harness.
 */
export function acceptEmptyJsonBody(fastify: FastifyInstance): void {
  const { bodyLimit, onProtoPoisoning, onConstructorPoisoning } =
    fastify.initialConfig;
  const parseJson = fastify.getDefaultJsonParser(
    onProtoPoisoning ?? 'error',
    onConstructorPoisoning ?? 'error',
  );

  fastify.removeContentTypeParser(JSON_CONTENT_TYPE);
  fastify.addContentTypeParser(
    JSON_CONTENT_TYPE,
    { parseAs: 'string', bodyLimit },
    (req, body: string, done) => {
      if (body.length === 0) {
        done(null, undefined);
        return;
      }
      void parseJson(req, body, done);
    },
  );
}
