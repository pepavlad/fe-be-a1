import { HEADERS_METADATA } from '@nestjs/common/constants';
import { HttpException, StreamableFile } from '@nestjs/common';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { Readable } from 'stream';

import { PERMISSION_KEY } from '@/modules/rbac/decorators/require-permission.decorator';
import { ProfileService } from '@/modules/users/profile.service';
import { UsersAuditService } from '@/modules/users/users-audit.service';
import { UsersController } from '@/modules/users/users.controller';

const KEY = 'photos/secret-key-123';

describe('UsersController', () => {
  let profile: { getProfile: jest.Mock; openPhoto: jest.Mock };
  let audit: { read: jest.Mock };
  let controller: UsersController;
  const req = { id: 'r1' } as unknown as FastifyRequest;
  let header: jest.Mock;
  let reply: FastifyReply;

  beforeEach(() => {
    header = jest.fn();
    reply = { elapsedTime: 12.4, header } as unknown as FastifyReply;
    profile = { getProfile: jest.fn(), openPhoto: jest.fn() };
    audit = { read: jest.fn() };
    controller = new UsersController(
      profile as unknown as ProfileService,
      audit as unknown as UsersAuditService,
    );
  });

  const thrown = async (p: Promise<unknown>): Promise<HttpException> => {
    try {
      await p;
    } catch (e) {
      return e as HttpException;
    }
    throw new Error('did not throw');
  };

  describe('profile', () => {
    it('self read returns the profile and writes no audit line', async () => {
      const p = { id: 'a' };
      profile.getProfile.mockResolvedValue(p);
      await expect(
        controller.getProfile({ userId: 'a' }, 'a', req, reply),
      ).resolves.toBe(p);
      expect(audit.read).not.toHaveBeenCalled();
    });

    it('foreign read audits success', async () => {
      profile.getProfile.mockResolvedValue({ id: 'b' });
      await controller.getProfile({ userId: 'b' }, 'a', req, reply);
      expect(audit.read).toHaveBeenCalledWith({
        requestId: 'r1',
        actorUserId: 'a',
        operation: 'profile',
        scope: 'foreign',
        targetUserId: 'b',
        result: 'success',
        durationMs: 12,
      });
    });

    it.each([
      ['a', 'self'],
      ['b', 'foreign'],
    ])(
      'missing target %s is 404 and audited not_found (%s)',
      async (id, scope) => {
        profile.getProfile.mockResolvedValue(null);
        const e = await thrown(
          controller.getProfile({ userId: id }, 'a', req, reply),
        );
        expect(e.getStatus()).toBe(404);
        expect(e.getResponse()).toEqual({
          statusCode: 404,
          code: 'not_found',
          message: 'Not Found',
        });
        expect(audit.read).toHaveBeenCalledWith(
          expect.objectContaining({ result: 'not_found', scope }),
        );
      },
    );

    it('database failure is 503 and audited unavailable/database', async () => {
      class QueryFailedError extends Error {}
      profile.getProfile.mockRejectedValue(new QueryFailedError('secret sql'));
      const e = await thrown(
        controller.getProfile({ userId: 'a' }, 'a', req, reply),
      );
      expect(e.getResponse()).toEqual({
        statusCode: 503,
        code: 'service_unavailable',
        message: 'Service temporarily unavailable',
      });
      expect(audit.read).toHaveBeenCalledWith(
        expect.objectContaining({
          result: 'unavailable',
          dependency: 'database',
          errorName: 'Error',
        }),
      );
    });
  });

  describe('photo', () => {
    it('found returns a StreamableFile of image/webp', async () => {
      profile.openPhoto.mockResolvedValue({
        kind: 'found',
        body: Readable.from(['x']),
      });
      const r = await controller.getPhoto({ userId: 'a' }, 'a', req, reply);
      expect(r).toBeInstanceOf(StreamableFile);
      expect(r.getHeaders().type).toBe('image/webp');
      expect(header).toHaveBeenCalledWith(
        'Cache-Control',
        'private, max-age=300',
      );
      expect(header).toHaveBeenCalledWith('X-Content-Type-Options', 'nosniff');
      expect(audit.read).not.toHaveBeenCalled();
    });

    it('declares no static @Header (it would also apply to errors)', () => {
      expect(
        Reflect.getMetadata(
          HEADERS_METADATA,
          // eslint-disable-next-line @typescript-eslint/unbound-method
          UsersController.prototype.getPhoto,
        ),
      ).toBeUndefined();
    });

    it.each([
      ['inconsistent', {}],
      ['unavailable', { errorName: 'X' }],
      ['not_found', {}],
    ])('%s sets no cache headers', async (kind, extra) => {
      profile.openPhoto.mockResolvedValue({ kind, ...extra });
      await thrown(controller.getPhoto({ userId: 'a' }, 'a', req, reply));
      expect(header).not.toHaveBeenCalled();
    });

    it('destroys the opened stream when the success audit throws', async () => {
      const body = Readable.from(['x']);
      profile.openPhoto.mockResolvedValue({ kind: 'found', body });
      audit.read.mockImplementation(() => {
        throw new Error('log down');
      });
      await expect(
        controller.getPhoto({ userId: 'b' }, 'a', req, reply),
      ).rejects.toThrow('log down');
      expect(body.destroyed).toBe(true);
    });

    it('inconsistent is 503 and logs no key', async () => {
      profile.openPhoto.mockResolvedValue({ kind: 'inconsistent' });
      const e = await thrown(
        controller.getPhoto({ userId: 'b' }, 'a', req, reply),
      );
      expect(e.getStatus()).toBe(503);
      expect(audit.read).toHaveBeenCalledWith(
        expect.objectContaining({
          result: 'inconsistent',
          dependency: 'storage',
          operation: 'photo',
        }),
      );
      expect(JSON.stringify(e.getResponse())).not.toContain(KEY);
      expect(JSON.stringify(audit.read.mock.calls)).not.toContain(KEY);
    });

    it('storage unavailable is 503', async () => {
      profile.openPhoto.mockResolvedValue({
        kind: 'unavailable',
        errorName: 'S3Error',
      });
      const e = await thrown(
        controller.getPhoto({ userId: 'a' }, 'a', req, reply),
      );
      expect(e.getStatus()).toBe(503);
      expect(audit.read).toHaveBeenCalledWith(
        expect.objectContaining({
          result: 'unavailable',
          dependency: 'storage',
          errorName: 'S3Error',
        }),
      );
    });

    it('not_found is 404', async () => {
      profile.openPhoto.mockResolvedValue({ kind: 'not_found' });
      const e = await thrown(
        controller.getPhoto({ userId: 'a' }, 'a', req, reply),
      );
      expect(e.getStatus()).toBe(404);
      expect(audit.read).toHaveBeenCalledWith(
        expect.objectContaining({ result: 'not_found', operation: 'photo' }),
      );
    });

    it('service rejection is 503 audited database', async () => {
      profile.openPhoto.mockRejectedValue(new TypeError('x'));
      const e = await thrown(
        controller.getPhoto({ userId: 'a' }, 'a', req, reply),
      );
      expect(e.getStatus()).toBe(503);
      expect(audit.read).toHaveBeenCalledWith(
        expect.objectContaining({
          result: 'unavailable',
          dependency: 'database',
          errorName: 'TypeError',
        }),
      );
    });
  });

  it.each(['getProfile', 'getPhoto'] as const)(
    '%s requires users:read with foreign read_any',
    (name) => {
      expect(
        Reflect.getMetadata(PERMISSION_KEY, UsersController.prototype[name]),
      ).toEqual({
        permission: 'users',
        action: 'read',
        foreign: { param: 'userId', action: 'read_any' },
      });
    },
  );
});
