import { describe, it, expect, vi } from 'vitest';
import {
  checkPermission,
  validateResourceOwnership,
  detectMissingAuthMiddleware,
  VibeShieldAuthorizationError,
  UserContext,
  createPermissionMatrix
} from '../src/core/auth/authorization-protector.js';
import {
  requireAuth,
  requireRole,
  requirePermission,
  requireOwnership
} from '../src/adapters/http/authorization.js';

describe('VibeShield Authorization & Access Control Protector', () => {
  describe('checkPermission', () => {
    it('1. should allow admin role to access everything', () => {
      const user: UserContext = { id: 1, role: 'admin', permissions: [] };
      expect(checkPermission(user, 'users', 'delete')).toBe(true);
      expect(checkPermission(user, 'settings', 'admin')).toBe(true);
      expect(checkPermission(user, 'any_resource', 'read')).toBe(true);
    });

    it('2. should check direct permissions matching exact resource:action', () => {
      const user: UserContext = { id: 2, role: 'guest', permissions: ['posts:delete'] };
      expect(checkPermission(user, 'posts', 'delete')).toBe(true);
      expect(checkPermission(user, 'posts', 'read')).toBe(true); // allowed via guest matrix
      expect(checkPermission(user, 'posts', 'write')).toBe(false);
    });

    it('3. should check direct permissions matching resource wildcard (resource:*)', () => {
      const user: UserContext = { id: 3, role: 'guest', permissions: ['settings:*'] };
      expect(checkPermission(user, 'settings', 'read')).toBe(true);
      expect(checkPermission(user, 'settings', 'write')).toBe(true);
      expect(checkPermission(user, 'settings', 'admin')).toBe(true);
      expect(checkPermission(user, 'posts', 'write')).toBe(false);
    });

    it('4. should check global wildcard (*:*)', () => {
      const user: UserContext = { id: 4, role: 'guest', permissions: ['*:*'] };
      expect(checkPermission(user, 'settings', 'admin')).toBe(true);
      expect(checkPermission(user, 'users', 'delete')).toBe(true);
    });

    it('5. should use PERMISSION_MATRIX for user role (posts:read, posts:write, users:read, settings:read)', () => {
      const user: UserContext = { id: 5, role: 'user', permissions: [] };
      expect(checkPermission(user, 'posts', 'read')).toBe(true);
      expect(checkPermission(user, 'posts', 'write')).toBe(true);
      expect(checkPermission(user, 'posts', 'delete')).toBe(false);
      expect(checkPermission(user, 'users', 'read')).toBe(true);
      expect(checkPermission(user, 'users', 'write')).toBe(false);
      expect(checkPermission(user, 'settings', 'read')).toBe(true);
      expect(checkPermission(user, 'settings', 'write')).toBe(false);
    });

    it('6. should use PERMISSION_MATRIX for guest role (only posts:read)', () => {
      const user: UserContext = { id: 6, role: 'guest', permissions: [] };
      expect(checkPermission(user, 'posts', 'read')).toBe(true);
      expect(checkPermission(user, 'posts', 'write')).toBe(false);
      expect(checkPermission(user, 'users', 'read')).toBe(false);
      expect(checkPermission(user, 'settings', 'read')).toBe(false);
    });

    it('7. should return false for unsupported resource or action combinations', () => {
      const user: UserContext = { id: 7, role: 'guest', permissions: [] };
      expect(checkPermission(user, 'unknown_resource', 'read')).toBe(false);
    });
  });

  describe('validateResourceOwnership', () => {
    it('8. should return true if user is admin', () => {
      expect(validateResourceOwnership('user-123', 'post-456', 'user-789', 'admin')).toBe(true);
    });

    it('9. should return true if userId matches resourceOwnerId', () => {
      expect(validateResourceOwnership('user-123', 'post-456', 'user-123')).toBe(true);
    });

    it('10. should return false if userId does not match resourceOwnerId', () => {
      expect(validateResourceOwnership('user-123', 'post-456', 'user-789')).toBe(false);
    });

    it('11. should handle numeric and string type mismatches gracefully', () => {
      expect(validateResourceOwnership(123, 'post-456', '123')).toBe(true);
      expect(validateResourceOwnership('123', 'post-456', 123)).toBe(true);
    });
  });

  describe('detectMissingAuthMiddleware', () => {
    it('12. should return safe with empty findings for empty code', () => {
      const result = detectMissingAuthMiddleware('');
      expect(result.safe).toBe(true);
      expect(result.findings).toHaveLength(0);
    });

    it('13. should flag Express admin route defined without auth keyword as critical', () => {
      const code = `
        app.get('/admin/users', (req, res) => {});
      `;
      const result = detectMissingAuthMiddleware(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('critical');
      expect(result.findings[0].rule).toBe('auth-admin-route');
      expect(result.findings[0].pattern).toBe('Admin route without a visible authentication or role check');
    });

    it('14. should not flag Express admin route if the router has a guard before it', () => {
      const code = `
        router.use(requireAuth);
        router.get('/admin/settings', handler);
      `;
      const result = detectMissingAuthMiddleware(code);
      expect(result.safe).toBe(true);
    });

    it('15. should flag decorator style admin route missing auth (Python source)', () => {
      const code = `
        @app.route('/admin')
        def admin(): pass
      `;
      const result = detectMissingAuthMiddleware(code, { language: 'python' });
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].rule).toBe('auth-admin-route');
    });

    it('16. should flag sensitive user endpoint without any check as warning', () => {
      const code = `
        app.get('/api/users/:userId', (req, res) => {});
      `;
      const result = detectMissingAuthMiddleware(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('warning');
      expect(result.findings[0].rule).toBe('auth-object-route');
    });

    it('17. should not flag sensitive user endpoint if ownership check is present', () => {
      const code = `
        app.get('/api/users/:userId', requireOwnership('userId'), (req, res) => {});
      `;
      const result = detectMissingAuthMiddleware(code);
      expect(result.safe).toBe(true);
    });

    it('18. should flag Next.js HTTP method exports without a check as high', () => {
      const code = `
        export async function DELETE(req: Request) {
          return new Response("Deleted");
        }
      `;
      const result = detectMissingAuthMiddleware(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].severity).toBe('high');
      expect(result.findings[0].rule).toBe('auth-state-changing-route');
    });

    it('19. an auth import the handler never uses does not hide the finding; a used guard does', () => {
      const unused = `
        import { requireAuth } from '../middleware/authorization';
        export async function DELETE(req: Request) {
          return new Response("Deleted");
        }
      `;
      expect(detectMissingAuthMiddleware(unused).findings.map((finding) => finding.rule)).toEqual(['auth-state-changing-route']);
      const used = `
        import { requireAuth } from '../middleware/authorization';
        export const DELETE = requireAuth(async (req: Request) => new Response("Deleted"));
      `;
      expect(detectMissingAuthMiddleware(used).safe).toBe(true);
    });

    it('20. should sort findings by line number', () => {
      const code = `
        app.get('/api/users/:userId', (req, res) => {});
        app.get('/admin', (req, res) => {});
      `;
      const result = detectMissingAuthMiddleware(code);
      expect(result.safe).toBe(false);
      expect(result.findings).toHaveLength(2);
      expect(result.findings[0].line).toBe(2);
      expect(result.findings[1].line).toBe(3);
    });

    it('20b. a guard word in a comment or a string is not a guard (AZ-11)', () => {
      expect(detectMissingAuthMiddleware("// TODO: add requireAuth here\napp.delete('/admin/users/:id', remove);").safe).toBe(false);
      expect(detectMissingAuthMiddleware("app.get('/admin', (req, res) => res.send('It Depends'));").safe).toBe(false);
    });

    it('20c. does not flag a public read route (AZ-11)', () => {
      expect(detectMissingAuthMiddleware("app.get('/posts/:slug', showPublicPost);").safe).toBe(true);
    });
  });

  describe('requireAuth Middleware', () => {
    const user = (overrides: Record<string, unknown> = {}) => ({ id: 'user-1', role: 'user', permissions: [], ...overrides });

    /** Express isteğini çalıştırır; next çağrısını ve varsa yanıtı döndürür. */
    async function runExpress(middleware: any, req: any) {
      const next = vi.fn();
      const res: any = { statusCode: 0, body: undefined };
      res.status = (code: number) => { res.statusCode = code; return res; };
      res.json = (body: unknown) => { res.body = body; return res; };
      await middleware(req, res, next);
      return { next, res };
    }

    describe('Express Mode', () => {
      it('21. should pass when public option is true', async () => {
        const { next } = await runExpress(requireAuth({ public: true }), {});
        expect(next).toHaveBeenCalledTimes(1);
      });

      it('22. should answer 401 when user context is missing', async () => {
        const { next, res } = await runExpress(requireAuth(), {});
        expect(res.statusCode).toBe(401);
        expect(res.body.error).toBe('Unauthorized');
        expect(next).not.toHaveBeenCalled();
      });

      it('22b. should reject a truthy but non-object user', async () => {
        const { next, res } = await runExpress(requireAuth(), { user: true });
        expect(res.statusCode).toBe(401);
        expect(next).not.toHaveBeenCalled();
      });

      it('23. should answer 403 when the role does not match', async () => {
        const { next, res } = await runExpress(requireAuth({ roles: ['admin'] }), { user: user() });
        expect(res.statusCode).toBe(403);
        expect(res.body.message).toMatch(/Required role not matched/);
        expect(next).not.toHaveBeenCalled();
      });

      it('24. should pass when user role matches one of allowed roles', async () => {
        const { next } = await runExpress(requireAuth({ roles: ['user', 'moderator'] }), { user: user() });
        expect(next).toHaveBeenCalledTimes(1);
      });

      it('25. should bypass role restrictions if user is admin', async () => {
        const { next } = await runExpress(requireAuth({ roles: ['user'] }), { user: user({ role: 'admin' }) });
        expect(next).toHaveBeenCalledTimes(1);
      });

      it('26. should answer 403 when a required permission is not granted', async () => {
        const req = { user: user({ role: 'guest', permissions: ['posts:read'] }) };
        const { next, res } = await runExpress(requireAuth({ permissions: ['posts:write'] }), req);
        expect(res.statusCode).toBe(403);
        expect(res.body.message).toMatch(/Required permission "posts:write" not granted/);
        expect(next).not.toHaveBeenCalled();
      });

      it('27. should pass when required permission is granted', async () => {
        const req = { user: user({ permissions: ['posts:write'] }) };
        const { next } = await runExpress(requireAuth({ permissions: ['posts:write'] }), req);
        expect(next).toHaveBeenCalledTimes(1);
      });

      it('27b. should not weaken a malformed three-part permission requirement', async () => {
        const req = { user: user({ permissions: ['files:read'] }) };
        const { next, res } = await runExpress(requireAuth({ permissions: ['files:read:all'] }), req);
        expect(res.statusCode).toBe(403);
        expect(next).not.toHaveBeenCalled();
      });

      it('28. should pass ownership when the server-set owner matches', async () => {
        const req = { user: user(), params: { id: 'post-10' }, resourceOwnerId: 'user-1' };
        const { next } = await runExpress(requireAuth({ resourceIdParam: 'id' }), req);
        expect(next).toHaveBeenCalledTimes(1);
      });

      it('29. should answer 403 when the owner does not match', async () => {
        const req = { user: user(), params: { id: 'post-10' }, resourceOwnerId: 'user-2' };
        const { next, res } = await runExpress(requireAuth({ resourceIdParam: 'id' }), req);
        expect(res.statusCode).toBe(403);
        expect(res.body.message).toMatch(/Resource ownership verification failed/);
        expect(next).not.toHaveBeenCalled();
      });

      it('30. should bypass ownership checks if user is admin', async () => {
        const req = { user: user({ id: 'user-admin', role: 'admin' }), params: { id: 'post-10' }, resourceOwnerId: 'user-2' };
        const { next } = await runExpress(requireAuth({ resourceIdParam: 'id' }), req);
        expect(next).toHaveBeenCalledTimes(1);
      });

      it('30b. should never trust an owner id sent in the request body', async () => {
        for (const body of [{ ownerId: 'user-1' }, { userId: 'user-1' }]) {
          const req = { user: user(), params: { id: 'post-10' }, query: {}, body };
          const { next, res } = await runExpress(requireOwnership('id'), req);
          expect(res.statusCode).toBe(403);
          expect(next).not.toHaveBeenCalled();
        }
      });

      it('30c. should deny when no owner information is available', async () => {
        const req = { user: user(), params: { id: 'post-10' }, query: {}, body: {} };
        const { next, res } = await runExpress(requireOwnership('id'), req);
        expect(res.statusCode).toBe(403);
        expect(next).not.toHaveBeenCalled();
      });

      it('30d. should deny when the resource id parameter is missing', async () => {
        const req = { user: user(), params: { id: 'post-10' }, resourceOwnerId: 'user-1' };
        const { next, res } = await runExpress(requireOwnership('postId'), req);
        expect(res.statusCode).toBe(403);
        expect(next).not.toHaveBeenCalled();
      });

      it('30e. should not fall through to the body when the server-set owner is falsy', async () => {
        const req = { user: user({ id: 5 }), params: { id: '9' }, resourceOwnerId: 0, body: { ownerId: 5 } };
        const { next, res } = await runExpress(requireOwnership('id'), req);
        expect(res.statusCode).toBe(403);
        expect(next).not.toHaveBeenCalled();
      });

      it('30f. should deny when the user has no id', async () => {
        const req = { user: { role: 'user' }, params: { id: '9' }, resourceOwnerId: undefined, body: { ownerId: 'undefined' } };
        const { next, res } = await runExpress(requireOwnership('id'), req);
        expect(res.statusCode).toBe(403);
        expect(next).not.toHaveBeenCalled();
      });

      it('30g. should resolve the owner through getResourceOwnerId', async () => {
        const owners: Record<string, string> = { 'post-10': 'user-1', 'post-11': 'user-2' };
        const middleware = requireOwnership('id', { getResourceOwnerId: async (id) => owners[id] });
        const own = await runExpress(middleware, { user: user(), params: { id: 'post-10' } });
        const other = await runExpress(middleware, { user: user(), params: { id: 'post-11' } });
        const unknown = await runExpress(middleware, { user: user(), params: { id: 'post-99' } });
        expect(own.next).toHaveBeenCalledTimes(1);
        expect(other.res.statusCode).toBe(403);
        expect(unknown.res.statusCode).toBe(403);
      });

      it('30h. should deny when the owner lookup throws', async () => {
        const middleware = requireOwnership('id', { getResourceOwnerId: () => { throw new Error('db down'); } });
        const { next, res } = await runExpress(middleware, { user: user(), params: { id: 'post-10' } });
        expect(res.statusCode).toBe(403);
        expect(res.body.message).not.toMatch(/db down/);
        expect(next).not.toHaveBeenCalled();
      });

      it('30i. should support resources that are the user themselves', async () => {
        const middleware = requireOwnership('userId', { resourceIsOwner: true });
        const own = await runExpress(middleware, { user: user({ id: 7 }), params: { userId: '7' } });
        const other = await runExpress(middleware, { user: user({ id: 7 }), params: { userId: '8' } });
        expect(own.next).toHaveBeenCalledTimes(1);
        expect(other.res.statusCode).toBe(403);
      });

      it('30j. should not crash when params and query are absent', async () => {
        const { res } = await runExpress(requireOwnership('id'), { user: user() });
        expect(res.statusCode).toBe(403);
      });

      it('30k. should pass the error to next() when no response object is usable', async () => {
        const next = vi.fn();
        await requireAuth()({}, {}, next);
        expect(next).toHaveBeenCalledTimes(1);
        const error = next.mock.calls[0][0];
        expect(error).toBeInstanceOf(VibeShieldAuthorizationError);
        expect(error.status).toBe(401);
      });
    });

    describe('Next.js Mode', () => {
      const mockHandler = vi.fn().mockImplementation(async () => new Response('Success'));
      const getUser = async (req: Request) => {
        const id = req.headers.get('x-test-user');
        return id ? { id, role: 'user', permissions: [] } : null;
      };
      const request = (url: string, userId?: string, init: RequestInit = {}) =>
        new Request(url, { ...init, headers: userId ? { 'x-test-user': userId } : {} });

      it('31. should pass when public option is true', async () => {
        const response = await requireAuth({ public: true })(mockHandler)(request('http://localhost/api'));
        expect(await response.text()).toBe('Success');
      });

      it('32. should return 401 when the user is missing', async () => {
        const response = await requireAuth({ getUser })(mockHandler)(request('http://localhost/api'));
        expect(response.status).toBe(401);
        expect((await response.json()).error).toBe('Unauthorized');
      });

      it('32b. should authenticate a real Request through getUser', async () => {
        const response = await requireAuth({ getUser })(mockHandler)(request('http://localhost/api', 'user-1'));
        expect(await response.text()).toBe('Success');
      });

      it('33. should read the resource id from the route context params', async () => {
        const owners: Record<string, string> = { '10': 'user-1', '11': 'user-2' };
        const wrapped = requireAuth({ getUser, resourceIdParam: 'id', getResourceOwnerId: (id) => owners[id] })(mockHandler);
        const own = await wrapped(request('http://localhost/api/posts/10', 'user-1'), { params: { id: '10' } });
        const other = await wrapped(request('http://localhost/api/posts/11', 'user-1'), { params: { id: '11' } });
        expect(own.status).toBe(200);
        expect(other.status).toBe(403);
      });

      it('33b. should await Next.js 15 promise params', async () => {
        const wrapped = requireAuth({ getUser, resourceIdParam: 'id', getResourceOwnerId: () => 'user-2' })(mockHandler);
        const response = await wrapped(request('http://localhost/api/posts/11', 'user-1'), { params: Promise.resolve({ id: '11' }) });
        expect(response.status).toBe(403);
      });

      it('34. should never trust an owner id sent in the request body', async () => {
        const wrapped = requireAuth({ getUser, resourceIdParam: 'postId' })(mockHandler);
        const req = request('http://localhost/api/posts?postId=post-10', 'user-1', {
          method: 'POST',
          body: JSON.stringify({ ownerId: 'user-1', userId: 'user-1' }),
        });
        expect((await wrapped(req)).status).toBe(403);
      });

      it('34b. should deny when the id is missing even if a mismatching owner was set', async () => {
        const wrapped = requireAuth({ resourceIdParam: 'id' })(mockHandler);
        const webReq = { user: { id: 'attacker', role: 'user' }, resourceOwnerId: 'victim', url: 'http://localhost/api/posts/999' };
        expect((await wrapped(webReq)).status).toBe(403);
      });

      it('34c. should pass the route context through to the handler', async () => {
        const handler = vi.fn().mockImplementation(async () => new Response('ok'));
        const context = { params: { id: '1' } };
        await requireAuth({ public: true })(handler)(request('http://localhost/api'), context);
        expect(handler.mock.calls[0][1]).toBe(context);
      });
    });
  });

  describe('Helper Wrappers', () => {
    it('35. requireRole should deny users without the role', async () => {
      const next = vi.fn();
      await requireRole(['admin'])({ user: { id: 1, role: 'user', permissions: [] } }, {}, next);
      expect(next.mock.calls[0][0]).toBeInstanceOf(VibeShieldAuthorizationError);
      expect(next.mock.calls[0][0].status).toBe(403);
    });

    it('36. requirePermission should check permissions successfully', async () => {
      const next = vi.fn();
      await requirePermission(['posts:write'])({ user: { id: 1, role: 'user', permissions: ['posts:write'] } }, {}, next);
      expect(next).toHaveBeenCalledWith();
    });

    it('37. requireOwnership should check ownership successfully', async () => {
      const next = vi.fn();
      const req = { user: { id: 'user-1', role: 'user', permissions: [] }, params: { id: 'post-10' }, resourceOwnerId: 'user-1' };
      await requireOwnership('id')(req, {}, next);
      expect(next).toHaveBeenCalledWith();
    });
  });

  describe('Hardening', () => {
    it('H1. validateResourceOwnership should reject missing or non-primitive ids', () => {
      expect(validateResourceOwnership(undefined, 'x', undefined)).toBe(false);
      expect(validateResourceOwnership(null, 'x', 'null')).toBe(false);
      expect(validateResourceOwnership({ a: 1 }, 'x', { b: 2 })).toBe(false);
      expect(validateResourceOwnership([7], 'x', 7)).toBe(false);
      expect(validateResourceOwnership('', 'x', '')).toBe(false);
      expect(validateResourceOwnership(0, 'x', '0')).toBe(true);
    });

    it('H2. checkPermission should not substring-match string permissions', () => {
      const scoped = { id: 1, role: 'none', permissions: 'reposts:delete-own users:readonly' } as any;
      expect(checkPermission(scoped, 'posts', 'delete')).toBe(false);
      expect(checkPermission(scoped, 'users', 'read')).toBe(false);
    });

    it('H3. checkPermission should ignore inherited object properties', () => {
      expect(checkPermission('constructor', 'name', 'Object')).toBe(false);
      expect(checkPermission('user', 'constructor', 'read')).toBe(false);
      expect(checkPermission('__proto__', 'toString', 'read')).toBe(false);
      expect(checkPermission(undefined as any, 'posts', 'read')).toBe(false);
    });

    it('H4. createPermissionMatrix should not be polluted through __proto__', () => {
      const matrix = createPermissionMatrix(JSON.parse('{"__proto__":{"anyrole":{"users":["admin"]}}}'));
      expect(checkPermission('anyrole', 'users', 'delete', matrix)).toBe(false);
    });

    it('H5. createPermissionMatrix should not share arrays with the default matrix', () => {
      const matrix = createPermissionMatrix({});
      matrix.guest.posts.push('delete');
      expect(checkPermission('guest', 'posts', 'delete')).toBe(false);
    });

    it('H6. authorization errors should carry an HTTP status', () => {
      expect(new VibeShieldAuthorizationError('x').status).toBe(403);
      expect(new VibeShieldAuthorizationError('x', 401).statusCode).toBe(401);
    });
  });

  describe('Custom Permission Matrix', () => {
    it('38. should merge custom matrix with default matrix', () => {
      const customMatrix = createPermissionMatrix({
        moderator: {
          posts: ['read', 'write', 'delete'],
        },
      });

      expect(customMatrix.moderator).toBeDefined();
      expect(customMatrix.moderator.posts).toEqual(['read', 'write', 'delete']);
      expect(customMatrix.admin.users).toContain('delete'); // Defaults preserved
    });

    it('39. should check permissions using custom matrix', () => {
      const customMatrix = createPermissionMatrix({
        moderator: {
          posts: ['read', 'write', 'delete'],
        },
      });

      expect(checkPermission('moderator', 'posts', 'delete', customMatrix)).toBe(true);
      expect(checkPermission('moderator', 'users', 'read', customMatrix)).toBe(false);
      expect(checkPermission('user', 'posts', 'write', customMatrix)).toBe(true); // Defaults work
    });
  });
});
