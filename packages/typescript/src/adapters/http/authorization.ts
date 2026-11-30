import {
  VibeShieldAuthorizationError,
  checkPermission,
  isValidIdentifier,
  parsePermission,
  validateResourceOwnership,
} from '../../core/auth/authorization-protector.js';
import type { PermissionMatrix } from '../../core/auth/authorization-protector.js';

type MaybePromise<T> = T | Promise<T>;

export interface AuthOptions {
  /** İzin verilen roller. `admin` rolü her zaman geçer. */
  roles?: string[];
  /** `resource:action` biçiminde gerekli izinler; hepsi sağlanmalıdır. */
  permissions?: string[];
  /** Sahiplik kontrolünde kaynak kimliğinin okunacağı rota/sorgu parametresinin adı. */
  resourceIdParam?: string;
  /** `true` ise hiçbir kontrol yapılmaz. */
  public?: boolean;
  /**
   * Kullanıcıyı istekten çözer (oturum, JWT vb.). Verilmezse `req.user` okunur.
   * Next.js Route Handler'larında gerçek `Request` nesnesinde `user` olmadığı için gereklidir.
   */
  getUser?: (req: any) => MaybePromise<unknown>;
  /**
   * Kaynağın sahibini SUNUCU tarafında (ör. veritabanından) döndürür.
   * Verilmezse önceki bir middleware'in atadığı `req.resourceOwnerId` okunur.
   * Sahip hiçbir zaman istek gövdesinden okunmaz.
   */
  getResourceOwnerId?: (resourceId: string, req: any) => MaybePromise<unknown>;
  /** Kaynak kullanıcının kendisiyse (ör. `/users/:id`) `true`: sahip = kaynak kimliği. */
  resourceIsOwner?: boolean;
  /** Rol tabanlı izinler için özel matris. */
  permissionMatrix?: PermissionMatrix;
}

/** Kontrollerin çalıştığı, çatıdan bağımsız istek görünümü. */
interface AuthContext {
  req: any;
  params: Record<string, unknown>;
  query: Record<string, unknown>;
}

function firstDefined(...values: unknown[]): unknown {
  return values.find((value) => value !== undefined && value !== null);
}

/**
 * Express ve Next.js için ortak yetki kontrolü. Başarısızlıkta
 * `VibeShieldAuthorizationError` fırlatır (401 veya 403); hiçbir yol sessizce geçmez.
 */
async function authorize(ctx: AuthContext, options: AuthOptions): Promise<void> {
  const user: any = options.getUser ? await options.getUser(ctx.req) : ctx.req?.user;
  if (!user || typeof user !== 'object') {
    throw new VibeShieldAuthorizationError('Authentication required: User context missing', 401);
  }

  if (options.roles && user.role !== 'admin' && !options.roles.includes(user.role)) {
    throw new VibeShieldAuthorizationError('Forbidden: Required role not matched');
  }

  for (const permission of options.permissions ?? []) {
    const { resource, action } = parsePermission(permission);
    if (!checkPermission(user, resource, action, options.permissionMatrix)) {
      throw new VibeShieldAuthorizationError(`Forbidden: Required permission "${permission}" not granted`);
    }
  }

  if (options.resourceIdParam) {
    await verifyOwnership(ctx, user, options);
  }
}

async function verifyOwnership(ctx: AuthContext, user: any, options: AuthOptions): Promise<void> {
  const denied = () =>
    new VibeShieldAuthorizationError('Forbidden: Resource ownership verification failed (IDOR)');

  if (user.role === 'admin') return;

  const param = options.resourceIdParam as string;
  const resourceId = firstDefined(ctx.params[param], ctx.query[param], ctx.req?.resourceId);
  if (!isValidIdentifier(resourceId)) throw denied();

  let resourceOwnerId: unknown;
  if (options.getResourceOwnerId) {
    resourceOwnerId = await options.getResourceOwnerId(String(resourceId), ctx.req);
  } else if (options.resourceIsOwner) {
    resourceOwnerId = resourceId;
  } else {
    resourceOwnerId = ctx.req?.resourceOwnerId;
  }

  if (!validateResourceOwnership(user.id, resourceId, resourceOwnerId, user.role)) {
    throw denied();
  }
}

function toAuthorizationError(error: unknown): VibeShieldAuthorizationError {
  if (error instanceof VibeShieldAuthorizationError) return error;
  // Kullanıcı ya da sahip çözülürken oluşan beklenmeyen hata erişimi açmamalı.
  return new VibeShieldAuthorizationError('Forbidden: Authorization check failed');
}

function errorBody(error: VibeShieldAuthorizationError) {
  return {
    error: error.status === 401 ? 'Unauthorized' : 'Forbidden',
    message: error.message,
  };
}

function queryFromUrl(rawUrl: unknown): Record<string, unknown> {
  try {
    return Object.fromEntries(new URL(String(rawUrl ?? ''), 'http://localhost').searchParams.entries());
  } catch {
    return {};
  }
}

/**
 * Kimlik doğrulama ve yetki kontrolü.
 *
 * - Express: `app.get('/x', requireAuth({...}), handler)`. Reddedilen istek 401/403 JSON yanıtı alır.
 * - Next.js: `export const GET = requireAuth({...})(handler)`. Reddedilen istek 401/403 `Response` döner.
 */
export function requireAuth(options: AuthOptions = {}) {
  return (req: any, res?: any, next?: any): any => {
    // Next.js Route Handler sarmalayıcısı: ilk argüman handler fonksiyonudur.
    if (typeof req === 'function') {
      const handler = req;
      return async (webReq: any, routeContext?: any, ...rest: any[]) => {
        if (!options.public) {
          try {
            // Next.js 15'te `params` bir Promise'tir.
            const params = (await routeContext?.params) ?? {};
            await authorize({ req: webReq, params, query: queryFromUrl(webReq?.url) }, options);
          } catch (error) {
            const authError = toAuthorizationError(error);
            return Response.json(errorBody(authError), { status: authError.status });
          }
        }
        return handler(webReq, routeContext, ...rest);
      };
    }

    // Express middleware
    const proceed = () => {
      if (typeof next === 'function') next();
    };
    if (options.public) {
      proceed();
      return Promise.resolve();
    }

    return authorize({ req, params: req?.params ?? {}, query: req?.query ?? {} }, options).then(
      proceed,
      (error) => {
        const authError = toAuthorizationError(error);
        if (res && typeof res.status === 'function') {
          res.status(authError.status).json(errorBody(authError));
        } else if (typeof next === 'function') {
          next(authError);
        } else {
          throw authError;
        }
      }
    );
  };
}

export function requireRole(roles: string[]) {
  return requireAuth({ roles });
}

export function requirePermission(permissions: string[]) {
  return requireAuth({ permissions });
}

/**
 * Sahiplik (IDOR) kontrolü. Sahip bilgisi `getResourceOwnerId`, `resourceIsOwner`
 * ya da sunucunun atadığı `req.resourceOwnerId` üzerinden gelir; hiçbiri yoksa istek reddedilir.
 */
export function requireOwnership(
  resourceIdParam: string,
  options: Pick<AuthOptions, 'getUser' | 'getResourceOwnerId' | 'resourceIsOwner'> = {}
) {
  return requireAuth({ ...options, resourceIdParam });
}
