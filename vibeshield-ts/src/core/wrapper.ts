import { VibeShieldOptions, SecurityOptions } from '../types/index.js';
import { sanitize, sanitizeString, sanitizeUrl, isUnsafeQueryKey, VibeShieldSanitizationError } from './sanitizer.js';
import { globalCache } from './cache.js';
import { handleError } from './errorHandler.js';
import { processCryptoFields } from './security/crypto.js';
import {
  assertValidSourceSchemas,
  JsonBody,
  pairsToRecord,
  readJsonBody,
  SourceInputs,
  SourceSchemas,
  validateSources,
  validationErrorResponse,
  INVALID_JSON_BODY,
} from './request-validation.js';
import { startAuditTimer, endAuditTimer, logAudit, logPerformanceWarning } from './logging.js';

/**
 * Bir isteğin tüm vekilleri (asıl istek ve `clone()` kopyaları) arasında paylaşılan durum.
 * Gövde yalnızca bir kez, asıl isteğin kopyasından okunur; böylece `json()` / `text()` /
 * `formData()` tekrar tekrar çağrılabilir ve asıl akış tüketilmez.
 */
interface RequestState {
  source: Request;
  rawText?: Promise<string>;
  json?: Promise<unknown>;
  formData?: Promise<FormData>;
  /** Şemadan geçmiş (temizlenmiş, beyaz listelenmiş) gövde; varsa `json()` bunu döner. */
  validatedBody?: { data: unknown };
  /** İşleyicinin gördüğü URL (temizlenmiş, `querySchema` varsa beyaz listelenmiş sorgu). */
  url?: string;
}

function readRawText(state: RequestState): Promise<string> {
  if (!state.rawText) state.rawText = state.source.clone().text();
  return state.rawText;
}

function effectiveUrl(state: RequestState, securityOpts?: SecurityOptions): string {
  if (state.url === undefined) {
    state.url = securityOpts?.sanitizeQuery !== false ? sanitizeUrl(state.source.url, securityOpts) : state.source.url;
  }
  return state.url;
}

function searchParamsOf(url: string): URLSearchParams {
  try {
    return new URL(url).searchParams;
  } catch {
    return new URLSearchParams();
  }
}

/** Sorguyu doğrulanmış değerlerle değiştirir: şemada olmayan parametreler işleyiciye ulaşmaz. */
function replaceQuery(url: string, query: Record<string, unknown>): string {
  const parsed = new URL(url);
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    for (const item of Array.isArray(value) ? value : [value]) {
      if (item !== null && item !== undefined) params.append(key, String(item));
    }
  }
  parsed.search = params.toString();
  return parsed.toString();
}

/**
 * Form anahtarları JSON anahtarlarıyla aynı süzgeçten geçer; metin değerleri ve dosya adları
 * temizlenir, dosya içeriğine dokunulmaz.
 */
function sanitizeFormData(formData: FormData, securityOpts?: SecurityOptions): FormData {
  const clean = new FormData();
  for (const [key, value] of (formData as any).entries() as Iterable<[string, string | File]>) {
    if (isUnsafeQueryKey(key, securityOpts)) continue;
    if (typeof value === 'string') {
      // `sanitize` üzerinden: `skipFields` (parola alanları) kuralı JSON ile aynı işler.
      const field = sanitize({ [key]: value }, securityOpts) as Record<string, string>;
      if (Object.prototype.hasOwnProperty.call(field, key)) clean.append(key, field[key]);
    } else {
      clean.append(key, value, sanitizeString(value.name, securityOpts) || 'file');
    }
  }
  return clean;
}

/**
 * NextRequest.nextUrl için temizlenmiş görünüm. `searchParams` gerçek bir URLSearchParams
 * kopyasıdır: get/getAll/has/entries/forEach/keys/values/toString/size hepsi aynı veriyi görür.
 */
function createSanitizedNextUrl(nextUrl: any, safeUrl: string): any {
  const searchParams = searchParamsOf(safeUrl);
  const search = () => {
    const query = searchParams.toString();
    return query ? `?${query}` : '';
  };
  const href = () => {
    try {
      const parsed = new URL(String(nextUrl.href));
      parsed.search = search();
      const hashAt = safeUrl.indexOf('#');
      parsed.hash = hashAt === -1 ? '' : safeUrl.slice(hashAt);
      return parsed.toString();
    } catch {
      return safeUrl;
    }
  };

  return new Proxy(nextUrl, {
    get(target, prop) {
      if (prop === 'searchParams') return searchParams;
      if (prop === 'search') return search();
      if (prop === 'href') return href();
      if (prop === 'toString' || prop === 'toJSON') return href;
      const value = Reflect.get(target, prop, target);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
}

/**
 * Creates a sanitized ES6 Proxy wrapper over the original Request object.
 *
 * - `json()` and `formData()` return sanitized data (and the validated body when a schema is set).
 * - `text()`, `arrayBuffer()`, `blob()` and `body` return the raw bytes unmodified, so webhook
 *   signatures can be verified against exactly what was sent.
 * - `url` and `nextUrl` expose the sanitized query.
 * - `clone()` returns an equally protected request.
 */
function createSanitizedRequest(target: Request, options: VibeShieldOptions | undefined, state: RequestState): Request {
  const securityOpts = options?.security;
  const sanitizeBody = securityOpts?.sanitizeBody !== false;
  const rewritesUrl = securityOpts?.sanitizeQuery !== false || options?.querySchema !== undefined;
  const crypto = options?.crypto;

  const readJson = (): Promise<unknown> => {
    if (!state.json) {
      state.json = (async () => {
        let data: unknown;
        if (state.validatedBody) {
          data = state.validatedBody.data;
        } else {
          data = JSON.parse(await readRawText(state));
          if (sanitizeBody) data = sanitize(data, securityOpts);
        }
        if (crypto?.encryptFields && crypto.secretKey) {
          data = processCryptoFields(data, crypto.encryptFields, true, crypto.secretKey);
        }
        return data;
      })();
    }
    return state.json;
  };

  const readFormData = (): Promise<FormData> => {
    if (!state.formData) {
      state.formData = state.source
        .clone()
        .formData()
        .then((formData) => (sanitizeBody ? sanitizeFormData(formData, securityOpts) : formData));
    }
    return state.formData;
  };

  return new Proxy(target, {
    get(req, prop) {
      if (prop === 'json') return readJson;
      // Ham gövde değiştirilmez: imza doğrulaması gönderilen baytlarla yapılır.
      if (prop === 'text') return () => readRawText(state);
      if (prop === 'formData') return readFormData;
      if (prop === 'clone') return () => createSanitizedRequest(req.clone(), options, state);
      if (prop === 'url' && rewritesUrl) return effectiveUrl(state, securityOpts);
      if (prop === 'nextUrl' && rewritesUrl && (req as any).nextUrl) {
        return createSanitizedNextUrl((req as any).nextUrl, effectiveUrl(state, securityOpts));
      }

      // Alıcı olarak asıl nesne verilir: Request erişimcileri vekil üzerinde çalışmaz.
      const value = Reflect.get(req, prop, req);
      return typeof value === 'function' ? value.bind(req) : value;
    },
  });
}

const defaultKeyGenerator = (req: Request): string => {
  const url = new URL(req.url);
  // Sort query parameters for consistent keys
  const sortedParams = Array.from(url.searchParams.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([k, v]) => `${k}=${v}`)
    .join('&');

  return `${req.method}:${url.pathname}${sortedParams ? '?' + sortedParams : ''}`;
};

/**
 * Çatıların denetim akışı için fırlattığı hatalar (Next.js `redirect()`, `notFound()` ...)
 * bir `NEXT_` özeti taşır; bunlar hata değildir ve çatıya geri fırlatılmalıdır.
 */
function isFrameworkControlFlowError(error: unknown): boolean {
  if (error === null || typeof error !== 'object') return false;
  const digest = (error as { digest?: unknown }).digest;
  return typeof digest === 'string' && digest.startsWith('NEXT_');
}

async function readBodyForValidation(req: Request, state: RequestState, securityOpts?: SecurityOptions): Promise<JsonBody> {
  let rawText: string;
  try {
    rawText = await readRawText(state);
  } catch {
    // Gövde daha önce tüketilmiş: doğrulanamayan istek işleyiciye verilmez.
    return { kind: 'invalid', message: INVALID_JSON_BODY };
  }
  const body = readJsonBody(req.method, req.headers.get('content-type'), rawText);
  if (body.kind === 'json' && securityOpts?.sanitizeBody !== false) {
    // Önce temizle, sonra doğrula: şema, işleyicinin göreceği veriye uygulanır.
    return { kind: 'json', data: sanitize(body.data, securityOpts) };
  }
  return body;
}

/**
 * VibeShield: Zero-configuration interceptor wrapper for Next.js App Router API Routes.
 *
 * Throws `VibeShieldSchemaError` immediately when `validationSchema` / `querySchema` cannot be
 * enforced as written (unknown type or format, misplaced rule).
 */
export function vibeShield(
  handler: (req: Request, context?: any) => Promise<Response> | Response,
  options?: VibeShieldOptions
): (req: Request, context?: any) => Promise<Response> {
  const schemas: SourceSchemas = { body: options?.validationSchema, query: options?.querySchema };
  assertValidSourceSchemas(schemas);
  const securityOpts = options?.security;

  return async (req: Request, context?: any): Promise<Response> => {
    const logging = options?.logging;
    const auditStartTime = logging ? startAuditTimer() : undefined;

    const finish = (response: Response): Response => {
      if (logging && auditStartTime !== undefined) {
        const durationMs = endAuditTimer(auditStartTime);
        const path = new URL(req.url).pathname;
        if (logging.audit) logAudit(req.method, path, response.status, durationMs);
        if (logging.performanceThresholdMs && durationMs > logging.performanceThresholdMs) {
          logPerformanceWarning(req.method, path, durationMs, logging.performanceThresholdMs);
        }
      }
      return response;
    };

    const cacheEnabled = options?.cache?.enabled === true;
    const isGet = req.method.toUpperCase() === 'GET';
    let cacheKey = '';

    // 1. In-Memory Cache Lookup (Only for GET routes)
    if (cacheEnabled && isGet) {
      try {
        const generator = options?.cache?.keyGenerator || defaultKeyGenerator;
        cacheKey = generator(req);
        const cachedResponse = globalCache.get(cacheKey);
        if (cachedResponse) {
          return cachedResponse;
        }
      } catch (e) {
        // Fallback silently if cache lookup or key generation fails
      }
    }

    try {
      // 2. Route Params Sanitization (Next.js 13/14 object vs Next.js 15 Promise resolution)
      let sanitizedContext = context;
      if (context && typeof context === 'object') {
        sanitizedContext = { ...context };
        if (context.params && securityOpts?.sanitizeParams !== false) {
          const paramsVal = context.params;
          // Check if params is a Promise or Promise-like object (Next.js 15)
          if (
            paramsVal instanceof Promise ||
            (typeof paramsVal === 'object' && typeof paramsVal.then === 'function')
          ) {
            const resolvedParams = await paramsVal;
            const cleanParams = sanitize(resolvedParams, securityOpts);
            sanitizedContext.params = Promise.resolve(cleanParams);
          } else {
            // Standard plain object params (Next.js 13/14)
            sanitizedContext.params = sanitize(paramsVal, securityOpts);
          }
        }
      }

      // 3. Request Interception using Proxy
      const state: RequestState = { source: req };
      const sanitizedReq = createSanitizedRequest(req, options, state);

      // 3b. Validation: sorgu her metotta, gövde gövde taşıyan her istekte doğrulanır.
      if (schemas.body || schemas.query) {
        const inputs: SourceInputs = {};
        if (schemas.query) inputs.query = pairsToRecord(searchParamsOf(effectiveUrl(state, securityOpts)).entries());
        if (schemas.body) inputs.body = await readBodyForValidation(req, state, securityOpts);

        const { errors, validated } = validateSources(schemas, inputs);
        if (errors.length > 0) return finish(validationErrorResponse(errors));

        if (inputs.body?.kind === 'json') state.validatedBody = { data: validated.body };
        if (validated.query) state.url = replaceQuery(effectiveUrl(state, securityOpts), validated.query);
      }

      // 4. Handler Execution
      let response = await handler(sanitizedReq, sanitizedContext);

      // 4b. Transparent Response Decryption
      if (options?.crypto?.encryptFields && options.crypto.secretKey) {
        const contentType = response.headers.get('content-type') || '';
        if (contentType.includes('application/json')) {
          try {
            const resData = await response.clone().json();
            const decryptedData = processCryptoFields(resData, options.crypto.encryptFields, false, options.crypto.secretKey);
            response = new Response(JSON.stringify(decryptedData), {
              status: response.status,
              statusText: response.statusText,
              headers: response.headers,
            });
          } catch (e) {
            // Silently fallback if JSON parsing fails
          }
        }
      }

      // 5. In-Memory Cache Write (Only for successful GET responses)
      if (cacheEnabled && isGet && response.ok) {
        // Run cache write asynchronously without blocking client transmission
        globalCache.set(cacheKey, response, options?.cache?.ttl).catch(() => {});
      }

      return finish(response);
    } catch (error) {
      if (isFrameworkControlFlowError(error)) throw error;

      // Temizlenemeyen girdi (aşırı derin / döngüsel) istemci hatasıdır, sunucu hatası değil.
      if (error instanceof VibeShieldSanitizationError) {
        return finish(validationErrorResponse([], error.message));
      }

      // 6. Global Exception Middleware Mapping
      return finish(handleError(error, options?.errors));
    }
  };
}
