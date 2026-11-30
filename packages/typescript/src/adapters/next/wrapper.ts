import { VibeShieldOptions, SecurityOptions } from '../../types/index.js';
import { sanitize, sanitizeString, sanitizeUrl, isUnsafeQueryKey, VibeShieldSanitizationError } from '../../core/sanitization/sanitizer.js';
import { resolveCacheSettings } from '../../core/cache/cache-options.js';
import { buildCacheKey, HeaderLookup, requestCacheKey } from '../../core/cache/cache-policy.js';
import { handleError } from '../../core/errors/errorHandler.js';
import { processCryptoFields } from '../../core/crypto/crypto.js';
import {
  assertValidSourceSchemas,
  JsonBody,
  pairsToRecord,
  readJsonBody,
  SourceSchemas,
  validateSources,
  validationErrorResponse,
  INVALID_JSON_BODY,
} from '../../core/validation/request-validation.js';
import { SchemaDefinition } from '../../core/validation/schema-validator.js';
import { startAuditTimer, endAuditTimer, logAudit, logPerformanceWarning } from '../../core/errors/logging.js';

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
      // Kopya da aynı temizlenmiş sorguyu görmeli; aksi halde `nextUrl.clone().searchParams` ham veridir.
      if (prop === 'clone' && typeof target.clone === 'function') {
        return () => createSanitizedNextUrl(target.clone(), safeUrl);
      }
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
    // Her çağrı kendi kopyasını alır: bir okuyucunun değişikliği diğerini (ya da `clone()`'u) etkilemez.
    return state.json.then((data) => structuredClone(data));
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

/** Varsayılan anahtar, işleyicinin göreceği (temizlenmiş, şemadan geçmiş) URL üzerinden kurulur. */
function defaultCacheKey(url: string): string {
  const parsed = new URL(url);
  return buildCacheKey('GET', parsed.host, parsed.pathname, parsed.search.slice(1));
}

/** Next.js'in dinamik işleme / istemci tarafına geçiş için fırlattığı, `NEXT_` ile başlamayan özetler. */
const CONTROL_FLOW_DIGESTS: ReadonlySet<string> = new Set(['DYNAMIC_SERVER_USAGE', 'BAILOUT_TO_CLIENT_SIDE_RENDERING']);

/**
 * Çatıların denetim akışı için fırlattığı hatalar (Next.js `redirect()`, `notFound()`, dinamik
 * sunucu kullanımı ...) bir özet (`digest`) taşır; bunlar hata değildir ve çatıya geri fırlatılmalıdır.
 */
function isFrameworkControlFlowError(error: unknown): boolean {
  if (error === null || typeof error !== 'object') return false;
  const digest = (error as { digest?: unknown }).digest;
  return typeof digest === 'string' && (digest.startsWith('NEXT_') || CONTROL_FLOW_DIGESTS.has(digest));
}

async function readBodyForValidation(
  req: Request,
  state: RequestState,
  schema: SchemaDefinition,
  securityOpts?: SecurityOptions
): Promise<JsonBody> {
  let rawText: string;
  try {
    rawText = await readRawText(state);
  } catch {
    // Gövde daha önce tüketilmiş: doğrulanamayan istek işleyiciye verilmez.
    return { kind: 'invalid', message: INVALID_JSON_BODY };
  }
  const body = readJsonBody(req.method, req.headers.get('content-type'), rawText, schema);
  if (body.kind === 'json' && securityOpts?.sanitizeBody !== false) {
    // Önce temizle, sonra doğrula: şema, işleyicinin göreceği veriye uygulanır.
    return { kind: 'json', data: sanitize(body.data, securityOpts) };
  }
  return body;
}

/** Şifrelenecek alan listesi anahtarsız verilirse alanlar sessizce düz metin kalırdı; kurulumda reddedilir. */
function assertUsableCryptoOptions(crypto: VibeShieldOptions['crypto']): void {
  if (!crypto?.encryptFields || crypto.encryptFields.length === 0) return;
  if (typeof crypto.secretKey !== 'string' || crypto.secretKey.length === 0) {
    throw new TypeError('[VibeShield] crypto.encryptFields is set but crypto.secretKey is not a non-empty string');
  }
}

/**
 * VibeShield: Zero-configuration interceptor wrapper for Next.js App Router API Routes.
 *
 * Throws at setup when the options cannot be enforced as written: `VibeShieldSchemaError` for
 * `validationSchema` / `querySchema` (unknown type or format, misplaced rule) and `TypeError`
 * for `crypto.encryptFields` without a usable `crypto.secretKey` or an invalid `cache` option.
 *
 * With `cache.enabled`, each call owns its cache: entries are never shared with another wrapped
 * handler unless both are given the same `cache.store`.
 */
export function vibeShield(
  handler: (req: Request, context?: any) => Promise<Response> | Response,
  options?: VibeShieldOptions
): (req: Request, context?: any) => Promise<Response> {
  const schemas: SourceSchemas = { body: options?.validationSchema, query: options?.querySchema };
  assertValidSourceSchemas(schemas);
  assertUsableCryptoOptions(options?.crypto);
  const cache = resolveCacheSettings(options?.cache);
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

    const requestHeaders: HeaderLookup = (name) => req.headers.get(name);
    // `null`: bu istek ne önbellekten yanıtlanır ne de önbelleğe yazılır.
    let cacheKey: string | null = null;

    try {
      const state: RequestState = { source: req };

      // 0. Sorgu doğrulaması önbellekten ÖNCE gelir: özel bir `keyGenerator` sorguyu anahtara
      //    katmıyorsa geçersiz sorgu önbellekteki yanıtla yanıtlanırdı.
      if (schemas.query) {
        const query = pairsToRecord(searchParamsOf(effectiveUrl(state, securityOpts)).entries());
        const { errors, validated } = validateSources({ query: schemas.query }, { query });
        if (errors.length > 0) return finish(validationErrorResponse(errors));
        if (validated.query) state.url = replaceQuery(effectiveUrl(state, securityOpts), validated.query);
      }

      // 1. In-Memory Cache Lookup (Only for GET routes)
      if (cache && req.method.toUpperCase() === 'GET') {
        cacheKey = requestCacheKey({
          baseKey: () => (cache.keyGenerator ? cache.keyGenerator(req) : defaultCacheKey(effectiveUrl(state, securityOpts))),
          headers: requestHeaders,
          varyByCredentials: cache.varyByCredentials,
          credentialHeaders: cache.credentialHeaders,
        });
        const cachedResponse = cacheKey === null ? null : cache.store.get(cacheKey, requestHeaders);
        // İsabet de denetim/performans kaydından geçer.
        if (cachedResponse) return finish(cachedResponse);
      }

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
      const sanitizedReq = createSanitizedRequest(req, options, state);

      // 3b. Gövde doğrulaması: gövde taşıyan her istekte, metottan bağımsız.
      if (schemas.body) {
        const body = await readBodyForValidation(req, state, schemas.body, securityOpts);
        const { errors, validated } = validateSources({ body: schemas.body }, { body });
        if (errors.length > 0) return finish(validationErrorResponse(errors));
        if (body.kind === 'json') state.validatedBody = { data: validated.body };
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

      // 5. In-Memory Cache Write: gövde önceden okunmaz; istemci okudukça kopyalanır ve yalnızca
      //    eksiksiz, sınırı aşmayan, paylaşılabilir 200 yanıtı saklanır.
      if (cache && cacheKey !== null) {
        response = cache.store.capture(cacheKey, response, {
          ttl: cache.ttl,
          maxEntryBytes: cache.maxEntryBytes,
          requestHeaders,
        });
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
