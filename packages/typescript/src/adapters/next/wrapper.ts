import { VibeShieldOptions, SecurityOptions } from '../../types/index.js';
import { sanitize, sanitizeString, sanitizeUrl, isUnsafeQueryKey, VibeShieldSanitizationError } from '../../core/sanitization/sanitizer.js';
import { resolveCacheSettings } from '../../core/cache/cache-options.js';
import { buildCacheKey, HeaderLookup, requestCacheKey } from '../../core/cache/cache-policy.js';
import { handleError } from '../../core/errors/errorHandler.js';
import {
  decryptJsonText,
  encryptFieldValue,
  processCryptoFields,
  resolveFieldCryptoSettings,
  VibeShieldCryptoError,
} from '../../core/crypto/crypto.js';
import type { BytesInput, FieldCryptoOptions, FieldCryptoSettings } from '../../core/crypto/crypto.js';
import {
  assertValidSourceSchemas,
  JsonBody,
  pairsToRecord,
  readJsonBody,
  SourceSchemas,
  validateSources,
  validationErrorResponse,
  INVALID_JSON_BODY,
  isJsonContentType,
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
function createSanitizedRequest(
  target: Request,
  options: VibeShieldOptions | undefined,
  state: RequestState,
  fieldCrypto: FieldCrypto | null
): Request {
  const securityOpts = options?.security;
  const sanitizeBody = securityOpts?.sanitizeBody !== false;
  const rewritesUrl = securityOpts?.sanitizeQuery !== false || options?.querySchema !== undefined;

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
        // Alan şifrelemesi `sanitizeBody` ayarından bağımsızdır; hata olursa `json()` reddedilir ve
        // işleyici düz metni hiç görmez.
        return fieldCrypto ? encryptRequestFields(data, fieldCrypto) : data;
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
        .then((formData) => (sanitizeBody ? sanitizeFormData(formData, securityOpts) : formData))
        // Adı şifreli alan listesinde olan form alanları da şifrelenir (dosyalara dokunulmaz).
        .then((formData) => (fieldCrypto ? encryptFormFields(formData, fieldCrypto) : formData));
    }
    return state.formData;
  };

  return new Proxy(target, {
    get(req, prop) {
      if (prop === 'json') return readJson;
      // Ham gövde değiştirilmez: imza doğrulaması gönderilen baytlarla yapılır.
      if (prop === 'text') return () => readRawText(state);
      if (prop === 'formData') return readFormData;
      if (prop === 'clone') return () => createSanitizedRequest(req.clone(), options, state, fieldCrypto);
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

interface FieldCrypto {
  fields: string[];
  secret: BytesInput;
  options: FieldCryptoOptions;
  settings: FieldCryptoSettings;
  maxResponseBytes: number;
}

/** Yanlış yazılmış bir anahtar bir korumayı sessizce kapatmasın: bilinmeyen seçenek kurulumda hata verir. */
const OPTION_NAMES: Readonly<Record<string, ReadonlySet<string>>> = {
  vibeShield: new Set(['security', 'crypto', 'cache', 'errors', 'validationSchema', 'querySchema', 'logging']),
  security: new Set(['sanitizeBody', 'sanitizeQuery', 'sanitizeParams', 'xss', 'sql', 'skipFields', 'maxDepth']),
  errors: new Set(['maskErrors', 'logErrors']),
  logging: new Set(['audit', 'performanceThresholdMs']),
};

function assertKnownOptions(options: unknown): void {
  if (options === undefined || options === null) return;
  const check = (value: unknown, scope: string): void => {
    if (value === undefined) return;
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
      throw new TypeError(`[VibeShield] ${scope === 'vibeShield' ? 'options' : scope} must be an object`);
    }
    for (const name of Object.keys(value)) {
      if (!OPTION_NAMES[scope].has(name)) throw new TypeError(`[VibeShield] unknown ${scope} option: ${name}`);
    }
  };
  check(options, 'vibeShield');
  const record = options as Record<string, unknown>;
  for (const scope of ['security', 'errors', 'logging']) check(record[scope], scope);
}

const CRYPTO_OPTION_NAMES: ReadonlySet<string> = new Set([
  'secretKey',
  'encryptFields',
  'allowPlaintext',
  'allowLegacyCiphertext',
  'maxResponseBytes',
]);
const DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024;

/**
 * `crypto` seçeneklerini kurulumda doğrular. Şifrelenecek alan listesi kullanılamaz bir anahtarla
 * verilirse alanlar sessizce düz metin kalırdı; bu yüzden reddedilir. Alan yoksa şifreleme kapalıdır (`null`).
 */
function resolveFieldCrypto(crypto: VibeShieldOptions['crypto']): FieldCrypto | null {
  if (crypto === undefined) return null;
  if (crypto === null || typeof crypto !== 'object' || Array.isArray(crypto)) {
    throw new TypeError('[VibeShield] crypto must be an object');
  }
  for (const name of Object.keys(crypto)) {
    if (!CRYPTO_OPTION_NAMES.has(name)) throw new TypeError(`[VibeShield] unknown crypto option: crypto.${name}`);
  }
  const fields = crypto.encryptFields ?? [];
  if (!Array.isArray(fields) || fields.some((field) => typeof field !== 'string' || field.length === 0)) {
    throw new TypeError('[VibeShield] crypto.encryptFields must be an array of non-empty strings');
  }
  const options: FieldCryptoOptions = {};
  for (const name of ['allowPlaintext', 'allowLegacyCiphertext'] as const) {
    const value = crypto[name];
    if (value !== undefined && typeof value !== 'boolean') throw new TypeError(`[VibeShield] crypto.${name} must be a boolean`);
    if (value !== undefined) options[name] = value;
  }
  const maxResponseBytes = crypto.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes <= 0) {
    throw new TypeError('[VibeShield] crypto.maxResponseBytes must be a positive integer');
  }
  if (fields.length === 0) return null;
  let settings: FieldCryptoSettings;
  try {
    settings = resolveFieldCryptoSettings(fields, crypto.secretKey, options);
  } catch (error) {
    if (!(error instanceof VibeShieldCryptoError)) throw error;
    throw new TypeError(
      '[VibeShield] crypto.encryptFields is set but crypto.secretKey is not a string of at least 32 characters (or a Buffer of at least 32 bytes)'
    );
  }
  return { fields: [...fields], secret: crypto.secretKey, options, settings, maxResponseBytes };
}

/** Şifrelenecek alan UTF-8 olarak yazılamıyor (eşi olmayan vekil kod noktası): istemci hatası (400). */
class UnencodableBodyError extends Error {}

/** Yanıt işlenirken oluşan her hata sunucu hatasıdır (maskeli 500); istemci suçlanmaz (400 dönmez). */
class ResponseProcessingError extends Error {
  constructor(reason: unknown) {
    super(`[VibeShield] response field decryption failed: ${reason instanceof Error ? reason.message : 'unknown error'}`);
    this.name = 'ResponseProcessingError';
  }
}

function encryptRequestFields(data: unknown, fieldCrypto: FieldCrypto): unknown {
  try {
    return processCryptoFields(data, fieldCrypto.fields, true, fieldCrypto.secret, fieldCrypto.options);
  } catch (error) {
    if (error instanceof VibeShieldCryptoError && error.code === 'invalid_plaintext') throw new UnencodableBodyError();
    throw error;
  }
}

function encryptFormFields(formData: FormData, fieldCrypto: FieldCrypto): FormData {
  const result = new FormData();
  for (const [key, value] of (formData as any).entries() as Iterable<[string, string | File]>) {
    if (typeof value === 'string') {
      result.append(key, fieldCrypto.settings.fields.has(key) ? encryptFieldValue(value, key, fieldCrypto.settings) : value);
    } else {
      result.append(key, value, value.name);
    }
  }
  return result;
}

function concatChunks(chunks: Uint8Array[], size: number): Uint8Array {
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

/** Sınırı aşan yanıt: okunan parçalar ve akışın kalanı olduğu gibi (çözülmeden) iletilir. */
function replayResponse(response: Response, chunks: Uint8Array[], reader: ReadableStreamDefaultReader<Uint8Array>): Response {
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(chunk);
    },
    async pull(controller) {
      const { done, value } = await reader.read();
      if (done) controller.close();
      else controller.enqueue(value);
    },
    cancel(reason) {
      return reader.cancel(reason);
    },
  });
  return new Response(body, { status: response.status, statusText: response.statusText, headers: response.headers });
}

function oversizedResponse(fieldCrypto: FieldCrypto): void {
  if (!fieldCrypto.settings.allowPlaintext) throw new Error(`response exceeds crypto.maxResponseBytes (${fieldCrypto.maxResponseBytes})`);
  console.warn(
    `[VibeShield] crypto: JSON response larger than crypto.maxResponseBytes (${fieldCrypto.maxResponseBytes}) was passed through without field decryption`
  );
}

/**
 * JSON yanıtındaki şifreli alanları çözer.
 *
 * - Hiçbir değer çözülmediyse yanıt aynen (özgün baytlarıyla) döner.
 * - Çözülen değerler metinde yerinde değiştirilir; geri kalan her bayt korunur.
 * - `allowPlaintext: false` iken çözülemeyen alan hata fırlatır (maskeli 500).
 * - Gövde en çok `maxResponseBytes` kadar belleğe alınır; daha büyük (ya da bitmeyen) yanıt
 *   çözülmeden akmaya devam eder (`allowPlaintext: false` iken maskeli 500).
 */
async function decryptJsonResponse(response: Response, fieldCrypto: FieldCrypto): Promise<Response> {
  if (response.body === null) return response;
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > fieldCrypto.maxResponseBytes) {
    oversizedResponse(fieldCrypto);
    return response;
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    size += value.byteLength;
    if (size > fieldCrypto.maxResponseBytes) {
      try {
        oversizedResponse(fieldCrypto);
      } catch (error) {
        await reader.cancel().catch(() => {});
        throw error;
      }
      return replayResponse(response, chunks, reader);
    }
  }

  const original = concatChunks(chunks, size);
  const init = { status: response.status, statusText: response.statusText };
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(original);
  } catch {
    return new Response(original as BodyInit, { ...init, headers: response.headers }); // UTF-8 değil: JSON olarak ele alınmaz
  }
  const result = decryptJsonText(text, fieldCrypto.settings);
  // JSON değil ya da çözülen bir şey yok: özgün baytlar aynen döner (yeniden yazım yok).
  if (result === null || result.decrypted === 0) return new Response(original as BodyInit, { ...init, headers: response.headers });

  const body = new TextEncoder().encode(result.text);
  // Gövde değişti: işleyicinin yazdığı Content-Length artık geçersizdir; diğer başlıklar korunur.
  const headers = new Headers(response.headers);
  headers.set('content-length', String(body.byteLength));
  return new Response(body, { ...init, headers });
}

/**
 * VibeShield: Zero-configuration interceptor wrapper for Next.js App Router API Routes.
 *
 * Throws at setup when the options cannot be enforced as written: `VibeShieldSchemaError` for
 * `validationSchema` / `querySchema` (unknown type or format, misplaced rule) and `TypeError`
 * for an invalid `crypto` option (`encryptFields` without a `secretKey` of at least 32 characters,
 * a non-boolean flag, an unknown key) or an invalid `cache` option.
 *
 * With `cache.enabled`, each call owns its cache: entries are never shared with another wrapped
 * handler unless both are given the same `cache.store`.
 */
export function vibeShield(
  handler: (req: Request, context?: any) => Promise<Response> | Response,
  options?: VibeShieldOptions
): (req: Request, context?: any) => Promise<Response> {
  assertKnownOptions(options);
  const schemas: SourceSchemas = { body: options?.validationSchema, query: options?.querySchema };
  assertValidSourceSchemas(schemas);
  const fieldCrypto = resolveFieldCrypto(options?.crypto);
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
      const sanitizedReq = createSanitizedRequest(req, options, state, fieldCrypto);

      // 3b. Gövde doğrulaması: gövde taşıyan her istekte, metottan bağımsız.
      if (schemas.body) {
        const body = await readBodyForValidation(req, state, schemas.body, securityOpts);
        const { errors, validated } = validateSources({ body: schemas.body }, { body });
        if (errors.length > 0) return finish(validationErrorResponse(errors));
        if (body.kind === 'json') state.validatedBody = { data: validated.body };
      }

      // 4. Handler Execution
      let response = await handler(sanitizedReq, sanitizedContext);

      // 4b. Transparent Response Decryption: her JSON ortam tipi (`application/json`, `+json`).
      //     JSON olmayan yanıtlara dokunulmaz ve gövdeleri okunmaz.
      if (fieldCrypto && isJsonContentType(response.headers.get('content-type'))) {
        try {
          response = await decryptJsonResponse(response, fieldCrypto);
        } catch (error) {
          return finish(handleError(new ResponseProcessingError(error), options?.errors));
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

      if (error instanceof UnencodableBodyError) {
        return finish(validationErrorResponse([{ source: 'body', field: '', message: INVALID_JSON_BODY }]));
      }

      // Temizlenemeyen girdi (aşırı derin / döngüsel) istemci hatasıdır, sunucu hatası değil.
      if (error instanceof VibeShieldSanitizationError) {
        return finish(validationErrorResponse([], error.message));
      }

      // 6. Global Exception Middleware Mapping
      return finish(handleError(error, options?.errors));
    }
  };
}
