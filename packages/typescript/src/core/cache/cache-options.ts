import type { CacheOptions } from '../../types/index.js';
import { VibeShieldCache } from './cache.js';
import {
  assertCacheTtl,
  assertPositiveInteger,
  DEFAULT_CACHE_LIMIT,
  DEFAULT_CACHE_TTL_SECONDS,
  DEFAULT_CREDENTIAL_HEADERS,
  DEFAULT_MAX_ENTRY_BYTES,
  normalizeCredentialHeaders,
} from './cache-policy.js';

/** Kurulumda bir kez doğrulanmış önbellek ayarları. */
export interface CacheSettings {
  store: VibeShieldCache;
  /** `undefined`: deponun kendi süresi geçerlidir (paylaşılan `store`). */
  ttl: number | undefined;
  maxEntryBytes: number;
  varyByCredentials: boolean;
  /** Küçük harfli, tekil, sıralı adlar. */
  credentialHeaders: string[];
  keyGenerator: ((req: Request) => string) | undefined;
}

const KNOWN_OPTIONS: ReadonlySet<string> = new Set([
  'enabled',
  'ttl',
  'limit',
  'maxEntryBytes',
  'varyByCredentials',
  'credentialHeaders',
  'keyGenerator',
  'store',
]);

function assertBoolean(value: unknown, name: string): void {
  if (value !== undefined && typeof value !== 'boolean') throw new TypeError(`[VibeShield] ${name} must be a boolean`);
}

/**
 * `cache` seçeneklerini doğrular ve önbellek açıksa ayarlarını döner (kapalıysa `null`).
 *
 * Her çağrı kendi deposunu kurar: bir işleyicinin yanıtı, aynı yolu kullanan başka bir işleyiciye
 * sunulamaz. Paylaşım yalnızca açıkça verilen `store` ile olur. Uygulanamayan seçenek (bilinmeyen ad,
 * `NaN` / negatif / bir yıldan uzun süre, sıfır sınır ...) sessizce yok sayılmaz, `TypeError` fırlatır.
 */
export function resolveCacheSettings(options: CacheOptions | undefined): CacheSettings | null {
  if (options === undefined) return null;
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError('[VibeShield] cache must be an options object');
  }
  for (const name of Object.keys(options)) {
    if (!KNOWN_OPTIONS.has(name)) throw new TypeError('[VibeShield] cache has an unknown option');
  }
  const { enabled, ttl, limit, maxEntryBytes, varyByCredentials, credentialHeaders, keyGenerator, store } = options;
  assertBoolean(enabled, 'cache.enabled');
  assertBoolean(varyByCredentials, 'cache.varyByCredentials');
  if (ttl !== undefined) assertCacheTtl(ttl, 'cache.ttl');
  if (limit !== undefined) assertPositiveInteger(limit, 'cache.limit');
  if (maxEntryBytes !== undefined) assertPositiveInteger(maxEntryBytes, 'cache.maxEntryBytes');
  if (keyGenerator !== undefined && typeof keyGenerator !== 'function') {
    throw new TypeError('[VibeShield] cache.keyGenerator must be a function');
  }
  if (store !== undefined && !(store instanceof VibeShieldCache)) {
    throw new TypeError('[VibeShield] cache.store must be a VibeShieldCache instance');
  }
  if (store !== undefined && limit !== undefined) {
    throw new TypeError('[VibeShield] cache.limit cannot be combined with cache.store (the store has its own limit)');
  }
  const credentialNames = normalizeCredentialHeaders(credentialHeaders ?? DEFAULT_CREDENTIAL_HEADERS, 'cache.credentialHeaders');
  if (enabled !== true) return null;

  return {
    store: store ?? new VibeShieldCache(limit ?? DEFAULT_CACHE_LIMIT, ttl ?? DEFAULT_CACHE_TTL_SECONDS),
    ttl,
    maxEntryBytes: maxEntryBytes ?? DEFAULT_MAX_ENTRY_BYTES,
    varyByCredentials: varyByCredentials === true,
    credentialHeaders: credentialNames,
    keyGenerator,
  };
}
