import {
  assertPositiveInteger,
  assertPositiveNumber,
  cacheRejection,
  DEFAULT_CACHE_LIMIT,
  DEFAULT_CACHE_TTL_SECONDS,
  DEFAULT_MAX_ENTRY_BYTES,
  HeaderLookup,
  varyHeaderNames,
  varySignature,
} from './cache-policy.js';

interface VaryMatch {
  names: string[];
  signature: string;
}

interface CachedResponse {
  body: Blob;
  status: number;
  statusText: string;
  headers: [string, string][];
  expiresAt: number;
  /** Yanıtın `Vary` ile bağlandığı istek başlıkları; yoksa `null`. */
  vary: VaryMatch | null;
}

export interface CacheWriteOptions {
  /** Time-To-Live in seconds; defaults to the cache's own TTL. */
  ttl?: number;
  /** Largest body that is stored; larger bodies are passed on but not cached. Default 1 MiB. */
  maxEntryBytes?: number;
  /** Headers of the request that produced the response (needed to honour `Vary`). */
  requestHeaders?: HeaderLookup;
}

interface ResolvedWrite {
  ttlMs: number;
  maxEntryBytes: number;
  requestHeaders?: HeaderLookup;
}

/** Yanıt gövdesi okunurken tutulan yer. Süresi dolan ya da bırakılan yer yazamaz. */
interface Reservation {
  deadline: number;
}

const headersOf = (response: Response): HeaderLookup => (name) => response.headers.get(name);

/**
 * In-memory LRU response cache with TTL expiry.
 *
 * Only complete, shareable `200` responses are stored (see `cacheRejection`). The entry limit
 * holds under concurrency: an entry is inserted synchronously, and at most `limit` bodies are
 * being captured at any moment.
 */
export class VibeShieldCache {
  private cache = new Map<string, CachedResponse>();
  private pending = new Set<Reservation>();
  private limit: number;
  private defaultTtl: number;

  /** Throws `TypeError` unless `limit` is a positive integer and `defaultTtl` a positive finite number. */
  constructor(limit: number = DEFAULT_CACHE_LIMIT, defaultTtl: number = DEFAULT_CACHE_TTL_SECONDS) {
    assertPositiveInteger(limit, 'cache limit');
    assertPositiveNumber(defaultTtl, 'cache ttl');
    this.limit = limit;
    this.defaultTtl = defaultTtl;
  }

  /**
   * Retrieves a reconstructed Response from the cache if hit and valid.
   * `requestHeaders` is needed for entries stored with a `Vary` header: such an entry is served
   * only to a request whose listed headers have the same values.
   */
  public get(key: string, requestHeaders?: HeaderLookup): Response | null {
    const cached = this.cache.get(key);
    if (!cached) {
      return null;
    }

    // Expiry check
    if (Date.now() > cached.expiresAt) {
      this.cache.delete(key);
      return null;
    }

    if (cached.vary && varySignature(cached.vary.names, requestHeaders) !== cached.vary.signature) {
      return null;
    }

    // Move to the end of the Map (LRU update)
    this.cache.delete(key);
    this.cache.set(key, cached);

    // Blob her isabette yeniden okunabilir; saklanan baytlar kopyalanmaz ve değiştirilemez.
    return new Response(cached.body, {
      status: cached.status,
      statusText: cached.statusText,
      headers: new Headers(cached.headers),
    });
  }

  /**
   * Stores a response by reading a clone of it (at most `maxEntryBytes`). Resolves to `true` when
   * the response was stored, `false` when it is not cacheable. Throws `TypeError` for an invalid TTL.
   *
   * This reads the body eagerly; to cache a response that is on its way to a client use `capture`.
   */
  public async set(key: string, response: Response, ttlSeconds?: number, options: CacheWriteOptions = {}): Promise<boolean> {
    const write = this.resolveWrite({ ...options, ttl: ttlSeconds ?? options.ttl });
    if (cacheRejection(response.status, headersOf(response), write.maxEntryBytes) !== null) return false;
    const reservation = this.reserve(write.ttlMs);
    if (!reservation) return false;

    try {
      const body = await readLimited(response.clone(), write.maxEntryBytes);
      return body !== null && this.commit(reservation, key, response, body, write);
    } catch {
      // Gövde okunamıyor (ör. daha önce tüketilmiş): saklanacak bir şey yok.
      return false;
    } finally {
      this.pending.delete(reservation);
    }
  }

  /**
   * Returns the response to hand to the client and stores it once the client has read it to the end.
   *
   * Nothing is read ahead: the body is copied chunk by chunk as the client pulls it, so a stream is
   * never drained into memory. A body that grows past `maxEntryBytes`, fails, or is cancelled by the
   * client is not stored. A response that is not cacheable is returned as is (the same object).
   */
  public capture(key: string, response: Response, options: CacheWriteOptions = {}): Response {
    const write = this.resolveWrite(options);
    if (cacheRejection(response.status, headersOf(response), write.maxEntryBytes) !== null) return response;
    // Tüketilmiş ya da kilitli gövde kopyalanamaz; yanıt olduğu gibi geçer.
    if (response.bodyUsed || response.body?.locked) return response;
    const reservation = this.reserve(write.ttlMs);
    if (!reservation) return response;

    if (response.body === null) {
      this.commit(reservation, key, response, [], write);
      return response;
    }

    const reader = response.body.getReader();
    let chunks: Uint8Array[] | null = [];
    let size = 0;
    const abandon = () => {
      chunks = null;
      this.pending.delete(reservation);
    };

    const observed = new ReadableStream<Uint8Array>(
      {
        pull: async (controller) => {
          try {
            const { done, value } = await reader.read();
            if (done) {
              if (chunks) this.commit(reservation, key, response, chunks, write);
              abandon();
              controller.close();
              return;
            }
            if (chunks) {
              size += value.byteLength;
              // Kopya saklanır: istemci aldığı parçayı değiştirebilir ya da devredebilir.
              if (size > write.maxEntryBytes) abandon();
              else chunks.push(value.slice());
            }
            controller.enqueue(value);
          } catch (error) {
            abandon();
            throw error;
          }
        },
        cancel: (reason) => {
          abandon();
          return reader.cancel(reason);
        },
      },
      // Sıfır: istemci istemeden kaynaktan hiçbir parça çekilmez.
      { highWaterMark: 0 }
    );

    return new Response(observed, { status: response.status, statusText: response.statusText, headers: response.headers });
  }

  /**
   * Clears all cache entries.
   */
  public clear(): void {
    this.cache.clear();
    this.pending.clear();
  }

  /**
   * Returns current cache size.
   */
  public size(): number {
    this.pruneExpired();
    return this.cache.size;
  }

  private resolveWrite(options: CacheWriteOptions): ResolvedWrite {
    const ttl = options.ttl ?? this.defaultTtl;
    const maxEntryBytes = options.maxEntryBytes ?? DEFAULT_MAX_ENTRY_BYTES;
    assertPositiveNumber(ttl, 'cache ttl');
    assertPositiveInteger(maxEntryBytes, 'cache maxEntryBytes');
    return { ttlMs: ttl * 1000, maxEntryBytes, requestHeaders: options.requestHeaders };
  }

  /**
   * Gövde beklenmeden ÖNCE yer ayırır: aynı anda en çok `limit` gövde biriktirilir. Hiç okunmayan
   * bir yanıtın yeri, girdinin ömrü kadar sonra kendiliğinden boşalır.
   */
  private reserve(ttlMs: number): Reservation | null {
    const now = Date.now();
    for (const reservation of this.pending) {
      if (now > reservation.deadline) this.pending.delete(reservation);
    }
    if (this.pending.size >= this.limit) return null;
    const reservation = { deadline: now + ttlMs };
    this.pending.add(reservation);
    return reservation;
  }

  /** Eş zamanlıdır (await yok): boyut denetimi ile ekleme arasına başka bir yazma giremez. */
  private commit(reservation: Reservation, key: string, response: Response, chunks: Uint8Array[], write: ResolvedWrite): boolean {
    if (!this.pending.delete(reservation)) return false;
    const names = varyHeaderNames(response.headers.get('vary'));
    if (names === null) return false;

    const headers: [string, string][] = [];
    response.headers.forEach((value, name) => {
      headers.push([name, value]);
    });

    this.cache.delete(key);
    while (this.cache.size >= this.limit) {
      // LRU: Map ekleme sırasını korur, ilk anahtar en uzun süredir kullanılmayandır.
      this.cache.delete(this.cache.keys().next().value as string);
    }
    this.cache.set(key, {
      body: new Blob(chunks as BlobPart[]),
      status: response.status,
      statusText: response.statusText,
      headers,
      expiresAt: Date.now() + write.ttlMs,
      vary: names.length > 0 ? { names, signature: varySignature(names, write.requestHeaders) } : null,
    });
    return true;
  }

  /**
   * Prunes all expired keys from the cache.
   */
  private pruneExpired(): void {
    const now = Date.now();
    for (const [key, cached] of this.cache.entries()) {
      if (now > cached.expiresAt) {
        this.cache.delete(key);
      }
    }
  }
}

/** Gövdeyi en çok `limit` bayta kadar okur; sınır aşılırsa okumayı bırakır ve `null` döner. */
async function readLimited(response: Response, limit: number): Promise<Uint8Array[] | null> {
  if (response.body === null) return [];
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return chunks;
    size += value.byteLength;
    if (size > limit) {
      // Beklenmez: bir `clone()` dalının iptali ancak öteki dal da iptal edilince sonuçlanır.
      reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
}

/**
 * A process-wide cache instance for explicit sharing: pass it as `cache.store` to every handler
 * that should share entries. Nothing uses it implicitly.
 */
export const globalCache = new VibeShieldCache();
