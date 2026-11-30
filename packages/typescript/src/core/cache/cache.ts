import {
  assertCacheTtl,
  assertPositiveInteger,
  cacheRejection,
  DEFAULT_CACHE_LIMIT,
  DEFAULT_CACHE_TTL_SECONDS,
  DEFAULT_MAX_ENTRY_BYTES,
  HeaderLookup,
  REJECTION_HEADERS,
  varyHeaderNames,
  varySignature,
} from './cache-policy.js';

/**
 * Bir gövdenin biriktirilmesi için tanınan en uzun süre. Girdinin ömründen bağımsızdır: yavaş okunan
 * ya da hiç okunmayan yanıtlar, ömür ne kadar uzun olursa olsun yerleri en çok bu kadar tutar.
 */
export const RESERVATION_TIMEOUT_MS = 30_000;

/** Tekdüze saat: sistem saati geri/ileri alınsa da girdiler erken ölmez ya da sonsuza dek yaşamaz. */
const now = (): number => performance.now();

type HeaderList = [string, string][];

interface VaryMatch {
  names: string[];
  signature: string;
}

interface CachedResponse {
  body: Blob;
  status: number;
  statusText: string;
  headers: HeaderList;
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

/** Yakalama anındaki yanıt: işleyici başlıkları sonradan değiştirse de karar ve girdi bu kopyaya dayanır. */
interface ResponseSnapshot {
  status: number;
  statusText: string;
  headers: HeaderList;
  lookup: HeaderLookup;
}

function headerList(headers: Headers): HeaderList {
  const list: HeaderList = [];
  headers.forEach((value, name) => {
    list.push([name, value]);
  });
  return list;
}

function lookupOf(list: HeaderList): HeaderLookup {
  const joined = new Map<string, string>();
  for (const [name, value] of list) {
    const previous = joined.get(name);
    joined.set(name, previous === undefined ? value : `${previous}, ${value}`);
  }
  return (name) => joined.get(name) ?? null;
}

function snapshotOf(response: Response): ResponseSnapshot {
  const headers = headerList(response.headers);
  return { status: response.status, statusText: response.statusText, headers, lookup: lookupOf(headers) };
}

/** Yakalamadan sonra saklama kararını etkileyen bir başlık (ör. sonradan eklenen `Set-Cookie`) değişti mi? */
function driftedSince(snapshot: ResponseSnapshot, response: Response): boolean {
  const live = lookupOf(headerList(response.headers));
  return response.status !== snapshot.status || REJECTION_HEADERS.some((name) => live(name) !== snapshot.lookup(name));
}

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

  /** Throws `TypeError` unless `limit` is a positive integer and `defaultTtl` a positive number of at most one year. */
  constructor(limit: number = DEFAULT_CACHE_LIMIT, defaultTtl: number = DEFAULT_CACHE_TTL_SECONDS) {
    assertPositiveInteger(limit, 'cache limit');
    assertCacheTtl(defaultTtl, 'cache ttl');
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
    if (now() > cached.expiresAt) {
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
    const snapshot = snapshotOf(response);
    if (cacheRejection(snapshot.status, snapshot.lookup, write.maxEntryBytes) !== null) return false;
    const reservation = this.reserve();
    if (!reservation) return false;

    try {
      const body = await readLimited(response.clone(), write.maxEntryBytes, () => this.alive(reservation));
      return body !== null && this.commit(reservation, key, response, snapshot, body, write);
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
   * never drained into memory. A body that grows past `maxEntryBytes`, fails, is cancelled by the
   * client, takes longer than 30 seconds to be read or yields chunks that are not `Uint8Array` is
   * not stored. A response that is not cacheable is returned as is (the same object).
   *
   * Caching never makes the response fail: if anything about the capture goes wrong, the response
   * is passed on and simply not stored. Only an invalid `options` value throws (`TypeError`).
   */
  public capture(key: string, response: Response, options: CacheWriteOptions = {}): Response {
    const write = this.resolveWrite(options);
    let reader: ReadableStreamDefaultReader<unknown>;
    let snapshot: ResponseSnapshot;
    try {
      snapshot = snapshotOf(response);
      if (cacheRejection(snapshot.status, snapshot.lookup, write.maxEntryBytes) !== null) return response;
      // Tüketilmiş ya da kilitli gövde kopyalanamaz; yanıt olduğu gibi geçer.
      if (response.bodyUsed || response.body?.locked) return response;

      if (response.body === null) {
        const reservation = this.reserve();
        if (reservation) this.commit(reservation, key, response, snapshot, [], write);
        return response;
      }
      reader = response.body.getReader();
    } catch {
      return response;
    }

    // Yer ilk çekişte ayrılır: hiç okunmayan bir yanıt yer tutmaz.
    let reservation: Reservation | null = null;
    let chunks: Uint8Array[] | null = [];
    let size = 0;
    const abandon = () => {
      chunks = null;
      if (reservation) this.pending.delete(reservation);
    };
    /** Geçen parçayı kopyalar; önbellek yüzünden yanıt asla bozulmaz. */
    const observe = (value: unknown) => {
      if (!chunks) return;
      if (!reservation) reservation = this.reserve();
      // Uint8Array olmayan parça (metin, DataView ...) ölçülemez ve güvenle kopyalanamaz.
      if (!reservation || !this.alive(reservation) || !(value instanceof Uint8Array)) return abandon();
      size += value.byteLength;
      if (size > write.maxEntryBytes) return abandon();
      // Gerçek kopya: `Buffer.slice()` bir görünümdür; istemci aldığı parçayı değiştirebilir ya da devredebilir.
      chunks.push(new Uint8Array(value));
    };
    const finish = () => {
      if (!chunks) return;
      if (!reservation) reservation = this.reserve();
      if (reservation) this.commit(reservation, key, response, snapshot, chunks, write);
      abandon();
    };

    const observed = new ReadableStream<unknown>(
      {
        pull: async (controller) => {
          let result: ReadableStreamReadResult<unknown>;
          try {
            result = await reader.read();
          } catch (error) {
            abandon();
            throw error;
          }
          if (result.done) {
            try {
              finish();
            } catch {
              abandon();
            }
            controller.close();
            return;
          }
          try {
            observe(result.value);
          } catch {
            abandon();
          }
          controller.enqueue(result.value);
        },
        cancel: (reason) => {
          abandon();
          return reader.cancel(reason);
        },
      },
      // Sıfır: istemci istemeden kaynaktan hiçbir parça çekilmez.
      { highWaterMark: 0 }
    );

    return new Response(observed as ReadableStream<Uint8Array>, {
      status: snapshot.status,
      statusText: snapshot.statusText,
      headers: snapshot.headers,
    });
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
    assertCacheTtl(ttl, 'cache ttl');
    assertPositiveInteger(maxEntryBytes, 'cache maxEntryBytes');
    return { ttlMs: ttl * 1000, maxEntryBytes, requestHeaders: options.requestHeaders };
  }

  /**
   * Gövde biriktirilmeden ÖNCE yer ayırır: aynı anda en çok `limit` gövde biriktirilir. Tamamlanmayan
   * bir biriktirmenin yeri `RESERVATION_TIMEOUT_MS` sonra kendiliğinden boşalır.
   */
  private reserve(): Reservation | null {
    const current = now();
    for (const reservation of this.pending) {
      if (current > reservation.deadline) this.pending.delete(reservation);
    }
    if (this.pending.size >= this.limit) return null;
    const reservation = { deadline: current + RESERVATION_TIMEOUT_MS };
    this.pending.add(reservation);
    return reservation;
  }

  /** Yer hâlâ geçerli mi? Geçersizse biriktirme hemen bırakılır (bellekte kopya tutulmaz). */
  private alive(reservation: Reservation): boolean {
    return this.pending.has(reservation) && now() <= reservation.deadline;
  }

  /** Eş zamanlıdır (await yok): boyut denetimi ile ekleme arasına başka bir yazma giremez. */
  private commit(
    reservation: Reservation,
    key: string,
    response: Response,
    snapshot: ResponseSnapshot,
    chunks: Uint8Array[],
    write: ResolvedWrite
  ): boolean {
    const alive = this.alive(reservation);
    this.pending.delete(reservation);
    if (!alive) return false;
    // İşleyici yanıtı döndürdükten sonra başlıklarını değiştirdiyse (ör. `Set-Cookie` ekledi) saklanmaz.
    if (driftedSince(snapshot, response)) return false;
    if (cacheRejection(snapshot.status, snapshot.lookup, write.maxEntryBytes) !== null) return false;
    const names = varyHeaderNames(snapshot.lookup('vary'));
    if (names === null) return false;

    this.cache.delete(key);
    while (this.cache.size >= this.limit) {
      // LRU: Map ekleme sırasını korur, ilk anahtar en uzun süredir kullanılmayandır.
      this.cache.delete(this.cache.keys().next().value as string);
    }
    this.cache.set(key, {
      body: new Blob(chunks as BlobPart[]),
      status: snapshot.status,
      statusText: snapshot.statusText,
      headers: snapshot.headers,
      expiresAt: now() + write.ttlMs,
      vary: names.length > 0 ? { names, signature: varySignature(names, write.requestHeaders) } : null,
    });
    return true;
  }

  /**
   * Prunes all expired keys from the cache.
   */
  private pruneExpired(): void {
    const current = now();
    for (const [key, cached] of this.cache.entries()) {
      if (current > cached.expiresAt) {
        this.cache.delete(key);
      }
    }
  }
}

/**
 * Gövdeyi en çok `limit` bayta kadar okur; sınır aşılırsa, ayrılan yer geçersizleşirse ya da
 * `Uint8Array` olmayan bir parça gelirse okumayı bırakır ve `null` döner.
 */
async function readLimited(response: Response, limit: number, alive: () => boolean): Promise<Uint8Array[] | null> {
  if (response.body === null) return [];
  const reader = response.body.getReader() as ReadableStreamDefaultReader<unknown>;
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return chunks;
    if (value instanceof Uint8Array) size += value.byteLength;
    if (!(value instanceof Uint8Array) || size > limit || !alive()) {
      // Beklenmez: bir `clone()` dalının iptali ancak öteki dal da iptal edilince sonuçlanır.
      reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(new Uint8Array(value));
  }
}

/**
 * A process-wide cache instance for explicit sharing: pass it as `cache.store` to every handler
 * that should share entries. Nothing uses it implicitly.
 */
export const globalCache = new VibeShieldCache();
