import crypto from 'node:crypto';
import { VibeShieldCryptoError } from './crypto-error.js';
import { BytesInput, decodeBase64, toBytes } from './encoding.js';

/**
 * Parola özeti: `pbkdf2-sha512$<iterations>$<salt b64>$<hash b64>`.
 * Tuz 16 rastgele bayttır ve HAM bayt olarak kullanılır; biçim iki dilde aynıdır, özetler diller
 * arasında doğrulanır. Yineleme sayısı özetin içinde durur; böylece ileride artırılabilir.
 */
export const PBKDF2_DEFAULT_ITERATIONS = 210_000;
/** Eski biçimin sayısından zayıf özet üretilmez ve doğrulanmaz. */
export const PBKDF2_MIN_ITERATIONS = 100_000;
/** Saklanan özetteki dev bir sayı tek doğrulamayla işlemciyi kilitleyemesin diye üst sınır. */
export const PBKDF2_MAX_ITERATIONS = 10_000_000;

const ALGORITHM = 'pbkdf2-sha512';
const DIGEST = 'sha512';
const SALT_BYTES = 16;
const MAX_SALT_BYTES = 64;
const HASH_BYTES = 64;
const LEGACY_ITERATIONS = 100_000;
/**
 * Parola girdisinin üst sınırı (bayt). PBKDF2-HMAC, özet bloğundan (SHA-512 için 128 bayt) uzun parolayı
 * önce özetler; sınırsız girdi yalnızca işlemci harcatır.
 */
export const MAX_PASSWORD_BYTES = 4096;

const ITERATIONS = /^[1-9][0-9]{0,7}$/;
const LEGACY_SALT = /^[0-9a-f]{32}$/;
const LEGACY_HASH = /^[0-9a-f]{128}$/;

export interface HashPasswordOptions {
  /** PBKDF2 iteration count (default 210,000; minimum 100,000; maximum 10,000,000). */
  iterations?: number;
}

interface ParsedHash {
  legacy: boolean;
  iterations: number;
  salt: Buffer;
  hash: Buffer;
}

function resolveIterations(options: unknown): number {
  if (options === undefined) return PBKDF2_DEFAULT_ITERATIONS;
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new VibeShieldCryptoError('invalid_password_options');
  }
  for (const key of Object.keys(options)) {
    if (key !== 'iterations') throw new VibeShieldCryptoError('invalid_password_options');
  }
  const iterations = (options as HashPasswordOptions).iterations;
  if (iterations === undefined) return PBKDF2_DEFAULT_ITERATIONS;
  if (!Number.isSafeInteger(iterations) || iterations < PBKDF2_MIN_ITERATIONS || iterations > PBKDF2_MAX_ITERATIONS) {
    throw new VibeShieldCryptoError('invalid_password_options');
  }
  return iterations;
}

function requirePassword(password: unknown): Buffer {
  const bytes = toBytes(password);
  if (bytes === null || bytes.length === 0 || bytes.length > MAX_PASSWORD_BYTES) throw new VibeShieldCryptoError('invalid_input');
  return bytes;
}

/** Doğrulamada kullanılamayan parola (yanlış tür, bozuk metin, 4096 bayttan uzun) `null` olur. */
function candidateBytes(password: unknown): Buffer | null {
  const bytes = toBytes(password);
  return bytes === null || bytes.length > MAX_PASSWORD_BYTES ? null : bytes;
}

function format(iterations: number, salt: Buffer, hash: Buffer): string {
  return `${ALGORITHM}$${iterations}$${salt.toString('base64')}$${hash.toString('base64')}`;
}

/**
 * Saklanan özeti katı biçimde ayrıştırır: parça sayısı, kurallı base64, uzunluklar ve yineleme
 * sınırları tutmuyorsa `null` (eskiden `hash + 'zz'` ve `hash + '$junk'` de doğrulanıyordu).
 */
function parse(storedHash: unknown): ParsedHash | null {
  if (typeof storedHash !== 'string' || storedHash.length > 512) return null;
  const parts = storedHash.split('$');

  if (parts.length === 4 && parts[0] === ALGORITHM) {
    if (!ITERATIONS.test(parts[1])) return null;
    const iterations = Number(parts[1]);
    if (iterations < PBKDF2_MIN_ITERATIONS || iterations > PBKDF2_MAX_ITERATIONS) return null;
    const salt = decodeBase64(parts[2]);
    const hash = decodeBase64(parts[3]);
    if (salt === null || hash === null) return null;
    if (salt.length < SALT_BYTES || salt.length > MAX_SALT_BYTES || hash.length !== HASH_BYTES) return null;
    return { legacy: false, iterations, salt, hash };
  }

  // Eski biçim `pbkdf2$<salt hex>$<hash hex>`: TypeScript tuzu onaltılık METİN olarak kullanıyordu
  // (Python ise çözülmüş baytları); bu yüzden eski özetler yalnızca üretildikleri dilde doğrulanır.
  if (parts.length === 3 && parts[0] === 'pbkdf2') {
    if (!LEGACY_SALT.test(parts[1]) || !LEGACY_HASH.test(parts[2])) return null;
    return { legacy: true, iterations: LEGACY_ITERATIONS, salt: Buffer.from(parts[1], 'ascii'), hash: Buffer.from(parts[2], 'hex') };
  }
  return null;
}

function pbkdf2Async(password: Buffer, salt: Buffer, iterations: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    crypto.pbkdf2(password, salt, iterations, HASH_BYTES, DIGEST, (error, derived) => (error ? reject(error) : resolve(derived)));
  });
}

/**
 * Hashes a password with PBKDF2-HMAC-SHA512 and a random 16-byte salt. The password must be 1 to
 * 4,096 bytes of UTF-8. Note that PBKDF2-HMAC replaces a password longer than 128 bytes with its
 * SHA-512 digest, so such a password and the raw bytes of that digest verify against the same hash.
 * BLOCKS the event loop for the whole derivation; in a server use `hashPasswordAsync`.
 */
export function hashPassword(password: BytesInput, options?: HashPasswordOptions): string {
  const iterations = resolveIterations(options);
  const secret = requirePassword(password);
  const salt = crypto.randomBytes(SALT_BYTES);
  return format(iterations, salt, crypto.pbkdf2Sync(secret, salt, iterations, HASH_BYTES, DIGEST));
}

/** Non-blocking `hashPassword`: the derivation runs on the libuv thread pool. */
export async function hashPasswordAsync(password: BytesInput, options?: HashPasswordOptions): Promise<string> {
  const iterations = resolveIterations(options);
  const secret = requirePassword(password);
  const salt = crypto.randomBytes(SALT_BYTES);
  return format(iterations, salt, await pbkdf2Async(secret, salt, iterations));
}

/**
 * Verifies a password against a stored hash in constant time. Returns `false` (never throws) for a
 * wrong password, a malformed stored hash or an iteration count outside the accepted bounds.
 * BLOCKS the event loop; in a server use `verifyPasswordAsync`.
 */
export function verifyPassword(password: BytesInput, storedHash: string): boolean {
  const parsed = parse(storedHash);
  const secret = candidateBytes(password);
  if (parsed === null || secret === null) return false;
  const computed = crypto.pbkdf2Sync(secret, parsed.salt, parsed.iterations, HASH_BYTES, DIGEST);
  return crypto.timingSafeEqual(computed, parsed.hash);
}

/** Non-blocking `verifyPassword`. */
export async function verifyPasswordAsync(password: BytesInput, storedHash: string): Promise<boolean> {
  const parsed = parse(storedHash);
  const secret = candidateBytes(password);
  if (parsed === null || secret === null) return false;
  const computed = await pbkdf2Async(secret, parsed.salt, parsed.iterations);
  return crypto.timingSafeEqual(computed, parsed.hash);
}

/**
 * `true` when a stored hash should be replaced after the next successful login: the legacy
 * `pbkdf2$…` format, fewer iterations than `options.iterations` (default: the current default),
 * or a string that is not a valid hash at all.
 */
export function needsRehash(storedHash: string, options?: HashPasswordOptions): boolean {
  const target = resolveIterations(options);
  const parsed = parse(storedHash);
  return parsed === null || parsed.legacy || parsed.iterations < target;
}
