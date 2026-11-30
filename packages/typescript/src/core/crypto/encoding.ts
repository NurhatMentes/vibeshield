import { VibeShieldCryptoError } from './crypto-error.js';

/** Gizli anahtar ve veri için kabul edilen girdiler: metin (UTF-8) ya da ham baytlar (`Buffer` dahil). */
export type BytesInput = string | Uint8Array;

export const MIN_SECRET_LENGTH = 32;

// `u` bayrağıyla eşleşmiş vekil çiftleri tek kod noktası sayılır; bu desen yalnızca EŞSİZ vekilleri bulur.
const LONE_SURROGATE = /[\uD800-\uDFFF]/u;

/** Eşsiz vekil taşıyan metin UTF-8 olarak yazılamaz (Node onu sessizce U+FFFD yapar; Python reddeder). */
export function isWellFormedString(value: string): boolean {
  return !LONE_SURROGATE.test(value);
}

function codePointLength(value: string): number {
  let count = 0;
  for (const _char of value) count++;
  return count;
}

/** Metni ya da baytları `Buffer`'a çevirir; başka tür ve bozuk metin için `null` döner. */
export function toBytes(value: unknown): Buffer | null {
  if (typeof value === 'string') return isWellFormedString(value) ? Buffer.from(value, 'utf8') : null;
  if (value instanceof Uint8Array) return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  return null;
}

/** İmzalanacak / özetlenecek veri: metin ya da bayt; başka tür hatadır. */
export function requireBytes(value: unknown): Buffer {
  const bytes = toBytes(value);
  if (bytes === null) throw new VibeShieldCryptoError('invalid_input');
  return bytes;
}

/** Boş olmayan gizli anahtar (HMAC ve eski biçimlerin çözümü için). */
export function requireSecret(secret: unknown): Buffer {
  const bytes = toBytes(secret);
  if (bytes === null || bytes.length === 0) throw new VibeShieldCryptoError('invalid_secret');
  return bytes;
}

/**
 * Şifreleme anahtarı: en az 32 karakterlik metin ya da en az 32 bayt. HKDF bir parola güçlendirme
 * işlevi DEĞİLDİR; kısa/tahmin edilebilir bir anahtar kaba kuvvetle bulunur, bu yüzden reddedilir.
 */
export function requireStrongSecret(secret: unknown): Buffer {
  const bytes = requireSecret(secret);
  const length = typeof secret === 'string' ? codePointLength(secret) : bytes.length;
  if (length < MIN_SECRET_LENGTH) throw new VibeShieldCryptoError('invalid_secret');
  return bytes;
}

const BASE64URL = /^[A-Za-z0-9_-]*$/;
const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;
const HEX = /^[0-9a-fA-F]*$/;

/** Dolgusuz base64url; yalnızca kurallı (yeniden kodlandığında aynı) metin kabul edilir, aksi halde `null`. */
export function decodeBase64Url(text: string): Buffer | null {
  if (!BASE64URL.test(text)) return null;
  const bytes = Buffer.from(text, 'base64url');
  return bytes.toString('base64url') === text ? bytes : null;
}

/** Dolgulu standart base64; `Buffer.from` gibi geçersiz karakterde sessizce durmaz. */
export function decodeBase64(text: string): Buffer | null {
  if (!BASE64.test(text)) return null;
  const bytes = Buffer.from(text, 'base64');
  return bytes.toString('base64') === text ? bytes : null;
}

export function decodeHex(text: string): Buffer | null {
  if (text.length % 2 !== 0 || !HEX.test(text)) return null;
  return Buffer.from(text, 'hex');
}
