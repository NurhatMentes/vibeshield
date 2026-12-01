import crypto from 'node:crypto';
import { BytesInput, requireBytes, requireSecret } from './encoding.js';

// İmza tam 64 onaltılık karakterdir: tümü küçük ya da tümü büyük harf. Karışık harf, fazladan
// karakter ya da kısaltılmış imza reddedilir (`Buffer.from(x, 'hex')` ilk geçersiz karakterde durur
// ve eskiden `imza + 'ZZ'` de doğrulanırdı).
const SIGNATURE = /^(?:[0-9a-f]{64}|[0-9A-F]{64})$/;

function digest(data: unknown, secret: unknown): Buffer {
  return crypto.createHmac('sha256', requireSecret(secret)).update(requireBytes(data)).digest();
}

/**
 * HMAC-SHA256 signature of `data` as 64 lower-case hex characters.
 * Throws `VibeShieldCryptoError` for an empty / non-string, non-bytes `secret` or `data`.
 */
export function generateHMAC(data: BytesInput, secret: BytesInput): string {
  return digest(data, secret).toString('hex');
}

/**
 * Constant-time verification of a `generateHMAC` signature. The signature must be exactly 64 hex
 * characters (all lower-case or all upper-case); anything else is `false`.
 * Throws `VibeShieldCryptoError` only for an unusable `secret` or `data` (a programming error).
 */
export function verifyHMAC(data: BytesInput, signature: string, secret: BytesInput): boolean {
  const expected = digest(data, secret);
  if (typeof signature !== 'string' || !SIGNATURE.test(signature)) return false;
  return crypto.timingSafeEqual(expected, Buffer.from(signature, 'hex'));
}
