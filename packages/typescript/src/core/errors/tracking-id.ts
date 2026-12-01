/**
 * VibeShield tracking IDs.
 *
 * İzleme kimliği bir log kaydını tekil olarak bulmak içindir; `Math.random` ile üretilen
 * 4 karakterlik kimlikler birkaç bin hatada çakışıyordu. Burada 40 bit CSPRNG çıktısı
 * sabit uzunlukta (8 karakter) base32 olarak yazılır.
 *
 * @module tracking-id
 */

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** Number of random bytes; 5 bytes are exactly 8 base32 characters (no padding). */
const TRACKING_ID_BYTES = 5;

/**
 * Generates `<prefix>XXXXXXXX`: eight upper-case base32 characters from a CSPRNG.
 *
 * @param prefix - Prefix including its trailing dash, e.g. `VS-` or `VS-CORS-`
 */
export function generateTrackingId(prefix = 'VS-'): string {
  const bytes = new Uint8Array(TRACKING_ID_BYTES);
  globalThis.crypto.getRandomValues(bytes);

  let suffix = '';
  let buffer = 0;
  let bits = 0;
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      suffix += BASE32_ALPHABET[(buffer >>> (bits - 5)) & 31];
      bits -= 5;
    }
    buffer &= (1 << bits) - 1;
  }
  return `${prefix}${suffix}`;
}
