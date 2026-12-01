// Kripto alanının tek giriş noktası; her konu kendi dosyasındadır.
export { VibeShieldCryptoError, CRYPTO_ERROR_MESSAGES } from './crypto-error.js';
export type { CryptoErrorCode } from './crypto-error.js';
export type { BytesInput } from './encoding.js';
export { generateHMAC, verifyHMAC } from './signing.js';
export {
  hashPassword,
  hashPasswordAsync,
  verifyPassword,
  verifyPasswordAsync,
  needsRehash,
  PBKDF2_DEFAULT_ITERATIONS,
  PBKDF2_MIN_ITERATIONS,
  PBKDF2_MAX_ITERATIONS,
  MAX_PASSWORD_BYTES,
} from './password-hashing.js';
export type { HashPasswordOptions } from './password-hashing.js';
export { encryptAES, decryptAES, MAX_CIPHERTEXT_LENGTH } from './aes.js';
export type { EncryptOptions, DecryptOptions } from './aes.js';
export { processCryptoFields, resolveFieldCryptoSettings, decryptJsonText, encryptFieldValue } from './field-encryption.js';
export type { FieldCryptoOptions, FieldCryptoSettings } from './field-encryption.js';
