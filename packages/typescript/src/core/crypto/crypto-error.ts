/**
 * Kripto yardımcılarının tek hata türü. İletiler sabittir ve iki dilde aynıdır (test-vectors/crypto.json);
 * hiçbir ileti gizli anahtarı, düz metni ya da şifreli metni taşımaz.
 */
export type CryptoErrorCode =
  | 'invalid_secret'
  | 'invalid_input'
  | 'invalid_plaintext'
  | 'malformed_ciphertext'
  | 'decryption_failed'
  | 'legacy_not_allowed'
  | 'plaintext_not_allowed'
  | 'nesting_too_deep'
  | 'invalid_password_options';

export const CRYPTO_ERROR_MESSAGES: Readonly<Record<CryptoErrorCode, string>> = Object.freeze({
  invalid_secret: 'Secret must be a string of at least 32 characters or a byte sequence of at least 32 bytes',
  invalid_input: 'Input must be a well-formed string or a byte sequence',
  invalid_plaintext: 'Value cannot be encrypted',
  malformed_ciphertext: 'Malformed ciphertext',
  decryption_failed: 'Decryption failed',
  legacy_not_allowed: 'Legacy ciphertext is not allowed',
  plaintext_not_allowed: 'Value is not encrypted',
  nesting_too_deep: 'Value nesting exceeds the maximum depth',
  invalid_password_options: 'Invalid password hashing options',
});

export class VibeShieldCryptoError extends Error {
  readonly code: CryptoErrorCode;
  /** Alan şifrelemesinde hatanın oluştuğu (yapılandırmadan gelen) alan adı; değer asla taşınmaz. */
  readonly field?: string;

  constructor(code: CryptoErrorCode, field?: string) {
    super(CRYPTO_ERROR_MESSAGES[code]);
    this.name = 'VibeShieldCryptoError';
    this.code = code;
    if (field !== undefined) this.field = field;
  }
}
