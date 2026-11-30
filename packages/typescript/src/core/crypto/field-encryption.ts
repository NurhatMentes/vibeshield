import { VibeShieldSanitizationError } from '../sanitization/sanitizer.js';
import { MAX_DEPTH_LIMIT } from '../sanitization/limits.js';
import { decryptAES, encryptAES, LEGACY_PREFIX, V2_PREFIX } from './aes.js';
import { VibeShieldCryptoError } from './crypto-error.js';
import { BytesInput, requireStrongSecret } from './encoding.js';

export interface FieldCryptoOptions {
  /**
   * Decrypt mode: a value in an encrypted field that is not a ciphertext is returned unchanged
   * (rows written before encryption was turned on). `false` makes it an error. Default `true`.
   */
  allowPlaintext?: boolean;
  /** Decrypt mode: accept the deprecated `gcm:` formats. Default `true`. */
  allowLegacyCiphertext?: boolean;
}

interface FieldCryptoSettings {
  fields: ReadonlySet<string>;
  secret: BytesInput;
  allowPlaintext: boolean;
  allowLegacyCiphertext: boolean;
}

// Prototip zincirine yazılmasına yol açan anahtarlar (temizleyicideki listeyle aynı): sonuç nesnesine
// `result[key] =` ile yazılırlarsa `__proto__` anahtarı nesnenin prototipini değiştirirdi.
const UNSAFE_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);
const OPTION_NAMES: ReadonlySet<string> = new Set(['allowPlaintext', 'allowLegacyCiphertext']);

function booleanOption(options: FieldCryptoOptions, name: keyof FieldCryptoOptions): boolean {
  const value = options[name];
  if (value === undefined) return true;
  if (typeof value !== 'boolean') throw new TypeError(`[VibeShield] ${name} must be a boolean`);
  return value;
}

/**
 * Alan şifreleme ayarlarını bir kez doğrular (sarmalayıcı kurulumda, `processCryptoFields` her çağrıda
 * kullanır). Uygulanamayan ayar sessizce yok sayılmaz: `TypeError` (alan listesi, seçenekler) ya da
 * `VibeShieldCryptoError` (`invalid_secret`).
 */
export function resolveFieldCryptoSettings(fields: unknown, secret: unknown, options: unknown = {}): FieldCryptoSettings {
  if (!Array.isArray(fields) || fields.some((field) => typeof field !== 'string' || field.length === 0)) {
    // Bir metin (`'ssn'`) verilseydi `includes` alt dize araması yapardı.
    throw new TypeError('[VibeShield] encrypted fields must be an array of non-empty strings');
  }
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError('[VibeShield] field encryption options must be an object');
  }
  for (const name of Object.keys(options)) {
    if (!OPTION_NAMES.has(name)) throw new TypeError(`[VibeShield] unknown field encryption option: ${name}`);
  }
  requireStrongSecret(secret);
  return {
    fields: new Set(fields as string[]),
    secret: secret as BytesInput,
    allowPlaintext: booleanOption(options as FieldCryptoOptions, 'allowPlaintext'),
    allowLegacyCiphertext: booleanOption(options as FieldCryptoOptions, 'allowLegacyCiphertext'),
  };
}

/** Yalnızca düz nesneler dolaşılır; Date, Map, Buffer ve sınıf örnekleri olduğu gibi geçer. */
function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object') return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function authenticates(value: string, field: string, settings: FieldCryptoSettings): boolean {
  try {
    decryptAES(value, settings.secret, { context: field, allowLegacyCiphertext: false });
    return true;
  } catch {
    return false;
  }
}

function encryptField(value: unknown, field: string, settings: FieldCryptoSettings): unknown {
  // Bu alan için zaten geçerli bir şifreli metin ikinci kez şifrelenmez. Doğrulanmayan `vs2:` metni
  // sıradan bir metindir ve şifrelenir.
  if (typeof value === 'string' && value.startsWith(V2_PREFIX) && authenticates(value, field, settings)) return value;
  return encryptAES(value, settings.secret, { context: field });
}

function decryptField(value: unknown, field: string, settings: FieldCryptoSettings): unknown {
  if (typeof value === 'string' && (value.startsWith(V2_PREFIX) || value.startsWith(LEGACY_PREFIX))) {
    return decryptAES(value, settings.secret, { context: field, allowLegacyCiphertext: settings.allowLegacyCiphertext });
  }
  // `null` korunacak bir değer taşımaz (alanı hiç yazılmamış kayıt); katı kipte de geçer.
  if (value === null || settings.allowPlaintext) return value;
  throw new VibeShieldCryptoError('plaintext_not_allowed');
}

function walk(value: unknown, encrypt: boolean, settings: FieldCryptoSettings, depth: number): unknown {
  const isArray = Array.isArray(value);
  if (!isArray && !isPlainObject(value)) return value;
  if (depth > MAX_DEPTH_LIMIT) {
    throw new VibeShieldSanitizationError(`Input nesting exceeds the maximum depth of ${MAX_DEPTH_LIMIT}`);
  }
  if (isArray) return (value as unknown[]).map((item) => walk(item, encrypt, settings, depth + 1));

  const result: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
    if (UNSAFE_KEYS.has(key)) continue;
    if (!settings.fields.has(key) || item === undefined) {
      result[key] = settings.fields.has(key) ? item : walk(item, encrypt, settings, depth + 1);
      continue;
    }
    try {
      result[key] = encrypt ? encryptField(item, key, settings) : decryptField(item, key, settings);
    } catch (error) {
      // Alan adı yapılandırmadan gelir; değer hataya asla eklenmez.
      if (error instanceof VibeShieldCryptoError) throw new VibeShieldCryptoError(error.code, key);
      throw error;
    }
  }
  return result;
}

/**
 * Recursively encrypts (`encrypt = true`) or decrypts the named fields of a JSON-like value and
 * returns a new structure.
 *
 * - Only plain objects and arrays are traversed; class instances (Date, Map, Buffer ...) pass through.
 * - The field name is bound to each ciphertext: a ciphertext copied into another field fails.
 * - Types survive: a string comes back as the same string, a number as a number.
 * - Encrypt mode leaves a value alone when it already is a valid ciphertext for that field.
 * - Decrypt mode THROWS `VibeShieldCryptoError` when a ciphertext cannot be decrypted; see
 *   `FieldCryptoOptions` for values that are not ciphertexts.
 */
export function processCryptoFields(
  value: any,
  fields: readonly string[],
  encrypt: boolean,
  secret: BytesInput,
  options: FieldCryptoOptions = {}
): any {
  if (typeof encrypt !== 'boolean') throw new TypeError('[VibeShield] encrypt must be a boolean');
  return walk(value, encrypt, resolveFieldCryptoSettings(fields, secret, options), 0);
}
