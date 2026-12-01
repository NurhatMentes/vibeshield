import crypto from 'node:crypto';
import { VibeShieldCryptoError } from './crypto-error.js';
import { canonicalJson, parseStoredJson } from './json-value.js';
import {
  BytesInput,
  decodeBase64,
  decodeBase64Url,
  decodeHex,
  isWellFormedString,
  requireSecret,
  requireStrongSecret,
} from './encoding.js';

/**
 * Şifreli metin biçimi v2 (iki dilde aynı, test-vectors/crypto.json):
 *
 *   vs2:<kind>:<salt b64url>:<iv b64url>:<ciphertext b64url>:<tag b64url>
 *
 * - `kind`: `s` = düz metin özgün METİNDİR (çözülünce aynen o metin döner, JSON olarak yorumlanmaz);
 *   `j` = değer metin olmayan bir JSON değeriydi (sayı, boolean, null, dizi, nesne) ve JSON olarak yazıldı.
 *   Böylece türler gidiş-dönüşte korunur: `"123"` metin, `123` sayı kalır.
 * - Anahtar: HKDF-SHA256(secret, salt, info = `vibeshield-encryption-v2:<kind>`); tür anahtara bağlıdır,
 *   `s` <-> `j` değiştirilen şifreli metin doğrulanmaz.
 * - AES-256-GCM, 12 baytlık IV, TAM 16 baytlık etiket; AAD = `vibeshield:v2:<context>` (alan adı):
 *   başka bir alana taşınan şifreli metin çözülmez.
 */
export const V2_PREFIX = 'vs2:';
export const LEGACY_PREFIX = 'gcm:';

const SALT_BYTES = 16;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const KEY_BYTES = 32;
const V2_INFO = 'vibeshield-encryption-v2:';
const V2_AAD = 'vibeshield:v2:';
const LEGACY_INFO = 'vibeshield-encryption-v1';
/** Daha uzun metinler ayrıştırılmadan reddedilir (20 MB'lık bozuk bir metin `split` ile bölünmez). */
export const MAX_CIPHERTEXT_LENGTH = 16 * 1024 * 1024;

type Kind = 's' | 'j';

export interface EncryptOptions {
  /** Bound to the ciphertext as associated data (the field name): decrypting needs the same context. */
  context?: string;
}

export interface DecryptOptions extends EncryptOptions {
  /** Accept the deprecated `gcm:` formats (decrypt-only). Default `false`. */
  allowLegacyCiphertext?: boolean;
}

function contextOf(options: EncryptOptions | undefined): string {
  const context = options?.context ?? '';
  if (typeof context !== 'string' || !isWellFormedString(context)) throw new VibeShieldCryptoError('invalid_input');
  return context;
}

function encodePlaintext(value: unknown): { kind: Kind; bytes: Buffer } {
  if (typeof value === 'string') {
    if (!isWellFormedString(value)) throw new VibeShieldCryptoError('invalid_plaintext');
    return { kind: 's', bytes: Buffer.from(value, 'utf8') };
  }
  // Düz JSON değeri olmayan her şey (undefined, BigInt, Set, Date, Buffer, NaN, güvensiz tam sayı ...) reddedilir.
  return { kind: 'j', bytes: Buffer.from(canonicalJson(value), 'utf8') };
}

function deriveV2Key(secret: Buffer, salt: Buffer, kind: Kind): Buffer {
  return Buffer.from(crypto.hkdfSync('sha256', secret, salt, V2_INFO + kind, KEY_BYTES));
}

function seal(kind: Kind, plaintext: Buffer, secret: Buffer, context: string, salt: Buffer, iv: Buffer): string {
  const cipher = crypto.createCipheriv('aes-256-gcm', deriveV2Key(secret, salt, kind), iv, { authTagLength: TAG_BYTES });
  cipher.setAAD(Buffer.from(V2_AAD + context, 'utf8'));
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const parts = [salt, iv, encrypted, cipher.getAuthTag()].map((part) => part.toString('base64url'));
  const sealed = `${V2_PREFIX}${kind}:${parts.join(':')}`;
  // Çözülemeyecek kadar uzun bir şifreli metin hiç üretilmez.
  if (sealed.length > MAX_CIPHERTEXT_LENGTH) throw new VibeShieldCryptoError('invalid_plaintext');
  return sealed;
}

/**
 * Encrypts a value with AES-256-GCM (fresh salt and IV per call) and returns a `vs2:` string.
 * A string is stored as-is; any other JSON value (number, boolean, null, array, plain object) is
 * serialised, and `decryptAES` returns it with the same type.
 *
 * Throws `VibeShieldCryptoError` for a secret shorter than 32 characters / bytes and for a value
 * that is not a plain JSON value (undefined, NaN, BigInt, Set, Map, Date, Buffer, class instances,
 * an integer beyond ±(2^53 − 1), -0, a string with a lone surrogate ...). Send large integers as strings.
 */
export function encryptAES(value: unknown, secret: BytesInput, options?: EncryptOptions): string {
  const key = requireStrongSecret(secret);
  const context = contextOf(options);
  const { kind, bytes } = encodePlaintext(value);
  return seal(kind, bytes, key, context, crypto.randomBytes(SALT_BYTES), crypto.randomBytes(IV_BYTES));
}

/**
 * YALNIZCA ortak test vektörleri için: tuz ve IV dışarıdan verilir, böylece iki dilin aynı girdiden
 * aynı şifreli metni ürettiği sınanabilir. Aynı (anahtar, tuz, IV) üçlüsünü iki kez kullanmak GCM'i
 * kırar; uygulama kodu `encryptAES` kullanmalıdır. Paket kökünden dışa aktarılmaz.
 */
export function sealForTestVectors(value: unknown, secret: BytesInput, context: string, salt: Uint8Array, iv: Uint8Array): string {
  if (salt.length !== SALT_BYTES || iv.length !== IV_BYTES) throw new VibeShieldCryptoError('invalid_input');
  const { kind, bytes } = encodePlaintext(value);
  return seal(kind, bytes, requireStrongSecret(secret), contextOf({ context }), Buffer.from(salt), Buffer.from(iv));
}

/** GCM çözümü; etiket tam 16 bayt olmalıdır (kısaltılmış etiket sahteciliği 2^128'den 2^32'ye düşürür). */
function open(key: Buffer, iv: Buffer, encrypted: Buffer, tag: Buffer, aad: Buffer | null): Buffer {
  if (iv.length !== IV_BYTES || tag.length !== TAG_BYTES) throw new VibeShieldCryptoError('malformed_ciphertext');
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
    decipher.setAuthTag(tag);
    if (aad !== null) decipher.setAAD(aad);
    return Buffer.concat([decipher.update(encrypted), decipher.final()]);
  } catch {
    throw new VibeShieldCryptoError('decryption_failed');
  }
}

const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function decodeText(bytes: Buffer): string {
  try {
    return utf8.decode(bytes);
  } catch {
    throw new VibeShieldCryptoError('decryption_failed');
  }
}

function decodeAll(parts: string[], decode: (text: string) => Buffer | null): Buffer[] {
  return parts.map((part) => {
    const bytes = decode(part);
    if (bytes === null) throw new VibeShieldCryptoError('malformed_ciphertext');
    return bytes;
  });
}

function decryptV2(cipherText: string, secret: unknown, context: string): unknown {
  const parts = cipherText.split(':');
  if (parts.length !== 6 || (parts[1] !== 's' && parts[1] !== 'j')) throw new VibeShieldCryptoError('malformed_ciphertext');
  const kind = parts[1] as Kind;
  const [salt, iv, encrypted, tag] = decodeAll(parts.slice(2), decodeBase64Url);
  if (salt.length !== SALT_BYTES) throw new VibeShieldCryptoError('malformed_ciphertext');

  const key = deriveV2Key(requireStrongSecret(secret), salt, kind);
  const text = decodeText(open(key, iv, encrypted, tag, Buffer.from(V2_AAD + context, 'utf8')));
  if (kind === 's') return text;
  try {
    return parseStoredJson(text);
  } catch {
    throw new VibeShieldCryptoError('decryption_failed');
  }
}

/**
 * Eski biçimler (yalnızca çözme): AAD yoktur, bu yüzden alana bağlı değildirler.
 *   gcm:enc:<salt>:<ciphertext>:<iv>:<tag>   (base64, HKDF)
 *   gcm:enc:<ciphertext>:<iv>:<tag>          (base64, SHA-256 anahtar)
 *   gcm:<iv>:<tag>:<ciphertext>              (hex, SHA-256 anahtar)
 * Değer her zaman tuttuğu METİN olarak döner (JSON olarak yorumlanmaz).
 */
function decryptLegacy(cipherText: string, secret: unknown): string {
  const parts = cipherText.split(':');
  const material = requireSecret(secret);

  if (parts.length === 6 && parts[1] === 'enc') {
    const [salt, encrypted, iv, tag] = decodeAll(parts.slice(2), decodeBase64);
    if (salt.length !== SALT_BYTES) throw new VibeShieldCryptoError('malformed_ciphertext');
    const key = Buffer.from(crypto.hkdfSync('sha256', material, salt, LEGACY_INFO, KEY_BYTES));
    return decodeText(open(key, iv, encrypted, tag, null));
  }
  const sha256Key = (): Buffer => crypto.createHash('sha256').update(material).digest();
  if (parts.length === 5 && parts[1] === 'enc') {
    const [encrypted, iv, tag] = decodeAll(parts.slice(2), decodeBase64);
    return decodeText(open(sha256Key(), iv, encrypted, tag, null));
  }
  if (parts.length === 4) {
    const [iv, tag, encrypted] = decodeAll(parts.slice(1), decodeHex);
    return decodeText(open(sha256Key(), iv, encrypted, tag, null));
  }
  throw new VibeShieldCryptoError('malformed_ciphertext');
}

/**
 * Decrypts a string produced by `encryptAES` and returns the original value with its original type.
 *
 * Always THROWS `VibeShieldCryptoError` on failure (wrong key, tampering, a tag that is not 16 bytes,
 * wrong `context`, malformed input, a value that is not a ciphertext); it never returns a placeholder
 * and never returns its input.
 *
 * The deprecated `gcm:` formats are rejected unless `allowLegacyCiphertext: true` is passed; they
 * are decrypt-only and return the string they hold. Strings longer than 16 MiB are rejected unparsed.
 */
export function decryptAES<T = unknown>(cipherText: string, secret: BytesInput, options?: DecryptOptions): T {
  requireSecret(secret);
  const context = contextOf(options);
  const allowLegacy = options?.allowLegacyCiphertext ?? false;
  if (typeof allowLegacy !== 'boolean') throw new VibeShieldCryptoError('invalid_input');
  if (typeof cipherText !== 'string' || cipherText.length > MAX_CIPHERTEXT_LENGTH) {
    throw new VibeShieldCryptoError('malformed_ciphertext');
  }

  if (cipherText.startsWith(V2_PREFIX)) return decryptV2(cipherText, secret, context) as T;
  if (cipherText.startsWith(LEGACY_PREFIX)) {
    if (!allowLegacy) throw new VibeShieldCryptoError('legacy_not_allowed');
    return decryptLegacy(cipherText, secret) as T;
  }
  throw new VibeShieldCryptoError('malformed_ciphertext');
}
