import { VibeShieldSanitizationError } from '../sanitization/sanitizer.js';
import { MAX_DEPTH_LIMIT } from '../sanitization/limits.js';
import { decryptAES, encryptAES, LEGACY_PREFIX, V2_PREFIX } from './aes.js';
import { VibeShieldCryptoError } from './crypto-error.js';
import { BytesInput, requireStrongSecret } from './encoding.js';
import { canonicalJson } from './json-value.js';

export interface FieldCryptoOptions {
  /**
   * Decrypt mode: a value in an encrypted field that is not a ciphertext written by this library is
   * returned unchanged (rows written before encryption was turned on, and user-supplied text that
   * merely looks like a ciphertext). `false` makes it an error. Default `true`.
   */
  allowPlaintext?: boolean;
  /** Decrypt mode: accept the deprecated `gcm:` formats. Default `false`. */
  allowLegacyCiphertext?: boolean;
}

export interface FieldCryptoSettings {
  fields: ReadonlySet<string>;
  secret: BytesInput;
  allowPlaintext: boolean;
  allowLegacyCiphertext: boolean;
}

// Prototip zincirine yazılmasına yol açan anahtarlar (temizleyicideki listeyle aynı).
const UNSAFE_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);
const OPTION_NAMES: ReadonlySet<string> = new Set(['allowPlaintext', 'allowLegacyCiphertext']);

function booleanOption(options: FieldCryptoOptions, name: keyof FieldCryptoOptions, fallback: boolean): boolean {
  const value = options[name];
  if (value === undefined) return fallback;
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
  if (fields.some((field) => UNSAFE_KEYS.has(field))) {
    // İstek yolunda bu anahtarlar atılır; şifrelenecek alan olarak hiçbir zaman uygulanamazlar.
    throw new TypeError('[VibeShield] encrypted fields cannot be named __proto__, constructor or prototype');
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
    allowPlaintext: booleanOption(options as FieldCryptoOptions, 'allowPlaintext', true),
    allowLegacyCiphertext: booleanOption(options as FieldCryptoOptions, 'allowLegacyCiphertext', false),
  };
}

/** Yalnızca düz nesneler dolaşılır; Date, Map, Buffer ve sınıf örnekleri olduğu gibi geçer. */
function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object') return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

/** Bir çözme çağrısının özeti: kaç değer çözüldü, hangi alanlarda çözülemeyen metin olduğu gibi bırakıldı. */
class DecryptReport {
  decrypted = 0;
  readonly undecryptable = new Map<string, number>();

  /** Değerler asla loglanmaz; çağrı başına tek satır yazılır (binlerce satırlık liste logu doldurmasın). */
  warn(): void {
    if (this.undecryptable.size === 0) return;
    const fields = [...this.undecryptable].map(([field, count]) => `${JSON.stringify(field)} (${count})`).join(', ');
    console.warn(
      `[VibeShield] crypto: value(s) with a ciphertext prefix could not be decrypted and were returned unchanged in field(s): ${fields}`
    );
  }
}

const UNCHANGED = Symbol('unchanged');

/**
 * Şifreli alandaki bir değeri çözer; değer olduğu gibi kalacaksa `UNCHANGED` döner.
 *
 * Bu kitaplığın yazdığı her şifreli metin doğrulanır. Öneki taşıyıp doğrulanmayan bir metin ancak
 * kullanıcının gönderdiği sıradan bir metin olabilir (ör. şifrelenmeyen bir yazma yolundan saklanmış
 * `vs2:hello`): `allowPlaintext` açıkken olduğu gibi döner ve bir uyarı yazılır — tek bozuk satır,
 * o satırı içeren bütün yanıtları 500'e çevirmemelidir. `allowPlaintext: false` iken hatadır.
 */
function decryptField(value: unknown, field: string, settings: FieldCryptoSettings, report: DecryptReport): unknown {
  if (typeof value === 'string' && (value.startsWith(V2_PREFIX) || value.startsWith(LEGACY_PREFIX))) {
    try {
      const decrypted = decryptAES(value, settings.secret, { context: field, allowLegacyCiphertext: settings.allowLegacyCiphertext });
      report.decrypted++;
      return decrypted;
    } catch (error) {
      if (!(error instanceof VibeShieldCryptoError)) throw error;
      // Alan adı yapılandırmadan gelir; değer hataya asla eklenmez.
      if (!settings.allowPlaintext) throw new VibeShieldCryptoError(error.code, field);
      report.undecryptable.set(field, (report.undecryptable.get(field) ?? 0) + 1);
      return UNCHANGED;
    }
  }
  // `null` korunacak bir değer taşımaz (alanı hiç yazılmamış kayıt); katı kipte de geçer.
  if (value === null || settings.allowPlaintext) return UNCHANGED;
  throw new VibeShieldCryptoError('plaintext_not_allowed', field);
}

function encryptField(value: unknown, field: string, settings: FieldCryptoSettings): string {
  // Gönderilen değer neye benzerse benzesin HER ZAMAN şifrelenir: `vs2:…` ile başlayan bir metin de
  // yalnızca bir metindir. (Geçerli şifreli metni olduğu gibi saklamak, ele geçirilmiş bir şifreli
  // metni kendi alanına yazıp yanıtta düz metnini okumaya yarayan bir çözme kâhini olurdu.)
  try {
    return encryptAES(value, settings.secret, { context: field });
  } catch (error) {
    if (error instanceof VibeShieldCryptoError) throw new VibeShieldCryptoError(error.code, field);
    throw error;
  }
}

function assertDepth(depth: number): void {
  if (depth > MAX_DEPTH_LIMIT) {
    throw new VibeShieldSanitizationError(`Input nesting exceeds the maximum depth of ${MAX_DEPTH_LIMIT}`);
  }
}

/** `result[key] = value` `__proto__` anahtarında prototipi değiştirirdi; anahtar her zaman öz veri özelliği olur. */
function setOwn(target: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(target, key, { value, enumerable: true, writable: true, configurable: true });
}

function encryptTree(value: unknown, settings: FieldCryptoSettings, depth: number): unknown {
  const isArray = Array.isArray(value);
  if (!isArray && !isPlainObject(value)) return value;
  assertDepth(depth);
  if (isArray) return (value as unknown[]).map((item) => encryptTree(item, settings, depth + 1));

  const result: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
    // İstek gövdesinden gelen prototip anahtarları işleyiciye taşınmaz.
    if (UNSAFE_KEYS.has(key)) continue;
    if (settings.fields.has(key)) result[key] = item === undefined ? item : encryptField(item, key, settings);
    else result[key] = encryptTree(item, settings, depth + 1);
  }
  return result;
}

function decryptTree(value: unknown, settings: FieldCryptoSettings, report: DecryptReport, depth: number): unknown {
  const isArray = Array.isArray(value);
  if (!isArray && !isPlainObject(value)) return value;
  assertDepth(depth);
  if (isArray) return (value as unknown[]).map((item) => decryptTree(item, settings, report, depth + 1));

  // Çözme kipinde hiçbir anahtar atılmaz: yanıt, şifreli alanlar dışında aynen korunur.
  const result: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
    if (!settings.fields.has(key)) {
      setOwn(result, key, decryptTree(item, settings, report, depth + 1));
    } else if (item === undefined) {
      setOwn(result, key, item);
    } else {
      const decrypted = decryptField(item, key, settings, report);
      setOwn(result, key, decrypted === UNCHANGED ? item : decrypted);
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
 * - Encrypt mode always encrypts the value it is given, whatever it looks like, and drops the keys
 *   `__proto__`, `constructor` and `prototype`.
 * - Decrypt mode keeps every key. A string that carries a ciphertext prefix but cannot be decrypted
 *   is returned unchanged with a logged warning while `allowPlaintext` is true (it can only be
 *   user-supplied text) and THROWS `VibeShieldCryptoError` otherwise; see `FieldCryptoOptions`.
 */
export function processCryptoFields(
  value: any,
  fields: readonly string[],
  encrypt: boolean,
  secret: BytesInput,
  options: FieldCryptoOptions = {}
): any {
  if (typeof encrypt !== 'boolean') throw new TypeError('[VibeShield] encrypt must be a boolean');
  const settings = resolveFieldCryptoSettings(fields, secret, options);
  if (encrypt) return encryptTree(value, settings, 0);
  const report = new DecryptReport();
  const result = decryptTree(value, settings, report, 0);
  report.warn();
  return result;
}

/** Encrypts one value for the named field (form fields and other non-JSON write paths). */
export function encryptFieldValue(value: unknown, field: string, settings: FieldCryptoSettings): string {
  return encryptField(value, field, settings);
}

// --- JSON metni üzerinde kayıpsız çözme ---

const QUOTE = 34;
const BACKSLASH = 92;
const SCALAR_END = ',]} \t\n\r';

/**
 * Bir JSON metnindeki şifreli alanları çözer ve YALNIZCA o değerlerin yerini değiştirir; metnin geri
 * kalanı bayt bayt korunur (anahtar sırası, `__proto__` gibi anahtarlar, 2^53'ten büyük sayılar,
 * `1e999`, yinelenen anahtarlar). Ayrıştır-yeniden yaz yaklaşımı bunların hepsini bozardı.
 *
 * Döner: `null` metin geçerli JSON değilse (çözülecek alan yoktur); aksi halde yeni metin ve çözülen
 * değer sayısı (`decrypted === 0` ise metin girdinin aynısıdır).
 */
export function decryptJsonText(
  text: string,
  settings: FieldCryptoSettings
): { text: string; decrypted: number; undecryptable: number } | null {
  // Hızlı yol: önek hiç geçmiyorsa çözülecek bir şey yoktur (katı kipte düz metin denetimi için yine taranır).
  if (settings.allowPlaintext && !text.includes(V2_PREFIX) && !text.includes(LEGACY_PREFIX)) {
    return { text, decrypted: 0, undecryptable: 0 };
  }
  try {
    JSON.parse(text);
  } catch (error) {
    if (error instanceof SyntaxError) return null;
    throw new VibeShieldCryptoError('nesting_too_deep'); // yığın taşması
  }

  const length = text.length;
  const report = new DecryptReport();
  const pieces: string[] = [];
  let copied = 0;
  let index = 0;

  const truncated = (): never => {
    throw new VibeShieldCryptoError('malformed_ciphertext');
  };
  const skipSpace = (): void => {
    while (index < length && ' \t\n\r'.includes(text[index])) index++;
  };
  const skipString = (): void => {
    index++;
    while (index < length && text.charCodeAt(index) !== QUOTE) index += text.charCodeAt(index) === BACKSLASH ? 2 : 1;
    if (index >= length) truncated();
    index++;
  };
  const skipScalar = (): void => {
    while (index < length && !SCALAR_END.includes(text[index])) index++;
  };
  /** `{` ya da `[` ile başlayan değeri, içine girmeden (yinelemesiz) atlar. */
  const skipComposite = (): void => {
    let open = 0;
    while (index < length) {
      const char = text[index];
      if (char === '"') {
        skipString();
        continue;
      }
      index++;
      if (char === '{' || char === '[') open++;
      else if ((char === '}' || char === ']') && --open === 0) return;
    }
    truncated();
  };

  const fieldValue = (field: string): void => {
    const start = index;
    if (text[index] === '"') {
      skipString();
      const decrypted = decryptField(JSON.parse(text.slice(start, index)), field, settings, report);
      if (decrypted !== UNCHANGED) {
        pieces.push(text.slice(copied, start), canonicalJson(decrypted));
        copied = index;
      }
      return;
    }
    // Metin olmayan değer şifreli olamaz: dolaşılmaz, olduğu gibi kalır (katı kipte yalnızca `null`).
    if (text[index] === '{' || text[index] === '[') skipComposite();
    else skipScalar();
    if (!settings.allowPlaintext && text.slice(start, index) !== 'null') throw new VibeShieldCryptoError('plaintext_not_allowed', field);
  };

  const anyValue = (depth: number): void => {
    skipSpace();
    const char = text[index];
    if (char === '"') return skipString();
    if (char !== '{' && char !== '[') return skipScalar();
    if (depth > MAX_DEPTH_LIMIT) throw new VibeShieldCryptoError('nesting_too_deep');
    const close = char === '{' ? '}' : ']';
    index++;
    skipSpace();
    if (text[index] === close) {
      index++;
      return;
    }
    while (index < length) {
      if (char === '{') {
        skipSpace();
        const keyStart = index;
        skipString();
        const key: string = JSON.parse(text.slice(keyStart, index));
        skipSpace();
        index++; // ':'
        if (settings.fields.has(key)) {
          skipSpace();
          fieldValue(key);
        } else {
          anyValue(depth + 1);
        }
      } else {
        anyValue(depth + 1);
      }
      skipSpace();
      if (text[index++] === close) return;
    }
    truncated();
  };

  anyValue(0);
  report.warn();
  let undecryptable = 0;
  for (const count of report.undecryptable.values()) undecryptable += count;
  if (pieces.length === 0) return { text, decrypted: 0, undecryptable };
  pieces.push(text.slice(copied));
  return { text: pieces.join(''), decrypted: report.decrypted, undecryptable };
}
