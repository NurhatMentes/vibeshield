import { MAX_DEPTH_LIMIT } from '../sanitization/limits.js';
import { VibeShieldCryptoError } from './crypto-error.js';

/**
 * `j` türündeki değerlerin kuralları (iki dilde aynı):
 * - Yalnızca düz JSON değerleri: null, boolean, sonlu sayı, metin, dizi, metin anahtarlı düz nesne.
 *   `Set`, `Map`, `Date`, `Buffer`, tipli diziler, sınıf örnekleri, `undefined` üyeler ve boşluklu
 *   diziler JSON.stringify tarafından sessizce düzleştirilirdi; hepsi reddedilir.
 * - Tam sayılar ±(2^53 − 1) aralığında olmalıdır: dışındakiler diğer dilde başka bir değere çözülürdü.
 *   Büyük tam sayılar metin olarak gönderilmelidir.
 * - `-0` reddedilir (JSON.stringify işareti düşürür, Python korur).
 */
const invalid = (): VibeShieldCryptoError => new VibeShieldCryptoError('invalid_plaintext');

function assertPlainNumber(value: number): void {
  if (!Number.isFinite(value) || Object.is(value, -0)) throw invalid();
  // 1e21 ve üstü üstel yazılır (tam sayı sabiti değildir); altındaki güvenli olmayan tam sayılar reddedilir.
  if (Number.isInteger(value) && !Number.isSafeInteger(value) && Math.abs(value) < 1e21) throw invalid();
}

export function assertPlainJsonValue(value: unknown, depth = 0): void {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return;
  if (typeof value === 'number') return assertPlainNumber(value);
  if (typeof value !== 'object' || depth > MAX_DEPTH_LIMIT) throw invalid(); // döngüsel yapı da buraya düşer

  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype) throw invalid();
    for (let index = 0; index < value.length; index++) {
      if (!(index in value)) throw invalid();
      assertPlainJsonValue(value[index], depth + 1);
    }
    return;
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) throw invalid();
  if (Object.getOwnPropertySymbols(value).length > 0) throw invalid();
  for (const key of Object.keys(value)) assertPlainJsonValue((value as Record<string, unknown>)[key], depth + 1);
}

/** Düz bir JSON değerinin sıkışık yazımı (Python tarafındaki `canonical_json` ile aynı metin). */
export function canonicalJson(value: unknown): string {
  assertPlainJsonValue(value);
  return JSON.stringify(value);
}

const INTEGER_LITERAL = /^-?[0-9]+$/;

/** JSON metninde (dizgelerin dışında) güvenli aralığın dışında bir tam sayı sabiti var mı? Doğrusal. */
export function hasUnsafeIntegerLiteral(text: string): boolean {
  const length = text.length;
  let index = 0;
  while (index < length) {
    const code = text.charCodeAt(index);
    if (code === 34) {
      // dizge: kapanan tırnağa kadar atla
      index++;
      while (index < length && text.charCodeAt(index) !== 34) index += text.charCodeAt(index) === 92 ? 2 : 1;
      index++;
    } else if (code === 45 || (code >= 48 && code <= 57)) {
      const start = index;
      while (index < length && !',]} \t\n\r'.includes(text[index])) index++;
      const literal = text.slice(start, index);
      if (INTEGER_LITERAL.test(literal) && !Number.isSafeInteger(Number(literal))) return true;
    } else {
      index++;
    }
  }
  return false;
}

function rejectNonFinite(_key: string, value: unknown): unknown {
  if (typeof value === 'number' && !Number.isFinite(value)) throw new SyntaxError('non-finite number');
  return value;
}

/** `j` yükünü ayrıştırır; güvenli olmayan tam sayı ya da taşan sayı (`1e999`) taşıyan yük reddedilir. */
export function parseStoredJson(text: string): unknown {
  if (hasUnsafeIntegerLiteral(text)) throw new SyntaxError('unsafe integer');
  return JSON.parse(text, rejectNonFinite);
}
