/**
 * VibeShield environment detection.
 *
 * Güvenli varsayılan: ortam açıkça "geliştirme" olarak işaretlenmedikçe üretim sayılır.
 * Eskiden yalnızca `NODE_ENV === 'production'` üretimdi; değişken hiç ayarlanmadığında
 * ya da `prod` / `staging` yazıldığında korumalar sessizce gevşiyordu.
 *
 * @module environment
 */

/** Variables consulted, in order. */
export const ENVIRONMENT_VARIABLES: ReadonlyArray<string> = ['NODE_ENV', 'ENV', 'PYTHON_ENV', 'VIBESHIELD_ENV'];

/** Values (case-insensitive) that mark a non-production environment. */
const NON_PRODUCTION_VALUES: ReadonlySet<string> = new Set(['development', 'dev', 'test', 'local']);

/**
 * Trims space, tab, CR and LF only and lower-cases ASCII letters only. `String.prototype.trim`
 * ve Python'un `str.strip` işlevi farklı karakter kümeleri kırpar (`\x1f`, `U+FEFF`); aynı değer
 * iki dilde zıt sonuç vermesin diye küme açıkça yazılır.
 */
function normalise(raw: string): string {
  let start = 0;
  let end = raw.length;
  const isBlank = (character: string): boolean => character === ' ' || character === '\t' || character === '\r' || character === '\n';
  while (start < end && isBlank(raw[start])) start++;
  while (end > start && isBlank(raw[end - 1])) end--;
  return raw.slice(start, end).replace(/[A-Z]/g, (letter) => String.fromCharCode(letter.charCodeAt(0) + 32));
}

/**
 * Returns `true` unless the environment is explicitly marked as non-production.
 *
 * Non-production requires at least one of `NODE_ENV`, `ENV`, `PYTHON_ENV`, `VIBESHIELD_ENV`
 * to be `development`, `dev`, `test` or `local` (case-insensitive) and none of them to hold
 * any other value. Unset, empty and unknown values (`prod`, `staging`, a typo) are production.
 */
export function isProductionEnvironment(env: Record<string, string | undefined> = process.env): boolean {
  let markedNonProduction = false;
  for (const name of ENVIRONMENT_VARIABLES) {
    const raw = env[name];
    if (typeof raw !== 'string') continue;
    const value = normalise(raw);
    if (value === '') continue;
    // Değişkenlerden biri bile bilinmeyen bir değer taşıyorsa üretim kabul edilir (fail closed).
    if (!NON_PRODUCTION_VALUES.has(value)) return true;
    markedNonProduction = true;
  }
  return !markedNonProduction;
}
