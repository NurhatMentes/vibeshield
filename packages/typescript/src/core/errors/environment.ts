/**
 * VibeShield environment detection (single source of truth).
 *
 * Fail closed: the process counts as production unless one of the environment
 * variables below explicitly names a non-production environment. An unset or
 * unknown value is production, so a forgotten variable can never switch a
 * protection into its lenient development mode.
 */

/** Variables consulted, in both language implementations. */
export const ENVIRONMENT_VARIABLES: ReadonlyArray<string> = ['VIBESHIELD_ENV', 'NODE_ENV', 'PYTHON_ENV', 'ENV'];

const NON_PRODUCTION_VALUES: ReadonlySet<string> = new Set(['development', 'dev', 'test', 'local']);

type EnvironmentSource = Record<string, string | undefined>;

function defaultEnvironment(): EnvironmentSource {
  return typeof process !== 'undefined' && process.env ? process.env : {};
}

/** Trims space, tab, CR and LF only, and lower-cases A-Z only: the same in every runtime. */
function normalise(raw: string): string {
  let start = 0;
  let end = raw.length;
  const blank = (code: number): boolean => code === 0x20 || code === 0x09 || code === 0x0d || code === 0x0a;
  while (start < end && blank(raw.charCodeAt(start))) start++;
  while (end > start && blank(raw.charCodeAt(end - 1))) end--;
  let out = '';
  for (let i = start; i < end; i++) {
    const code = raw.charCodeAt(i);
    out += code >= 0x41 && code <= 0x5a ? String.fromCharCode(code + 0x20) : raw[i];
  }
  return out;
}

/**
 * The environment is NON-production only when at least one of VIBESHIELD_ENV, NODE_ENV,
 * PYTHON_ENV, ENV is set to `development`, `dev`, `test` or `local` (case-insensitive) AND
 * none of them is set to any other non-empty value. Everything else is production: all
 * unset, an unknown value such as `staging` or `testing`, or a mix of `dev` and `production`.
 */
export function isProductionEnvironment(env: EnvironmentSource = defaultEnvironment()): boolean {
  let nonProduction = false;
  for (const name of ENVIRONMENT_VARIABLES) {
    const raw = env[name];
    if (typeof raw !== 'string') continue;
    const value = normalise(raw);
    if (value === '') continue;
    // Bilinmeyen ya da üretim değeri her zaman kazanır: gevşek kipe yalnızca açık ve çelişkisiz istekle geçilir.
    if (!NON_PRODUCTION_VALUES.has(value)) return true;
    nonProduction = true;
  }
  return !nonProduction;
}
