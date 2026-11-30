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
const PRODUCTION_VALUES: ReadonlySet<string> = new Set(['production', 'prod']);

type EnvironmentSource = Record<string, string | undefined>;

function defaultEnvironment(): EnvironmentSource {
  return typeof process !== 'undefined' && process.env ? process.env : {};
}

/**
 * Returns `false` only when NODE_ENV / ENV / PYTHON_ENV / VIBESHIELD_ENV is one of
 * `development`, `dev`, `test`, `local` (case-insensitive, surrounding whitespace ignored)
 * and none of them says `production` / `prod`. Everything else is production.
 */
export function isProductionEnvironment(env: EnvironmentSource = defaultEnvironment()): boolean {
  let nonProduction = false;
  for (const name of ENVIRONMENT_VARIABLES) {
    const raw = env[name];
    if (typeof raw !== 'string') continue;
    const value = raw.trim().toLowerCase();
    // Çelişki durumunda üretim kazanır: NODE_ENV=production + ENV=dev gevşek moda düşmemeli.
    if (PRODUCTION_VALUES.has(value)) return true;
    if (NON_PRODUCTION_VALUES.has(value)) nonProduction = true;
  }
  return !nonProduction;
}
