/**
 * Shared formatting for VibeShield log lines. Every function here is total: it never throws,
 * whatever it is given, and prints the same text as the Python package.
 *
 * @module log-format
 */

/**
 * Characters that must not reach a log line verbatim: C0/C1 controls and DEL (line breaks,
 * terminal escapes), Unicode line/paragraph separators, bidirectional and other invisible
 * format controls, and the backslash itself (so an attacker-typed `\n` cannot be mistaken for
 * an escaped real line break).
 */
const UNSAFE_LOG_CHARACTERS = new RegExp(
  '[\\u0000-\\u001f\\u007f-\\u009f\\u200e\\u200f\\u2028-\\u202e\\u2066-\\u2069\\ufeff\\\\]',
  'g',
);
const NAMED_ESCAPES: Readonly<Record<string, string>> = { '\n': '\\n', '\r': '\\r', '\t': '\\t', '\\': '\\\\' };

/** Largest duration that is printed (about 31 years); beyond it the value is not a duration. */
const MAX_DURATION_MS = 1e12;

/**
 * Escapes line breaks, control and invisible characters so one log call is always one log line.
 * İstek yolu ya da hata iletisi içindeki bir satır sonu sahte log kaydı üretememelidir.
 */
export function toSingleLine(text: string): string {
  return text.replace(UNSAFE_LOG_CHARACTERS, (character) => {
    const named = NAMED_ESCAPES[character];
    if (named !== undefined) return named;
    const code = character.charCodeAt(0);
    return code > 0xff ? `\\u${code.toString(16).padStart(4, '0')}` : `\\x${code.toString(16).padStart(2, '0')}`;
  });
}

/** A request method or path for a log line: a string is escaped, anything else is printed as `?`. */
export function formatLogText(value: unknown): string {
  return typeof value === 'string' ? toSingleLine(value) : '?';
}

/**
 * An integer (HTTP status) for a log line: a whole number within the safe-integer range is
 * printed in decimal, anything else (fraction, `NaN`, string, object) as `?`.
 */
export function formatLogInteger(value: unknown): string {
  if (typeof value === 'number') return Number.isSafeInteger(value) ? String(value) : '?';
  if (typeof value === 'bigint') {
    return value >= BigInt(Number.MIN_SAFE_INTEGER) && value <= BigInt(Number.MAX_SAFE_INTEGER) ? value.toString() : '?';
  }
  return '?';
}

/**
 * Formats a duration in milliseconds with exactly three decimals (microsecond resolution).
 * A value that is not a finite number between 0 and 1e12 is printed as `?`.
 * `toFixed` ile Python'un `:.3f` biçimi yarım değerlerde farklı yuvarlar; tam sayı aritmetiği
 * iki dilde aynı metni verir.
 */
export function formatMilliseconds(durationMs: unknown): string {
  if (typeof durationMs !== 'number' || !Number.isFinite(durationMs) || durationMs < 0 || durationMs > MAX_DURATION_MS) return '?';
  const microseconds = Math.floor(durationMs * 1000 + 0.5);
  const whole = Math.floor(microseconds / 1000);
  return `${whole}.${String(microseconds - whole * 1000).padStart(3, '0')}`;
}
