/**
 * Shared formatting for VibeShield log lines.
 *
 * @module log-format
 */

const LINE_BREAKING_CHARACTERS = /[\u0000-\u001f\u007f\u0085\u2028\u2029]/g;
const NAMED_ESCAPES: Readonly<Record<string, string>> = { '\n': '\\n', '\r': '\\r', '\t': '\\t' };

/**
 * Escapes line breaks and control characters so one log call is always one log line.
 * İstek yolu ya da hata iletisi içindeki bir satır sonu sahte log kaydı üretememelidir.
 */
export function toSingleLine(text: string): string {
  return text.replace(LINE_BREAKING_CHARACTERS, (character) => {
    const named = NAMED_ESCAPES[character];
    if (named !== undefined) return named;
    const code = character.charCodeAt(0);
    return code > 0xff ? `\\u${code.toString(16).padStart(4, '0')}` : `\\x${code.toString(16).padStart(2, '0')}`;
  });
}

/**
 * Formats a duration in milliseconds with exactly three decimals (microsecond resolution).
 * `toFixed` ile Python'un `:.3f` biçimi yarım değerlerde farklı yuvarlar; tam sayı aritmetiği
 * iki dilde aynı metni verir.
 */
export function formatMilliseconds(durationMs: number): string {
  if (!Number.isFinite(durationMs) || durationMs < 0) return '0.000';
  const microseconds = Math.floor(durationMs * 1000 + 0.5);
  const whole = Math.floor(microseconds / 1000);
  return `${whole}.${String(microseconds - whole * 1000).padStart(3, '0')}`;
}
