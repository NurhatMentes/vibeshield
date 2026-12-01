/**
 * JSON encoding for values that JSON cannot carry, used by `test-vectors/cors.json`:
 *
 *   { "$regex": "^https://a\\.example$", "flags": "i" }   a regular expression
 *   { "$special": "NaN" | "Infinity" | "function" }        a non-JSON value
 *
 * The Python suite has the same decoder (`tests/vector_codec.py`).
 */

export function decodeVectorValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(decodeVectorValue);
  if (typeof value !== 'object' || value === null) return value;
  const record = value as Record<string, unknown>;
  if (typeof record.$regex === 'string') return new RegExp(record.$regex, typeof record.flags === 'string' ? record.flags : '');
  if (record.$special === 'NaN') return Number.NaN;
  if (record.$special === 'Infinity') return Number.POSITIVE_INFINITY;
  if (record.$special === 'function') return () => true;
  return Object.fromEntries(Object.entries(record).map(([key, entry]) => [key, decodeVectorValue(entry)]));
}
