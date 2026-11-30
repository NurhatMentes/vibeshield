import { checkJsonInput, safeJsonParse, VibeShieldDeserializationError, type SafeJsonOptions } from './deserialization-protector.js';

/**
 * Parses the text of an HTTP request body with the safe JSON limits.
 *
 * @param bodyText - The raw text of the request body. Only strings are accepted.
 * @param options - Maximum nesting depth, or `{ maxDepth, maxBytes }`.
 * @returns The parsed JSON object; `{}` when the body is empty or whitespace.
 * @throws VibeShieldDeserializationError If the body is not a string, breaks a limit, is malformed,
 *   or is JSON that is not an object (`null`, an array, a number, a string).
 */
export function enforceSafeJson(bodyText: string, options?: number | SafeJsonOptions | null): Record<string, unknown> {
  const parseOptions: SafeJsonOptions | null | undefined = typeof options === 'object' || options === undefined ? options : { maxDepth: options };
  // Seçenekler, tür ve boyut boş gövdede de denetlenir: hatalı yapılandırma ilk istekte görünsün.
  checkJsonInput(bodyText, parseOptions);
  // Yalnızca JSON boşlukları "boş gövde" sayılır (trim() dile göre farklı karakterler siler).
  if (/^[ \t\n\r]*$/.test(bodyText)) {
    return {};
  }
  const parsed = safeJsonParse<unknown>(bodyText, parseOptions);
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new VibeShieldDeserializationError('JSON body must be an object.');
  }
  return parsed as Record<string, unknown>;
}
