import { ValidationSchema } from '../../types/index.js';
import { validateSchema } from './schema-validator.js';

export interface ValidationResult {
  isValid: boolean;
  errors: Record<string, string> | null;
}

/**
 * @deprecated Use `validateSchema`. Kept as a thin compatibility wrapper over the one
 * validation engine; it only reshapes the result (`_root` stands for the payload itself).
 */
export function validatePayload(payload: unknown, schema: ValidationSchema): ValidationResult {
  const result = validateSchema(payload, schema);
  if (result.valid) return { isValid: true, errors: null };

  const errors: Record<string, string> = Object.create(null);
  for (const { field, message } of result.errors) {
    const key = field || '_root';
    if (!(key in errors)) errors[key] = message;
  }
  return { isValid: false, errors };
}
