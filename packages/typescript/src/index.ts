export { vibeShield } from './adapters/next/wrapper.js';
export { sanitize, sanitizeString, sanitizeUrl, escapeHtml, stripHtmlTags, VibeShieldSanitizationError, DEFAULT_SKIP_FIELDS } from './core/sanitization/sanitizer.js';
export { VibeShieldCache, globalCache } from './core/cache/cache.js';
export { handleError } from './core/errors/errorHandler.js';
export { vibeFetch, VibeShieldFetchError } from './core/network/fetch.js';
export { BudgetTracker, createBudgetTracker, globalBudgetTracker, VibeShieldBudgetError } from './core/ai/budget.js';
export { sanitizeStackTrace } from './core/errors/stack-sanitizer.js';
export { validateJwtSecret } from './core/auth/jwt-validator.js';
export { enforceJwtSecurity, VibeShieldJwtSecurityError } from './core/auth/jwt-security.js';
export type { JwtValidationResult } from './core/auth/jwt-validator.js';
export type { JwtSecurityOptions, JwtSecurityCheckResult } from './core/auth/jwt-security.js';
export { validateCorsConfig } from './core/network/cors-validator.js';
export type { CorsConfig, CorsValidationResult, CorsValidationOptions } from './core/network/cors-validator.js';
export { enforceCorsPolicy, resolveCorsHeaders, VibeShieldCorsError } from './core/network/cors-security.js';
export type { CorsSecurityCheckResult, ResolveCorsOptions } from './core/network/cors-security.js';
export { detectRcePatterns } from './core/scanners/rce-detector.js';
export { detectUnsafeDeserialization } from './core/scanners/deserialization-detector.js';
export { detectMissingAuthMiddleware } from './core/scanners/missing-auth-detector.js';
export { STATIC_DETECTOR_RULES } from './core/scanners/rules.js';
export type { DetectionResult, Finding, FindingSeverity, ScanLanguage, StaticDetectorRule, StaticScanOptions } from './core/scanners/types.js';
export { validateUrl } from './core/network/ssrf-protector.js';
export { enforceSafeUrl, resolveAndValidateUrl, VibeShieldSSRFError } from './core/network/ssrf-security.js';
export {
  sanitizeShellInput,
  validateSafeCommand,
  DEFAULT_COMMAND_POLICIES,
  VibeShieldCommandInjectionError,
  VibeShieldCommandPolicyError
} from './core/exec/command-sanitizer.js';
export type { ArgumentKind, CommandPolicy, CommandPolicyMap, DefaultFlag, FlagWithValue, PatternSpec } from './core/exec/command-sanitizer.js';
export { safeExec, VibeShieldExecLimitError, VibeShieldExecStartError } from './core/exec/safe-exec.js';
export type { ExecResult, ExecStartErrorCode, SafeExecOptions } from './core/exec/safe-exec.js';
export * from './types/index.js';
export { safeJsonParse, VibeShieldDeserializationError } from './core/exec/deserialization-protector.js';
export type { SafeJsonOptions } from './core/exec/deserialization-protector.js';
export { enforceSafeJson } from './core/exec/safe-parser.js';
export { validateSchema, assertValidSchema, VibeShieldSchemaError } from './core/validation/schema-validator.js';
export { validateRequest } from './adapters/http/request-validator.js';
export { validateQueryPairs, isJsonContentType } from './core/validation/request-validation.js';
export { isEmail, isUuid, isUrl, isIpv4, isIpv6, isDate, isPhone } from './core/validation/formats.js';
export type { ValidationError, ValidationResult, SchemaDefinition, FieldSchema, FieldType, ValidateSchemaOptions } from './core/validation/schema-validator.js';
export type { SourceSchemas, ValidatedSources, RequestValidationError, RequestSource } from './core/validation/request-validation.js';
export type { FormatName } from './core/validation/formats.js';

export { 
  VibeShieldAuthorizationError, 
  checkPermission, 
  validateResourceOwnership, 
  createPermissionMatrix
} from './core/auth/authorization-protector.js';
export { requireAuth, requireRole, requirePermission, requireOwnership } from './adapters/http/authorization.js';
export type { UserContext } from './core/auth/authorization-protector.js';
export type { AuthOptions } from './adapters/http/authorization.js';

export { validatePassword, calculateShannonEntropy, generatePasswordPolicyReport, COMMON_PASSWORDS } from './core/auth/password-protector.js';
export { validatePasswordMiddleware } from './adapters/http/password-validator.js';
export type { PasswordContext, PasswordValidationResult, PasswordPolicyOptions, PasswordStrength } from './core/auth/password-protector.js';
export type { PasswordMiddlewareOptions } from './adapters/http/password-validator.js';

export { detectPromptInjection, sanitizeForLLM, detectPromptLeak, detectJailbreak, generateCanaryToken, appendCanary, PromptShield } from './core/ai/prompt-shield.js';
export type {
  PromptShieldResult, PromptShieldOptions, CanaryToken, PromptThreat, PromptRiskLevel, PromptCategory,
  CustomPattern, CustomPatterns, PatternItem, PayloadScanOptions, SanitizeForLLMResult,
} from './core/ai/prompt-shield.js';
export { promptShieldMiddleware } from './adapters/http/prompt-shield-middleware.js';
export type { PromptShieldMiddlewareOptions } from './adapters/http/prompt-shield-middleware.js';


export {
  encryptAES,
  decryptAES,
  generateHMAC,
  verifyHMAC,
  hashPassword,
  hashPasswordAsync,
  verifyPassword,
  verifyPasswordAsync,
  needsRehash,
  processCryptoFields,
  VibeShieldCryptoError,
} from './core/crypto/crypto.js';
export type { BytesInput, CryptoErrorCode, DecryptOptions, EncryptOptions, FieldCryptoOptions, HashPasswordOptions } from './core/crypto/crypto.js';
