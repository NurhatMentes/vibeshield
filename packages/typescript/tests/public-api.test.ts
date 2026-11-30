import { describe, expect, it } from 'vitest';
import * as api from '../src/index.js';

// Pins the package-root public API: every runtime name exported before the monorepo restructure stays exported.
const EXPECTED_EXPORTS = [
  'COMMON_PASSWORDS',
  'DEFAULT_COMMAND_POLICIES',
  'DEFAULT_SKIP_FIELDS',
  'PromptShield',
  'VibeShieldAuthorizationError',
  'VibeShieldCache',
  'VibeShieldCommandInjectionError',
  'VibeShieldCommandPolicyError',
  'VibeShieldDeserializationError',
  'VibeShieldExecLimitError',
  'VibeShieldExecStartError',
  'VibeShieldSSRFError',
  'VibeShieldSanitizationError',
  'VibeShieldSchemaError',
  'assertValidSchema',
  'calculateShannonEntropy',
  'checkPermission',
  'createPermissionMatrix',
  'detectJailbreak',
  'detectMissingAuthMiddleware',
  'detectPromptInjection',
  'detectPromptLeak',
  'detectRcePatterns',
  'detectUnsafeDeserialization',
  'enforceCorsPolicy',
  'enforceJwtSecurity',
  'enforceSafeJson',
  'enforceSafeUrl',
  'escapeHtml',
  'generateCanaryToken',
  'generatePasswordPolicyReport',
  'globalCache',
  'handleError',
  'isDate',
  'isEmail',
  'isIpv4',
  'isIpv6',
  'isJsonContentType',
  'isPhone',
  'isUrl',
  'isUuid',
  'promptShieldMiddleware',
  'requireAuth',
  'requireOwnership',
  'requirePermission',
  'requireRole',
  'safeExec',
  'safeJsonParse',
  'sanitize',
  'sanitizeForLLM',
  'sanitizeShellInput',
  'sanitizeStackTrace',
  'sanitizeString',
  'sanitizeUrl',
  'stripHtmlTags',
  'validateCorsConfig',
  'validateJwtSecret',
  'validatePassword',
  'validatePasswordMiddleware',
  'validateQueryPairs',
  'validateRequest',
  'validateResourceOwnership',
  'validateSafeCommand',
  'validateSchema',
  'validateUrl',
  'vibeFetch',
  'vibeShield',
  // crypto helpers (I-01 / R26)
  'VibeShieldCryptoError',
  'encryptAES',
  'decryptAES',
  'generateHMAC',
  'verifyHMAC',
  'hashPassword',
  'hashPasswordAsync',
  'verifyPassword',
  'verifyPasswordAsync',
  'needsRehash',
  'processCryptoFields',
];

describe('public API', () => {
  it('exports exactly the documented runtime names', () => {
    expect(Object.keys(api).sort()).toEqual([...EXPECTED_EXPORTS].sort());
  });

  it('does not export an undefined binding', () => {
    for (const name of EXPECTED_EXPORTS) {
      expect((api as Record<string, unknown>)[name], name).toBeDefined();
    }
  });
});
