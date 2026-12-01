import { describe, expect, it } from 'vitest';
import * as api from '../src/index.js';

// Pins the package-root public API: every runtime name exported before the monorepo restructure stays exported.
const EXPECTED_EXPORTS = [
  'COMMON_PASSWORDS',
  'DEFAULT_COMMAND_POLICIES',
  'DEFAULT_SKIP_FIELDS',
  'PromptShield',
  'BudgetTracker',
  'VibeShieldAuthorizationError',
  'VibeShieldBudgetError',
  'VibeShieldCache',
  'VibeShieldCommandInjectionError',
  'VibeShieldCommandPolicyError',
  'VibeShieldCorsError',
  'VibeShieldDeserializationError',
  'VibeShieldJwtSecurityError',
  'VibeShieldExecLimitError',
  'VibeShieldExecStartError',
  'VibeShieldFetchError',
  'VibeShieldSSRFError',
  'VibeShieldSanitizationError',
  'VibeShieldSchemaError',
  'assertValidSchema',
  'calculateShannonEntropy',
  'checkPermission',
  'createBudgetTracker',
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
  'globalBudgetTracker',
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
  'resolveCorsHeaders',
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
  'resolveAndValidateUrl',
  'validateUrl',
  'vibeFetch',
  'vibeShield',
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
