"""Pins the package-root public API: every name exported before the monorepo restructure stays exported."""

import vibeshield

EXPECTED_PUBLIC_NAMES = [
    "COMMON_PASSWORDS",
    "CachedResponse",
    "DEFAULT_COMMAND_POLICIES",
    "DEFAULT_SKIP_FIELDS",
    "PromptShield",
    "RAW_BODY_KEY",
    "VibeShieldASGIMiddleware",
    "BudgetTracker",
    "VibeShieldAuthorizationError",
    "VibeShieldBudgetError",
    "VibeShieldCache",
    "VibeShieldCommandInjectionError",
    "VibeShieldCommandPolicyError",
    "VibeShieldCorsError",
    "VibeShieldDeserializationError",
    "VibeShieldJwtSecurityError",
    "VibeShieldExecLimitError",
    "VibeShieldExecStartError",
    "VibeShieldFetchError",
    "VibeShieldSSRFError",
    "VibeShieldSanitizationError",
    "VibeShieldSchemaError",
    "VibeShieldWSGIMiddleware",
    "append_canary",
    "assert_valid_schema",
    "calculate_shannon_entropy",
    "check_permission",
    "create_budget_tracker",
    "create_permission_matrix",
    "detect_jailbreak",
    "detect_missing_auth_middleware",
    "detect_prompt_injection",
    "detect_prompt_leak",
    "detect_rce_patterns",
    "STATIC_DETECTOR_RULES",
    "detect_unsafe_deserialization",
    "enforce_cors_policy",
    "enforce_jwt_security",
    "enforce_safe_json",
    "enforce_safe_url",
    "escape_html",
    "generate_canary_token",
    "generate_password_policy_report",
    "global_budget_tracker",
    "global_cache",
    "handle_exception",
    "is_json_content_type",
    "prompt_shield_middleware",
    "protect_flask_app",
    "require_auth",
    "require_ownership",
    "require_permission",
    "require_role",
    "resolve_cors_headers",
    "safe_exec",
    "safe_json_parse",
    "sanitize",
    "sanitize_for_llm",
    "sanitize_shell_input",
    "sanitize_string",
    "sanitize_url",
    "sanitize_traceback",
    "strip_html_tags",
    "validate_cors_config",
    "validate_jwt_secret",
    "validate_password",
    "validate_password_policy",
    "validate_query_pairs",
    "validate_request",
    "validate_resource_ownership",
    "validate_safe_command",
    "validate_schema",
    "resolve_and_validate_url",
    "validate_url",
    "vibe_fetch",
    # crypto helpers (I-01 / R26)
    "VibeShieldCryptoError",
    "encrypt_aes",
    "decrypt_aes",
    "generate_hmac",
    "verify_hmac",
    "hash_password",
    "hash_password_async",
    "verify_password",
    "verify_password_async",
    "needs_rehash",
    "process_crypto_fields",
    # format checkers, exported like their TypeScript counterparts (isEmail, ...)
    "is_email",
    "is_uuid",
    "is_url",
    "is_ipv4",
    "is_ipv6",
    "is_date",
    "is_phone",
]


def test_all_names_are_unchanged():
    assert sorted(vibeshield.__all__) == sorted(EXPECTED_PUBLIC_NAMES)


def test_every_exported_name_resolves():
    missing = [name for name in EXPECTED_PUBLIC_NAMES if not hasattr(vibeshield, name)]
    assert missing == []


def test_crypto_helpers_are_importable_from_their_domain_package():
    from vibeshield.core.crypto import (  # noqa: F401
        decrypt_aes,
        encrypt_aes,
        generate_hmac,
        hash_password,
        process_crypto_fields,
        verify_hmac,
        verify_password,
    )

    for function in (decrypt_aes, encrypt_aes, generate_hmac, hash_password, process_crypto_fields, verify_hmac, verify_password):
        assert callable(function)
        assert getattr(vibeshield, function.__name__) is function


def test_crypto_helpers_are_exported_from_the_package_root():
    """I-01 / R26: the documented helpers are reachable as `from vibeshield import ...`."""
    from vibeshield.core.crypto import crypto

    for name in (
        "VibeShieldCryptoError", "encrypt_aes", "decrypt_aes", "generate_hmac", "verify_hmac", "hash_password",
        "hash_password_async", "verify_password", "verify_password_async", "needs_rehash", "process_crypto_fields",
    ):
        assert getattr(vibeshield, name) is getattr(crypto, name)

    secret = "0123456789abcdef0123456789abcdef"
    assert vibeshield.decrypt_aes(vibeshield.encrypt_aes("123", secret, context="ssn"), secret, context="ssn") == "123"
    assert vibeshield.verify_hmac("data", vibeshield.generate_hmac("data", secret), secret) is True
