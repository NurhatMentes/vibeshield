from .adapters.middleware import VibeShieldASGIMiddleware, VibeShieldWSGIMiddleware, protect_flask_app, global_cache, RAW_BODY_KEY
from .core.sanitization.sanitizer import (
    sanitize,
    sanitize_string,
    sanitize_url,
    escape_html,
    strip_html_tags,
    VibeShieldSanitizationError,
    DEFAULT_SKIP_FIELDS,
)
from .core.cache.cache import VibeShieldCache, CachedResponse
from .core.errors.errors import handle_exception
from .core.network.fetch import vibe_fetch, VibeShieldFetchError
from .core.ai.budget import BudgetTracker, create_budget_tracker, global_budget_tracker, VibeShieldBudgetError
from .core.errors.stack_sanitizer import sanitize_traceback
from .core.auth.jwt_validator import validate_jwt_secret
from .core.auth.jwt_security import enforce_jwt_security, VibeShieldJwtSecurityError
from .core.network.cors_validator import validate_cors_config
from .core.network.cors_security import enforce_cors_policy, resolve_cors_headers, VibeShieldCorsError
from .core.scanners.rce_detector import detect_rce_patterns
from .core.scanners.rules import STATIC_DETECTOR_RULES
from .core.network.ssrf_protector import validate_url
from .core.network.ssrf_security import enforce_safe_url, resolve_and_validate_url, VibeShieldSSRFError
from .core.exec.command_sanitizer import (
    sanitize_shell_input,
    validate_safe_command,
    DEFAULT_COMMAND_POLICIES,
    VibeShieldCommandInjectionError,
    VibeShieldCommandPolicyError,
)
from .core.exec.safe_exec import safe_exec, VibeShieldExecLimitError, VibeShieldExecStartError
from .core.exec.deserialization_protector import safe_json_parse, detect_unsafe_deserialization, VibeShieldDeserializationError
from .core.exec.safe_parser import enforce_safe_json
from .core.validation.schema_validator import validate_schema, assert_valid_schema, VibeShieldSchemaError
from .core.validation.request_validation import validate_query_pairs, is_json_content_type
from .core.validation.formats import is_email, is_uuid, is_url, is_ipv4, is_ipv6, is_date, is_phone
from .adapters.request_validator import validate_request
from .core.auth.authorization_protector import (
    validate_resource_ownership,
    check_permission,
    detect_missing_auth_middleware,
    VibeShieldAuthorizationError,
    create_permission_matrix,
)
from .adapters.authorization import (
    require_auth,
    require_role,
    require_permission,
    require_ownership,
)
from .core.auth.password_protector import (
    validate_password,
    calculate_shannon_entropy,
    generate_password_policy_report,
    COMMON_PASSWORDS,
)
from .adapters.password_validator import validate_password_policy
from .core.ai.prompt_shield import (
    detect_prompt_injection,
    sanitize_for_llm,
    detect_prompt_leak,
    detect_jailbreak,
    generate_canary_token,
    append_canary,
    PromptShield,
)
from .adapters.prompt_shield_middleware import prompt_shield as prompt_shield_middleware
from .core.crypto.crypto import (
    VibeShieldCryptoError,
    decrypt_aes,
    encrypt_aes,
    generate_hmac,
    hash_password,
    hash_password_async,
    needs_rehash,
    process_crypto_fields,
    verify_hmac,
    verify_password,
    verify_password_async,
)

__all__ = [
    "VibeShieldASGIMiddleware",
    "VibeShieldWSGIMiddleware",
    "protect_flask_app",
    "RAW_BODY_KEY",
    "global_cache",
    "sanitize",
    "sanitize_string",
    "sanitize_url",
    "escape_html",
    "strip_html_tags",
    "VibeShieldSanitizationError",
    "DEFAULT_SKIP_FIELDS",
    "VibeShieldCache",
    "CachedResponse",
    "handle_exception",
    "vibe_fetch",
    "VibeShieldFetchError",
    "BudgetTracker",
    "create_budget_tracker",
    "global_budget_tracker",
    "VibeShieldBudgetError",
    "sanitize_traceback",
    "validate_jwt_secret",
    "enforce_jwt_security",
    "VibeShieldJwtSecurityError",
    "validate_cors_config",
    "enforce_cors_policy",
    "resolve_cors_headers",
    "VibeShieldCorsError",
    "detect_rce_patterns",
    "STATIC_DETECTOR_RULES",
    "validate_url",
    "enforce_safe_url",
    "resolve_and_validate_url",
    "VibeShieldSSRFError",
    "sanitize_shell_input",
    "validate_safe_command",
    "safe_exec",
    "VibeShieldCommandInjectionError",
    "VibeShieldCommandPolicyError",
    "VibeShieldExecLimitError",
    "VibeShieldExecStartError",
    "DEFAULT_COMMAND_POLICIES",
    "safe_json_parse",
    "detect_unsafe_deserialization",
    "enforce_safe_json",
    "VibeShieldDeserializationError",
    "validate_schema",
    "assert_valid_schema",
    "VibeShieldSchemaError",
    "validate_query_pairs",
    "is_json_content_type",
    "is_email",
    "is_uuid",
    "is_url",
    "is_ipv4",
    "is_ipv6",
    "is_date",
    "is_phone",
    "validate_request",
    "validate_resource_ownership",
    "check_permission",
    "detect_missing_auth_middleware",
    "VibeShieldAuthorizationError",
    "create_permission_matrix",
    "require_auth",
    "require_role",
    "require_permission",
    "require_ownership",
    "validate_password",
    "calculate_shannon_entropy",
    "generate_password_policy_report",
    "COMMON_PASSWORDS",
    "validate_password_policy",
    "detect_prompt_injection",
    "sanitize_for_llm",
    "detect_prompt_leak",
    "detect_jailbreak",
    "generate_canary_token",
    "append_canary",
    "PromptShield",
    "prompt_shield_middleware",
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
]
