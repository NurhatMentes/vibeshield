"""Review findings F1-F5, F15-F18, F23, F24 for the CORS validator and resolver."""

import re
import time
from collections.abc import Mapping

import pytest

from vibeshield.core.network.cors_security import VibeShieldCorsError, enforce_cors_policy, resolve_cors_headers
from vibeshield.core.network.cors_validator import validate_cors_config

PATTERN_MESSAGE = (
    "Regular-expression origins cannot be verified. List exact origins or use a subdomain wildcard such as https://*.example.com."
)
VARY_ONLY = {"Vary": "Origin"}


class TestPatternOriginsAreRefusedAndNeverEvaluated:
    PATTERNS = [
        (r"^https://[a-z0-9-]+\.?example\.com$", 0, "https://evilexample.com"),
        (r"^https://.+\.org$", 0, "https://attacker.org"),
        (r"^https://[a-z0-9-]+\.github\.io$", 0, "https://attacker.github.io"),
        (r"^https://([a-z0-9-]+\.?)+example\.com$", 0, "https://" + "a" * 40 + ".evil.com"),
        (r"^https://(a+)+\.example\.com$", 0, "https://" + "a" * 40 + ".evil.com"),
        (r"^http://localhost:\d+$", 0, "http://localhost:3000"),
        (r"^https://app\.example\.com$", 0, "https://app.example.com"),
        (r"^ https:// app \. example \. com $  # exact origin", re.VERBOSE, "https://app.example.com"),
        (r"^.*$", re.DOTALL, "https://anything.example"),
    ]

    @pytest.mark.parametrize("source,flags,origin", PATTERNS, ids=[source for source, _, _ in PATTERNS])
    def test_pattern_is_an_error_in_every_environment_and_reflects_nothing(self, source, flags, origin):
        pattern = re.compile(source, flags)
        for production in (True, False):
            for config in (
                {"allowed_origins": [pattern], "allow_credentials": True},
                {"origin": pattern},
                {"allowed_origins": ["https://app.example.com", pattern]},
            ):
                result = validate_cors_config(config, production=production)
                assert result["valid"] is False
                assert PATTERN_MESSAGE in "\n".join(result["errors"])
                started = time.perf_counter()
                assert resolve_cors_headers(origin, config, production=production) is None
                assert time.perf_counter() - started < 0.2

    def test_bytes_patterns_are_refused_too(self):
        result = validate_cors_config({"allowed_origins": [re.compile(rb"^https://app\.example\.com$")]}, production=True)
        assert result["errors"] == [f"allowed_origins[0]: {PATTERN_MESSAGE}"]

    def test_no_method_of_a_pattern_is_called(self, monkeypatch):
        calls = []

        class Recorder:
            """Stands in for the module-level `re` functions a careless implementation would use."""

            def __getattr__(self, name):
                def record(*args, **kwargs):
                    calls.append(name)
                    raise AssertionError("a caller-supplied pattern was evaluated")

                return record

        pattern = re.compile(r"^https://([a-z0-9-]+\.?)+example\.com$")
        from vibeshield.core.network import cors_security, cors_validator

        real_re = cors_validator.re

        class GuardedRe:
            Pattern = real_re.Pattern

            def __getattr__(self, name):
                return getattr(Recorder(), name)

        # Derleme zamanı desenleri modül yüklenirken oluşturuldu; istek anında `re` hiç kullanılmamalı.
        monkeypatch.setattr(cors_validator, "re", GuardedRe())
        config = {"allowed_origins": ["https://x.example.com"], "allow_origin_regex": pattern}
        assert resolve_cors_headers("https://" + "a" * 60 + ".evil.com", {"allowed_origins": [pattern]}, production=True) is None
        assert validate_cors_config(config, production=True)["errors"] == [f"allow_origin_regex: {PATTERN_MESSAGE}"]
        assert calls == []
        assert cors_security is not None

    @pytest.mark.parametrize("key", ["allow_origin_regex", "allowOriginRegex", "originRegex", "ALLOW_ORIGIN_REGEX"])
    def test_pattern_given_through_a_key_of_another_cors_layer(self, key):
        config = {"allowed_origins": ["https://app.example.com"], key: r"^https://.*\.example\.com$"}
        assert validate_cors_config(config, production=True)["errors"] == [f"{key}: {PATTERN_MESSAGE}"]
        assert resolve_cors_headers("https://app.example.com", config, production=False) is None
        with pytest.raises(VibeShieldCorsError):
            enforce_cors_policy(config, production=True)


class _Unreadable(Mapping):
    """A Mapping whose access raises at a chosen point."""

    def __init__(self, fail_on):
        self._fail_on = fail_on
        self._data = {"allowed_origins": ["https://a.com"]}

    def __getitem__(self, key):
        if self._fail_on == "getitem":
            raise RuntimeError("boom")
        return self._data[key]

    def __iter__(self):
        if self._fail_on == "iter":
            raise RuntimeError("boom")
        return iter(self._data)

    def __len__(self):
        return len(self._data)


class _ExplodingList(list):
    def __iter__(self):
        raise RuntimeError("boom")

    def __len__(self):
        raise RuntimeError("boom")


class TestUnreadableConfiguration:
    @pytest.mark.parametrize("config", [
        _Unreadable("getitem"),
        _Unreadable("iter"),
        {"allowed_origins": _ExplodingList(["https://a.com"])},
    ], ids=["getitem", "iter", "list"])
    def test_f15_one_validation_error_instead_of_an_exception(self, config):
        for production in (True, False):
            assert validate_cors_config(config, production=production) == {
                "valid": False,
                "errors": ["CORS configuration could not be read."],
                "warnings": [],
            }
            assert resolve_cors_headers("https://a.com", config, production=production) is None
        with pytest.raises(VibeShieldCorsError):
            enforce_cors_policy(config, production=True)
        assert enforce_cors_policy(config, production=False)["allowed"] is False


class TestKeysOfOtherCorsLayers:
    def test_unrelated_keys_that_merely_contain_age_stay_warnings(self):
        base = {"allowed_origins": ["https://app.example.com"]}
        for key in ["pageSize", "message", "language", "storage", "imageUrl"]:
            result = validate_cors_config({**base, key: 1}, production=True)
            assert result["valid"] is True, key
            assert result["warnings"], key
        assert validate_cors_config({**base, "maxAgeSeconds": 600}, production=True)["valid"] is False

    @pytest.mark.parametrize("config", [
        {"allowOrigins": ["*"], "allowCredentials": True},
        {"AllowedOrigins": ["*"], "Credentials": True},
        {"allow-origins": ["*"], "ALLOW_CREDENTIALS": True},
        {"Origin": "*", "supports_credentials": True},
        {"CORS_ALLOWED_ORIGINS": ["*"], "CORS_ALLOW_CREDENTIALS": True},
    ])
    def test_f16_spellings_that_mean_the_same_are_aliases(self, config):
        result = validate_cors_config(config, production=True)
        assert result["valid"] is False
        assert "every origin while credentials are enabled" in result["errors"][0]

    def test_f16_unknown_key_that_looks_like_a_cors_setting_is_an_error(self):
        config = {"allowed_origins": ["https://a.example.com"], "allow_all_origins": True, "logLevel": "debug"}
        assert validate_cors_config(config, production=True) == {
            "valid": False,
            "errors": [
                'Option "allow_all_origins" looks like a CORS setting but is not understood; it cannot be validated. Use the documented option names.'
            ],
            "warnings": ['Unknown CORS option "logLevel" is ignored; check the spelling.'],
        }
        for key in ["originWhitelist", "allowedOriginz", "withCredentials", "methodOverride", "customHeaders", "preflightMaxAge"]:
            assert validate_cors_config({"allowed_origins": ["https://a.example.com"], key: 1}, production=True)["valid"] is False, key

    def test_a_key_is_never_echoed_unless_it_is_a_plain_identifier(self):
        result = validate_cors_config({"origin\n[VibeShield] forged": "*"}, production=True)
        assert "forged" not in "\n".join(result["errors"])


class TestVaryForRefusedOrigins:
    CONFIG = {"allowed_origins": ["https://app.example.com"], "allow_credentials": True, "allowed_methods": ["GET"]}

    @pytest.mark.parametrize("origin", ["https://evil.example", None, "", "null", "not an origin", 42])
    def test_f17_only_vary_when_the_policy_depends_on_the_origin(self, origin):
        assert resolve_cors_headers(origin, self.CONFIG, production=True) == VARY_ONLY
        assert resolve_cors_headers(origin, self.CONFIG, production=True, preflight=True) == VARY_ONLY

    def test_f17_none_when_nothing_depends_on_the_origin(self):
        assert resolve_cors_headers("https://app.example.com", {"allowed_origins": []}, production=True) is None
        assert resolve_cors_headers("https://app.example.com", {}, production=True) is None
        assert resolve_cors_headers(None, {"allowed_origins": ["*"]}, production=False) is None
        invalid = {"allowed_origins": ["*"], "allow_credentials": True}
        assert resolve_cors_headers("https://app.example.com", invalid, production=False) is None


class TestCompiledPolicyCache:
    def test_f18_repeated_calls_do_not_validate_again(self):
        config = {"allowed_origins": [f"https://h{index}.example.com" for index in range(1000)]}
        resolve_cors_headers("https://h5.example.com", config, production=True)
        started = time.perf_counter()
        for _ in range(2000):
            assert resolve_cors_headers("https://h999.example.com", config, production=True) is not None
        # 2000 uncached validations of 1000 origins take several seconds.
        assert time.perf_counter() - started < 2.0

    def test_f18_a_changed_configuration_is_never_answered_from_the_old_policy(self):
        config = {"allowed_origins": ["https://old.example.com"]}
        assert "Access-Control-Allow-Origin" in resolve_cors_headers("https://old.example.com", config, production=True)

        config["allowed_origins"][0] = "https://new.example.com"  # element replaced in place
        assert resolve_cors_headers("https://old.example.com", config, production=True) == VARY_ONLY
        assert "Access-Control-Allow-Origin" in resolve_cors_headers("https://new.example.com", config, production=True)

        config["allowed_origins"].append("*")  # list grown: now invalid in production
        assert resolve_cors_headers("https://new.example.com", config, production=True) is None

        config["allowed_origins"] = ["https://third.example.com"]  # value replaced
        assert resolve_cors_headers("https://new.example.com", config, production=True) == VARY_ONLY

        config["allow_credentials"] = True  # key added
        headers = resolve_cors_headers("https://third.example.com", config, production=True)
        assert headers["Access-Control-Allow-Credentials"] == "true"

    def test_f18_a_new_object_at_a_reused_address_is_not_confused_with_the_old_one(self):
        # Geçici sözlükler aynı `id` değerini yeniden kullanabilir; önbellek nesneyi canlı tutar.
        for index in range(300):
            origin = f"https://h{index}.example.com"
            headers = resolve_cors_headers(origin, {"allowed_origins": [origin]}, production=True)
            assert headers["Access-Control-Allow-Origin"] == origin

    def test_f18_environments_are_cached_separately(self):
        config = {"allowed_origins": ["http://localhost:3000"]}
        assert "Access-Control-Allow-Origin" in resolve_cors_headers("http://localhost:3000", config, production=False)
        assert resolve_cors_headers("http://localhost:3000", config, production=True) is None
        assert "Access-Control-Allow-Origin" in resolve_cors_headers("http://localhost:3000", config, production=False)

    def test_f18_oversized_lists_are_refused_quickly(self):
        started = time.perf_counter()
        many = [f"https://h{index}.example.com" for index in range(100_000)]
        assert validate_cors_config({"allowed_origins": many}, production=True)["errors"] == [
            "allowed_origins has more than 1000 entries."
        ]
        names = [f"x-h{index}" for index in range(60_000)]
        base = {"allowed_origins": ["https://a.example.com"]}
        assert validate_cors_config({**base, "allowed_headers": ",".join(names)}, production=True)["errors"] == [
            "allowed_headers has more than 200 names."
        ]
        assert validate_cors_config({**base, "exposed_headers": names}, production=True)["errors"] == [
            "exposed_headers has more than 200 names."
        ]
        # 150 ad, 60 000 kez yinelenmiş: tekilleştirme doğrusal olmalı.
        repeated = ",".join(f"x-h{index % 150}" for index in range(200)) * 300
        assert validate_cors_config({**base, "allowed_headers": repeated}, production=True)["valid"] is True
        assert time.perf_counter() - started < 1.5


class TestSuffixesLocalNetworksAndUnderscores:
    @pytest.mark.parametrize("base", [
        "run.app", "a.run.app", "cloudfunctions.net", "up.railway.app", "app.github.dev", "hf.space",
        "co.th", "gov.in", "ne.kr", "uk.com", "eu.org", "blogspot.co.uk", "mil.br",
    ])
    def test_f5_wildcards_over_hosting_platforms_and_registry_suffixes(self, base):
        result = validate_cors_config({"allowed_origins": [f"https://*.{base}"]}, production=True)
        assert result["valid"] is False
        assert "public suffix or shared hosting domain" in result["errors"][0]

    def test_f5_wildcards_below_a_registrable_domain_are_fine(self):
        config = {"allowed_origins": ["https://*.example.co.th", "https://*.shop.example.com"]}
        assert validate_cors_config(config, production=True)["valid"] is True

    @pytest.mark.parametrize("origin", [
        "https://wiki.corp", "https://nas.home", "https://portal.intranet", "https://db.private", "https://x.invalid",
        "https://www.example", "https://198.18.0.1", "https://[::10.0.0.1]", "https://[64:ff9b::808:808]", "https://[fec0::1]",
    ])
    def test_f24_special_use_names_and_private_ranges_are_local_in_production(self, origin):
        assert validate_cors_config({"allowed_origins": [origin]}, production=True)["errors"] == [
            "allowed_origins[0] is a loopback or private-network origin, which is not allowed in production."
        ]
        assert validate_cors_config({"allowed_origins": [origin]}, production=False)["valid"] is True

    def test_f24_neighbouring_public_addresses_are_not_local(self):
        config = {"allowed_origins": ["https://198.20.0.1", "https://corp.example.com"]}
        assert validate_cors_config(config, production=True)["valid"] is True

    def test_f23_underscore_in_the_host_name_gets_a_precise_message(self):
        assert validate_cors_config({"allowed_origins": ["https://my_app.example.com"]}, production=True)["errors"] == [
            "allowed_origins[0] has an underscore in its host name; host names may only contain letters, digits and hyphens."
        ]
