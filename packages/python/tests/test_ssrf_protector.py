"""
VibeShield SSRF Protection Tests
"""

import json
import logging
import re
import time
from pathlib import Path

import pytest

from vibeshield.core.network.ip_classifier import classify_address
from vibeshield.core.network.ssrf_protector import normalize_ipv6, parse_ipv4, validate_url
from vibeshield.core.network.ssrf_security import enforce_safe_url, resolve_and_validate_url, VibeShieldSSRFError

VECTORS = json.loads((Path(__file__).resolve().parents[3] / "test-vectors" / "ssrf.json").read_text(encoding="utf-8"))


def _snake(options):
    return {re.sub(r"[A-Z]", lambda match: "_" + match.group().lower(), key): value for key, value in options.items()}


class TestSharedVectors:
    """test-vectors/ssrf.json is asserted by the TypeScript suite too: both must return the same verdict."""

    def test_every_url_gets_the_pinned_verdict_code_and_reason(self):
        assert len(VECTORS["cases"]) > 300
        for vector in VECTORS["cases"]:
            expected = {key: vector[key] for key in ("safe", "code", "reason") if key in vector}
            options = _snake(vector.get("options", {}))
            assert validate_url(vector["url"], **options) == expected, (ascii(vector["url"]), options)

    def test_parse_ipv4_matches_the_pinned_octets(self):
        for vector in VECTORS["ipv4"]:
            assert parse_ipv4(vector["input"]) == vector["octets"], vector["input"]

    def test_normalize_ipv6_matches_the_pinned_expansion(self):
        for vector in VECTORS["ipv6"]:
            assert normalize_ipv6(vector["input"]) == vector["normalized"], vector["input"]

    def test_classify_address_matches_the_pinned_category(self):
        for vector in VECTORS["addresses"]:
            assert classify_address(vector["address"]) == vector["category"], vector["address"]


class TestSSRFProtector:
    # ── IP Parsing Tests ───────────────────────────────────────────

    def test_parse_ipv4_valid_standard(self):
        assert parse_ipv4("127.0.0.1") == [127, 0, 0, 1]
        assert parse_ipv4("192.168.1.254") == [192, 168, 1, 254]

    def test_parse_ipv4_hex(self):
        assert parse_ipv4("0x7f.0x0.0x0.0x1") == [127, 0, 0, 1]
        assert parse_ipv4("0x7f000001") == [127, 0, 0, 1]

    def test_parse_ipv4_octal(self):
        assert parse_ipv4("0177.0000.0000.0001") == [127, 0, 0, 1]
        # mixed octal/decimal
        assert parse_ipv4("0177.0.0.1") == [127, 0, 0, 1]

    def test_parse_ipv4_decimal(self):
        # Decimal value of 127.0.0.1 is 2130706433
        assert parse_ipv4("2130706433") == [127, 0, 0, 1]

    def test_parse_ipv4_fewer_parts_carry_over(self):
        # 127.1 -> 127.0.0.1
        assert parse_ipv4("127.1") == [127, 0, 0, 1]
        # 10.0.1 -> 10.0.0.1
        assert parse_ipv4("10.0.1") == [10, 0, 0, 1]
        # 127.0.0.1 -> 127.0.0.1
        assert parse_ipv4("127.0.0.1") == [127, 0, 0, 1]

    def test_parse_ipv4_invalid_octal(self):
        # 8 and 9 are not allowed in octal parts starting with 0
        assert parse_ipv4("08.0.0.1") is None
        assert parse_ipv4("0179.0.0.1") is None

    def test_parse_ipv4_out_of_range(self):
        assert parse_ipv4("256.0.0.1") is None
        assert parse_ipv4("127.0.0.256") is None
        assert parse_ipv4("4294967296") is None  # max is 4294967295

    def test_parse_ipv4_invalid_strings(self):
        assert parse_ipv4("127.0.0.1.5") is None
        assert parse_ipv4("127.0.0.a") is None
        assert parse_ipv4("abc") is None
        assert parse_ipv4("") is None

    def test_parse_ipv4_rejects_unicode_digits_and_trailing_newline(self):
        # "\d" Unicode rakamlarını, "$" sondaki satır sonunu kabul ederdi.
        assert parse_ipv4("\u0661\u0662\u0667.0.0.1") is None  # Arabic-Indic digits
        assert parse_ipv4("127.0.0.1\n") is None
        assert parse_ipv4("0x1x2") is None

    def test_normalize_ipv6(self):
        assert normalize_ipv6("1:2:3:4:5:6:7::") == "0001:0002:0003:0004:0005:0006:0007:0000"
        assert normalize_ipv6("::1") == "0000:0000:0000:0000:0000:0000:0000:0001"
        assert normalize_ipv6("12345::1") is None
        assert normalize_ipv6("::1\n") == "0000:0000:0000:0000:0000:0000:0000:0001"  # çevredeki boşluk kırpılır
        assert normalize_ipv6("::\n1") is None

    # ── URL Validator — Protocol Whitelisting ──────────────────────────

    def test_validate_url_allow_http_https(self):
        assert validate_url("http://example.com")["safe"] is True
        assert validate_url("https://example.com")["safe"] is True

    def test_validate_url_block_other_protocols(self):
        for url in ("gopher://example.com", "file:///etc/passwd", "ftp://example.com"):
            res = validate_url(url)
            assert res["safe"] is False
            assert "Forbidden protocol" in res["reason"]

    # ── URL Validator — Local/Private IP blocks ────────────────────────

    def test_validate_url_block_localhost_literal(self):
        res = validate_url("http://localhost")
        assert res == {"safe": False, "reason": "Loopback hostname blocked", "code": "loopback_hostname"}

    def test_validate_url_block_unspecified_ips(self):
        assert validate_url("http://0.0.0.0")["safe"] is False
        assert validate_url("http://[::]")["safe"] is False
        assert validate_url("http://[::ffff:0.0.0.0]")["safe"] is False

    def test_validate_url_block_loopback_ipv4(self):
        assert validate_url("http://127.0.0.1")["safe"] is False
        assert validate_url("http://127.1")["safe"] is False
        assert validate_url("http://127.0.0.254")["safe"] is False

    def test_validate_url_block_loopback_ipv6(self):
        assert validate_url("http://[::1]")["safe"] is False

    def test_validate_url_block_private_ipv4(self):
        for url in ("http://10.0.0.1", "http://10.254.254.254", "http://172.16.0.1", "http://172.31.255.255", "http://192.168.1.1"):
            assert validate_url(url)["safe"] is False

    def test_validate_url_block_carrier_grade_nat(self):
        assert validate_url("http://100.64.0.1")["safe"] is False
        assert validate_url("http://100.127.255.255")["safe"] is False
        # Out of CGNAT range
        assert validate_url("http://100.63.255.255")["safe"] is True

    def test_validate_url_block_link_local(self):
        assert validate_url("http://169.254.0.1")["safe"] is False
        assert validate_url("http://[fe80::1]")["safe"] is False

    def test_validate_url_block_multicast(self):
        assert validate_url("http://224.0.0.1")["safe"] is False
        assert validate_url("http://[ff02::1]")["safe"] is False

    # ── URL Validator — IP Encoding / Bypass Tests ──────────────────────

    def test_validate_url_block_decimal_ip(self):
        # 2130706433 is decimal for 127.0.0.1
        assert validate_url("http://2130706433")["safe"] is False

    def test_validate_url_block_hex_ip(self):
        assert validate_url("http://0x7f.0x0.0x0.0x1")["safe"] is False

    def test_validate_url_block_octal_ip(self):
        assert validate_url("http://0177.0.0.1")["safe"] is False

    def test_p12_host_is_percent_decoded_and_unicode_normalised(self):
        fullwidth = "".join(chr(0xFF10 + int(digit)) for digit in "127")
        ideographic_dot = chr(0x3002)
        for url in (
            "http://127.0.0.%31:8080/",
            "http://%6c%6f%63%61%6c%68%6f%73%74/",
            f"http://127{ideographic_dot}0{ideographic_dot}0{ideographic_dot}1/",
            f"http://{fullwidth}.0.0.1/",
        ):
            assert validate_url(url)["safe"] is False, ascii(url)

    def test_p13_trailing_dot_hosts_are_recognised(self):
        assert validate_url("http://127.0.0.1./")["code"] == "loopback"
        assert validate_url("http://localhost./")["code"] == "loopback_hostname"

    def test_g17_special_purpose_ranges(self):
        for url in (
            "http://192.0.0.1/", "http://198.18.0.1/", "http://192.0.2.1/", "http://203.0.113.5/", "http://[fec0::1]/",
            "http://[2001:db8::1]/", "http://[100::1]/", "http://[2002:7f00:1::]/", "http://[64:ff9b::7f00:1]/",
        ):
            assert validate_url(url)["safe"] is False, url

    def test_g18_credentials_and_backslashes_are_rejected(self):
        assert validate_url("http://example.com\\@127.0.0.1/")["code"] == "backslash"
        assert validate_url("http://127.0.0.1\\@example.com/")["code"] == "backslash"
        assert validate_url("http://example.com@127.0.0.1/")["code"] == "credentials"
        assert validate_url("http://example.com:99999/")["code"] == "invalid_port"
        assert validate_url("http://256.1.1.1/")["code"] == "invalid_host"

    def test_p49_embedded_ipv4_is_judged_by_the_embedded_address(self):
        # ipaddress modülünün yama sürümüne göre değişen sonuçlar: artık her sürümde aynı.
        assert validate_url("http://[::ffff:8.8.8.8]/") == {"safe": True}
        assert validate_url("http://[64:ff9b::808:808]/") == {"safe": True}
        assert validate_url("http://[::ffff:10.0.0.1]/")["code"] == "private"
        assert validate_url("http://[64:ff9b::a9fe:a9fe]/")["code"] == "metadata"

    def test_hostname_blocks(self):
        for url in (
            "http://foo.localhost/", "http://localhost.localdomain/", "http://ip6-localhost/", "http://ip6-loopback/",
            "http://metadata.google.internal/", "http://metadata/", "http://instance-data/", "http://kubernetes.default.svc/",
            "http://kubernetes.default.svc.cluster.local/",
        ):
            assert validate_url(url)["safe"] is False, url

    # ── URL Validator — Internationalized hostnames ────────────────────

    def test_lookalike_hosts_are_reported_only_when_international_hosts_are_disallowed(self):
        lookalikes = [
            "http://googl\u0435.com",  # Cyrillic e
            "http://g\u03bf\u03bfgle.com",  # Greek omicron
            "http://\u0430pple.com/",
            "http://%D0%B0pple.com/",
            "http://xn--pple-43d.com/",
            "http://\u0261oogle.com/",
        ]
        for url in lookalikes:
            res = validate_url(url, allow_international_hosts=False)
            assert res == {"safe": False, "reason": "Internationalized hostname blocked", "code": "international_host"}, ascii(url)
            # Varsayılan: meşru IDN'leri engellememek için izin verilir.
            assert validate_url(url) == {"safe": True}, ascii(url)
        assert validate_url("http://example.com/", allow_international_hosts=False) == {"safe": True}

    def test_validate_url_allow_single_script_non_latin(self):
        cyrillic_host = "\u043f\u0440\u0435\u0437\u0438\u0434\u0435\u043d\u0442.\u0440\u0444"
        assert validate_url(f"http://{cyrillic_host}")["safe"] is True
        assert validate_url("http://\u044f\u043d\u0434\u0435\u043a\u0441.com/")["safe"] is True

    def test_code_points_an_idna_mapper_would_delete_are_rejected(self):
        assert validate_url("http://loc\u00adalhost/")["code"] == "invalid_host"
        assert validate_url("http://local\u200bhost/")["code"] == "invalid_host"

    # ── URL Validator — General Parsing Cases ─────────────────────────

    def test_validate_url_missing_hostname(self):
        res = validate_url("http:///path/to/resource")
        assert res["safe"] is False
        assert "hostname" in res["reason"]

    def test_validate_url_malformed_url(self):
        res = validate_url("http://[invalid-ipv6-bracket")
        assert res["safe"] is False

    def test_non_string_input_is_rejected_without_raising(self):
        for value in (None, 42, b"http://example.com", ["http://example.com"], {}):
            assert validate_url(value)["code"] == "invalid_url"

    def test_reason_never_echoes_the_submitted_url(self):
        for vector in VECTORS["cases"]:
            if "reason" in vector:
                assert re.fullmatch(r"[A-Za-z -]+", vector["reason"])
        result = validate_url("http://user:TOKEN-123@10.0.0.1/?key=SECRET-456")
        assert not re.search(r"TOKEN|SECRET|10\.0\.0\.1", json.dumps(result))

    # ── Options ───────────────────────────────────────────────────────

    def test_allow_hosts_opens_exactly_the_listed_hosts(self):
        options = {"allow_hosts": ["localhost", "127.0.0.1", "::1"]}
        assert validate_url("http://localhost:3000/", **options) == {"safe": True}
        assert validate_url("http://2130706433/", **options) == {"safe": True}
        assert validate_url("http://[::1]/", **options) == {"safe": True}
        assert validate_url("http://127.0.0.2/", **options)["safe"] is False
        assert validate_url("http://foo.localhost/", **options)["safe"] is False
        assert validate_url("file:///etc/passwd", **options)["safe"] is False

    def test_allow_private_networks_never_opens_metadata(self):
        assert validate_url("http://10.0.0.1/", allow_private_networks=True) == {"safe": True}
        assert validate_url("http://localhost/", allow_private_networks=True) == {"safe": True}
        assert validate_url("http://169.254.169.254/", allow_private_networks=True)["code"] == "metadata"
        assert validate_url("http://metadata.google.internal/", allow_private_networks=True)["code"] == "metadata_hostname"

    @pytest.mark.parametrize("options", [
        {"allow_host": ["localhost"]},
        {"allow_hosts": "localhost"},
        {"allow_hosts": [42]},
        {"allow_hosts": ["http://localhost"]},
        {"allow_hosts": ["localhost:3000"]},
        {"allow_hosts": [""]},
        {"allow_private_networks": "yes"},
        {"allow_private_networks": 1},
        {"allow_international_hosts": None},
        {"allowHosts": ["localhost"]},
    ])
    def test_invalid_options_raise(self, options):
        with pytest.raises(TypeError):
            validate_url("http://example.com", **options)
        with pytest.raises(TypeError):
            enforce_safe_url("http://example.com", **options)

    def test_invalid_allow_hosts_entry_is_not_echoed(self):
        with pytest.raises(TypeError) as exc_info:
            validate_url("http://example.com", allow_hosts=["SECRET-HOST/path"])
        assert "SECRET-HOST" not in str(exc_info.value)

    # ── Performance ───────────────────────────────────────────────────

    def test_hostile_megabyte_inputs_are_linear(self):
        hostile = [
            "http://" + "a." * 500_000 + "com/", "http://" + "%41" * 300_000 + "/", "http://" + "1." * 500_000 + "1/",
            "http://[" + ":" * 1_000_000 + "]/", "http://" + "xn--" * 250_000 + "/", "http://example.com:" + "0" * 1_000_000 + "/",
            "a" * 1_000_000 + "://x/", "http://" + "-" * 1_000_000, "http://example.com/" + "/a" * 500_000,
            "http://" + "0x" * 500_000 + "/", "http://xn--" + "a" * 1_000_000 + "/", "http://" + chr(0xE9) * 1_000_000 + "/",
            "http://" + (chr(0xE9) + ".") * 500_000 + "/", "http://" + chr(0xFF11) * 1_000_000 + "/",
        ]
        started = time.perf_counter()
        for url in hostile:
            assert isinstance(validate_url(url)["safe"], bool)
        assert time.perf_counter() - started < 5

    # ── Middleware Enforcement Tests ──────────────────────────────────

    def test_enforce_safe_url_success(self):
        # Should complete silently without raising exceptions
        assert enforce_safe_url("http://example.com") is None
        assert enforce_safe_url("https://github.com/vibe") is None
        assert enforce_safe_url("http://localhost:3000", allow_hosts=["localhost"]) is None

    def test_enforce_safe_url_raises_custom_error(self, caplog):
        with caplog.at_level(logging.WARNING, logger="VibeShield"):
            with pytest.raises(VibeShieldSSRFError) as exc_info:
                enforce_safe_url("http://127.0.0.1/?token=SECRET")

        assert exc_info.value.url == "http://127.0.0.1/?token=SECRET"
        assert exc_info.value.code == "loopback"
        assert "SSRF Protection" in str(exc_info.value)
        assert "Loopback IP address blocked" in exc_info.value.reason
        # URL ne hata metnine ne de loga yazılır (sorgu dizgesinde gizli bilgi olabilir).
        assert "SECRET" not in str(exc_info.value)
        assert "127.0.0.1" not in str(exc_info.value)
        assert "SECRET" not in caplog.text
        assert "Loopback IP address blocked" in caplog.text


def _resolver(table):
    def lookup(hostname):
        return table[hostname]
    return lookup


class TestResolveAndValidateUrl:
    """DNS-aware check (SSRF-1). The resolver is always injected: no test touches real DNS."""

    @pytest.mark.asyncio
    async def test_rejects_a_public_looking_name_that_resolves_to_an_internal_address(self):
        lookup = _resolver({
            "127.0.0.1.nip.io": ["127.0.0.1"], "localtest.me": ["127.0.0.1"], "rebind.example": ["93.184.216.34", "10.0.0.5"],
            "v6.example": ["::1"], "mapped.example": ["::ffff:169.254.169.254"], "meta.example": ["169.254.169.254"],
            "scoped.example": ["fe80::1%eth0"],
        })
        for host in ("127.0.0.1.nip.io", "localtest.me", "rebind.example", "v6.example", "mapped.example", "meta.example", "scoped.example"):
            assert await resolve_and_validate_url(f"http://{host}/", lookup=lookup) == {
                "safe": False, "reason": "Hostname resolves to a blocked IP address", "code": "resolved_address",
            }, host

    @pytest.mark.asyncio
    async def test_accepts_public_addresses_and_returns_the_canonical_url(self):
        lookup = _resolver({"example.com": ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]})
        assert await resolve_and_validate_url("HTTP://EXAMPLE.com.:80/a?b#c", lookup=lookup) == {
            "safe": True, "url": "http://example.com/a?b#c", "addresses": ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"],
        }

    @pytest.mark.asyncio
    async def test_accepts_an_async_resolver(self):
        async def lookup(hostname):
            return ["93.184.216.34"]
        assert (await resolve_and_validate_url("https://example.com/", lookup=lookup))["safe"] is True

    @pytest.mark.asyncio
    async def test_fails_closed_when_resolution_fails_or_the_answer_is_unusable(self):
        failed = {"safe": False, "reason": "DNS resolution failed", "code": "dns_failure"}
        assert await resolve_and_validate_url("http://nowhere.example/", lookup=_resolver({})) == failed
        assert await resolve_and_validate_url("http://example.com/", lookup=lambda host: []) == failed
        assert await resolve_and_validate_url("http://example.com/", lookup=lambda host: None) == failed
        for answer in ([42], [None], ["not-an-ip"], ["127.0.0.1 x"], [("93.184.216.34", 80)]):
            assert (await resolve_and_validate_url("http://example.com/", lookup=lambda host, a=answer: a))["safe"] is False, answer

    @pytest.mark.asyncio
    async def test_static_check_runs_first_and_literals_are_not_resolved(self):
        calls = []

        def lookup(hostname):
            calls.append(hostname)
            return ["93.184.216.34"]

        assert (await resolve_and_validate_url("http://localhost/", lookup=lookup))["code"] == "loopback_hostname"
        assert (await resolve_and_validate_url("ftp://example.com/", lookup=lookup))["code"] == "forbidden_protocol"
        assert await resolve_and_validate_url("http://8.8.8.8/", lookup=lookup) == {"safe": True, "url": "http://8.8.8.8/", "addresses": ["8.8.8.8"]}
        assert calls == []

    @pytest.mark.asyncio
    async def test_resolves_the_punycode_form(self):
        seen = []

        def lookup(hostname):
            seen.append(hostname)
            return ["93.184.216.34"]

        await resolve_and_validate_url("http://b\u00fccher.example/", lookup=lookup)
        assert seen == ["xn--bcher-kva.example"]

    @pytest.mark.asyncio
    async def test_allow_hosts_and_allow_private_networks(self):
        lookup = _resolver({"intranet.example": ["10.0.0.5"], "meta.example": ["169.254.169.254"]})
        assert (await resolve_and_validate_url("http://intranet.example/", lookup=lookup))["safe"] is False
        assert (await resolve_and_validate_url("http://intranet.example/", lookup=lookup, allow_private_networks=True))["safe"] is True
        assert (await resolve_and_validate_url("http://meta.example/", lookup=lookup, allow_private_networks=True))["safe"] is False
        assert await resolve_and_validate_url("http://intranet.example/", lookup=_resolver({}), allow_hosts=["intranet.example"]) == {
            "safe": True, "url": "http://intranet.example/", "addresses": [],
        }

    @pytest.mark.asyncio
    async def test_invalid_lookup_option_raises(self):
        with pytest.raises(TypeError):
            await resolve_and_validate_url("http://example.com/", lookup="dns")

    @pytest.mark.asyncio
    async def test_default_resolver_runs_getaddrinfo_in_a_worker_thread(self, monkeypatch):
        import socket
        import threading

        seen = {}

        def fake_getaddrinfo(host, port, **kwargs):
            seen["thread"] = threading.current_thread()
            seen["host"] = host
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 0))]

        monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
        result = await resolve_and_validate_url("http://internal-by-dns.example/")
        assert result["code"] == "resolved_address"
        assert seen["host"] == "internal-by-dns.example"
        assert seen["thread"] is not threading.main_thread()
