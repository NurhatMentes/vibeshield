import asyncio
import base64
import datetime
import hashlib
import json
import logging
import os
import time
from collections import OrderedDict
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from vibeshield.core.crypto.aes import MAX_CIPHERTEXT_LENGTH, seal_for_test_vectors
from vibeshield.core.crypto.field_encryption import decrypt_json_text, resolve_field_crypto_settings
from vibeshield.core.crypto.crypto import (
    CRYPTO_ERROR_MESSAGES,
    PBKDF2_DEFAULT_ITERATIONS,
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
from vibeshield.core.sanitization.sanitizer import VibeShieldSanitizationError

VECTORS = json.loads((Path(__file__).resolve().parents[3] / "test-vectors" / "crypto.json").read_text(encoding="utf-8"))

SECRET_KEY = "super_secret_key_for_testing_purposes"
OTHER_KEY = "another_secret_key_of_at_least_32_chars"
FAST = 100_000


def ids(entries):
    return [entry["name"] for entry in entries]


def same(left, right) -> bool:
    """Tür duyarlı eşitlik: `True != 1`, `"1" != 1`."""
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def code_of(run) -> str:
    try:
        run()
    except VibeShieldCryptoError as error:
        assert str(error) == CRYPTO_ERROR_MESSAGES[error.code]
        return error.code
    return "no error"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# ---------------------------------------------------------------------------
# Original behaviour tests
# ---------------------------------------------------------------------------

def test_hmac_signatures():
    payload = '{"userId": 123, "role": "admin"}'
    signature = generate_hmac(payload, SECRET_KEY)

    assert verify_hmac(payload, signature, SECRET_KEY) is True
    assert verify_hmac(payload, signature, "wrong_key") is False
    assert verify_hmac('{"userId": 123, "role": "user"}', signature, SECRET_KEY) is False


def test_password_hashing():
    password = "my_secure_password"
    hashed = hash_password(password)

    assert hashed.startswith(f"pbkdf2-sha512${PBKDF2_DEFAULT_ITERATIONS}$")
    assert verify_password(password, hashed) is True
    assert verify_password("wrong_password", hashed) is False


def test_aes_gcm_encryption():
    plain_text = "sensitive_credit_card_data"
    cipher_text = encrypt_aes(plain_text, SECRET_KEY)

    assert cipher_text.startswith("vs2:s:")
    assert plain_text not in cipher_text

    decrypted = decrypt_aes(cipher_text, SECRET_KEY)
    assert decrypted == plain_text


def test_round_trips_multi_byte_text():
    plain_text = "Şifreli çağrı: ığüşöç İĞÜŞÖÇ 🛡️🔐 " * 200
    assert decrypt_aes(encrypt_aes(plain_text, SECRET_KEY), SECRET_KEY) == plain_text


def test_decrypts_the_legacy_5_part_format():
    plain_text = "eski biçim: çok baytlı veri 🔑"
    nonce = os.urandom(12)
    sealed = AESGCM(hashlib.sha256(SECRET_KEY.encode()).digest()).encrypt(nonce, plain_text.encode("utf-8"), None)
    parts = (sealed[:-16], nonce, sealed[-16:])
    legacy = "gcm:enc:" + ":".join(base64.b64encode(part).decode() for part in parts)
    assert decrypt_aes(legacy, SECRET_KEY, allow_legacy_ciphertext=True) == plain_text


def test_recursive_field_encryption():
    data = {
        "id": 1,
        "user": {
            "name": "Alice",
            "ssn": "123-45-678"
        },
        "metadata": [
            {"key": "creditCard", "value": "1234"},
            {"creditCard": "5555-4444-3333-2222"}
        ]
    }

    encrypted_data = process_crypto_fields(data, ["ssn", "creditCard"], True, SECRET_KEY)

    assert encrypted_data["id"] == 1
    assert encrypted_data["user"]["name"] == "Alice"

    assert encrypted_data["user"]["ssn"].startswith("vs2:")
    assert encrypted_data["user"]["ssn"] != "123-45-678"

    assert encrypted_data["metadata"][1]["creditCard"].startswith("vs2:")
    assert encrypted_data["metadata"][1]["creditCard"] != "5555-4444-3333-2222"


def test_recursive_field_decryption():
    cipher_text = encrypt_aes("123-45-678", SECRET_KEY, context="ssn")
    data = {
        "user": {"ssn": cipher_text},
        "unrelated": "plain"
    }

    decrypted_data = process_crypto_fields(data, ["ssn"], False, SECRET_KEY)

    assert decrypted_data["user"]["ssn"] == "123-45-678"
    assert decrypted_data["unrelated"] == "plain"


def test_aes_gcm_hkdf_uniqueness():
    plain_text = "sensitive_credit_card_data"
    cipher_text_1 = encrypt_aes(plain_text, SECRET_KEY)
    cipher_text_2 = encrypt_aes(plain_text, SECRET_KEY)

    assert cipher_text_1 != cipher_text_2
    assert cipher_text_1.split(":")[2] != cipher_text_2.split(":")[2]
    assert cipher_text_1.split(":")[3] != cipher_text_2.split(":")[3]
    assert decrypt_aes(cipher_text_1, SECRET_KEY) == plain_text
    assert decrypt_aes(cipher_text_2, SECRET_KEY) == plain_text


def test_aes_gcm_backward_compatibility():
    old_cipher_text = "gcm:c6c0606fc58701be32942917:9ff2c70aadfd38acb838e97fb07324ff:6319b2944d"
    decrypted = decrypt_aes(old_cipher_text, "secret", allow_legacy_ciphertext=True)
    assert decrypted == "hello"
    # Eski biçimler artık yalnızca açıkça istenirse çözülür.
    with pytest.raises(VibeShieldCryptoError):
        decrypt_aes(old_cipher_text, "secret")


# ---------------------------------------------------------------------------
# Ciphertext format v2 (test-vectors/crypto.json)
# ---------------------------------------------------------------------------

def _secret_for(entry):
    return bytes.fromhex(entry["secretHex"]) if "secretHex" in entry else VECTORS["secret"]


def test_error_messages_are_the_shared_ones():
    assert dict(CRYPTO_ERROR_MESSAGES) == VECTORS["messages"]


@pytest.mark.parametrize("entry", VECTORS["seal"], ids=ids(VECTORS["seal"]))
def test_seals_and_opens(entry):
    secret = _secret_for(entry)
    sealed = seal_for_test_vectors(
        entry["value"], secret, entry["context"], bytes.fromhex(entry["saltHex"]), bytes.fromhex(entry["ivHex"])
    )
    assert sealed == entry["ciphertext"]
    opened = decrypt_aes(entry["ciphertext"], secret, context=entry["context"])
    assert type(opened) is type(entry["value"])
    assert same(opened, entry["value"])


@pytest.mark.parametrize("entry", VECTORS["seal"], ids=ids(VECTORS["seal"]))
def test_round_trips_through_encrypt_aes_with_a_fresh_salt_and_iv(entry):
    secret = _secret_for(entry)
    first = encrypt_aes(entry["value"], secret, context=entry["context"])
    assert first != entry["ciphertext"]
    assert first.startswith("vs2:s:" if isinstance(entry["value"], str) else "vs2:j:")
    opened = decrypt_aes(first, secret, context=entry["context"])
    assert type(opened) is type(entry["value"]) and same(opened, entry["value"])


def _decrypt_case(entry):
    options = {"context": entry.get("context", "ssn")}
    if "allowLegacyCiphertext" in entry:
        options["allow_legacy_ciphertext"] = entry["allowLegacyCiphertext"]
    return decrypt_aes(entry["ciphertext"], entry.get("secret", VECTORS["secret"]), **options)


@pytest.mark.parametrize("entry", VECTORS["invalid"], ids=ids(VECTORS["invalid"]))
def test_rejects_invalid_ciphertext(entry):
    assert code_of(lambda: _decrypt_case(entry)) == entry["code"]


def test_a_tag_of_any_length_other_than_16_bytes_never_decrypts():
    """K-02 / G-33"""
    parts = encrypt_aes("attack at dawn", SECRET_KEY).split(":")
    tag = unb64url(parts[5])
    for length in range(0, 21):
        if length == 16:
            continue
        forged = ":".join(parts[:5] + [b64url((tag + bytes(4))[:length])])
        assert code_of(lambda: decrypt_aes(forged, SECRET_KEY)) == "malformed_ciphertext"


def test_every_single_byte_change_of_a_ciphertext_is_detected():
    """K-03 / T9"""
    parts = encrypt_aes("attack at dawn", SECRET_KEY, context="ssn").split(":")
    for index in (2, 3, 4, 5):
        data = unb64url(parts[index])
        for offset in range(len(data)):
            changed = bytearray(data)
            changed[offset] ^= 0x80
            forged = ":".join(b64url(bytes(changed)) if at == index else part for at, part in enumerate(parts))
            assert code_of(lambda: decrypt_aes(forged, SECRET_KEY, context="ssn")) == "decryption_failed"


def test_failures_never_return_a_placeholder_or_the_input():
    """K-03"""
    cipher_text = encrypt_aes("x", SECRET_KEY)
    for run in (
        lambda: decrypt_aes(cipher_text, OTHER_KEY),
        lambda: decrypt_aes("gcm:aa:bb", SECRET_KEY),
        lambda: decrypt_aes("gcm:aa:bb", SECRET_KEY, allow_legacy_ciphertext=True),
        lambda: decrypt_aes("plain text", SECRET_KEY),
    ):
        with pytest.raises(VibeShieldCryptoError):
            run()
    assert decrypt_aes(encrypt_aes("[[DECRYPTION_FAILED]]", SECRET_KEY), SECRET_KEY) == "[[DECRYPTION_FAILED]]"


def test_the_context_is_bound_as_associated_data():
    """K-05"""
    alice = encrypt_aes("ALICE-SSN", SECRET_KEY, context="ssn")
    assert decrypt_aes(alice, SECRET_KEY, context="ssn") == "ALICE-SSN"
    for context in ("iban", "SSN", "ssn ", "", None):
        assert code_of(lambda: decrypt_aes(alice, SECRET_KEY, context=context)) == "decryption_failed"
    assert code_of(lambda: decrypt_aes(alice, SECRET_KEY, context=5)) == "invalid_input"
    assert code_of(lambda: encrypt_aes("x", SECRET_KEY, context="\ud800")) == "invalid_input"


@pytest.mark.parametrize("secret", [
    "", "a" * 31, bytes([7]) * 31, b"", None, 12345678901234567890123456789012, {"length": 64}, ["a"] * 40,
    "a" * 40 + "\ud800",
], ids=["empty", "31 characters", "31 bytes", "empty bytes", "None", "number", "dict", "list", "lone surrogate"])
def test_encrypt_rejects_an_unusable_secret(secret):
    """W-04 / K-05"""
    assert code_of(lambda: encrypt_aes("x", secret)) == "invalid_secret"
    assert code_of(lambda: process_crypto_fields({"ssn": "x"}, ["ssn"], True, secret)) == "invalid_secret"


def test_accepts_32_characters_32_astral_characters_and_32_bytes_as_the_secret():
    for secret in ("a" * 32, "🔐" * 32, bytes([1]) * 32, bytearray([2]) * 32):
        assert decrypt_aes(encrypt_aes("x", secret), secret) == "x"
    assert code_of(lambda: encrypt_aes("x", "🔐" * 16)) == "invalid_secret"
    # A str secret and its UTF-8 bytes are the same key.
    assert decrypt_aes(encrypt_aes("x", SECRET_KEY), SECRET_KEY.encode("utf-8")) == "x"


class _IntSubclass(int):
    pass


@pytest.mark.parametrize("value", [
    float("nan"), float("inf"), {"a": [float("nan")]}, b"bytes", {1, 2}, datetime.datetime(2020, 1, 1), object(), "a\ud800",
    # F7: json.dumps bunları sessizce metne / listeye çevirirdi
    (1, 2), {"a": (1,)}, {1: "a", "1": "b"}, {None: 1}, {True: 1}, {1.5: 1}, OrderedDict(a=1), bytearray(b"x"), frozenset(),
    _IntSubclass(5), [1, {"a": {2: 3}}],
    # F8
    -0.0, 2 ** 53, -(2 ** 53), {"a": [12345678901234567890]},
], ids=["NaN", "Infinity", "nested NaN", "bytes", "set", "datetime", "object", "lone surrogate",
        "tuple", "nested tuple", "colliding int and str keys", "None key", "bool key", "float key", "OrderedDict", "bytearray",
        "frozenset", "int subclass", "nested non-str key",
        "negative zero", "unsafe integer", "unsafe negative integer", "nested unsafe integer"])
def test_refuses_to_encrypt_a_value_it_could_not_give_back(value):
    assert code_of(lambda: encrypt_aes(value, SECRET_KEY)) == "invalid_plaintext"


PLAINTEXT = VECTORS["plaintext"]


@pytest.mark.parametrize("entry", PLAINTEXT["rejected"], ids=ids(PLAINTEXT["rejected"]))
def test_shared_plaintext_vector_is_refused(entry):
    """F8"""
    assert code_of(lambda: encrypt_aes(json.loads(entry["json"]), SECRET_KEY)) == "invalid_plaintext"
    assert code_of(lambda: process_crypto_fields({"n": json.loads(entry["json"])}, ["n"], True, SECRET_KEY)) == "invalid_plaintext"


@pytest.mark.parametrize("entry", PLAINTEXT["accepted"], ids=ids(PLAINTEXT["accepted"]))
def test_shared_plaintext_vector_round_trips(entry):
    value = json.loads(entry["json"])
    assert same(decrypt_aes(encrypt_aes(value, SECRET_KEY), SECRET_KEY), value)


@pytest.mark.parametrize("entry", PLAINTEXT["stored"], ids=ids(PLAINTEXT["stored"]))
def test_shared_stored_payload_decrypts(entry):
    opened = decrypt_aes(entry["ciphertext"], VECTORS["secret"], context="n")
    assert opened == json.loads(entry["json"])


def test_accepts_numbers_json_can_carry_exactly_including_large_floats():
    for value in (2 ** 53 - 1, -(2 ** 53 - 1), 1e21, 1.5e300, 5e-324, 0.1, 2.0 ** 60):
        assert decrypt_aes(encrypt_aes(value, SECRET_KEY), SECRET_KEY) == value


def test_a_ciphertext_string_above_the_fixed_bound_is_rejected_before_it_is_parsed():
    """F10"""
    started = time.perf_counter()
    for huge in ("vs2:" + ":" * MAX_CIPHERTEXT_LENGTH, "gcm:" + "a:" * (MAX_CIPHERTEXT_LENGTH // 2), "vs2:s:" + "A" * (20 * 1024 * 1024)):
        assert code_of(lambda: decrypt_aes(huge, SECRET_KEY, allow_legacy_ciphertext=True)) == "malformed_ciphertext"
    assert time.perf_counter() - started < 0.25
    # Çözülemeyecek kadar büyük bir değer şifrelenmez de.
    assert code_of(lambda: encrypt_aes("x" * (13 * 1024 * 1024), SECRET_KEY)) == "invalid_plaintext"
    large = "x" * (4 * 1024 * 1024)
    assert len(decrypt_aes(encrypt_aes(large, SECRET_KEY), SECRET_KEY)) == len(large)


def test_refuses_a_circular_value():
    loop = {}
    loop["self"] = loop
    assert code_of(lambda: encrypt_aes(loop, SECRET_KEY)) == "invalid_plaintext"


def test_a_lone_surrogate_nested_in_a_json_value_survives_the_round_trip():
    value = {"note": "a\ud800b"}
    assert decrypt_aes(encrypt_aes(value, SECRET_KEY), SECRET_KEY) == value


def test_errors_never_contain_the_secret_the_plaintext_or_the_ciphertext():
    cipher_text = encrypt_aes("TOP-SECRET-PLAINTEXT", SECRET_KEY)
    for run in (
        lambda: decrypt_aes(cipher_text, OTHER_KEY),
        lambda: decrypt_aes(cipher_text + "x", SECRET_KEY),
        lambda: encrypt_aes("TOP-SECRET-PLAINTEXT", "short-secret"),
        lambda: process_crypto_fields({"ssn": cipher_text + "x"}, ["ssn"], False, SECRET_KEY, allow_plaintext=False),
    ):
        with pytest.raises(VibeShieldCryptoError) as caught:
            run()
        text = f"{caught.value} {caught.value!r} {caught.value.__cause__} {caught.value.__context__}"
        for secret in ("TOP-SECRET-PLAINTEXT", cipher_text.split(":")[4], "short-secret", SECRET_KEY):
            assert secret not in text
        assert caught.value.__suppress_context__ or caught.value.__context__ is None


# ---------------------------------------------------------------------------
# Legacy formats
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("entry", VECTORS["legacy"]["valid"], ids=ids(VECTORS["legacy"]["valid"]))
def test_legacy_formats_decrypt_to_the_stored_string_when_enabled(entry):
    value = decrypt_aes(entry["ciphertext"], entry["secret"], allow_legacy_ciphertext=True)
    assert value == entry["value"] and isinstance(value, str)
    assert decrypt_aes(entry["ciphertext"], entry["secret"], context="any field", allow_legacy_ciphertext=True) == entry["value"]
    # F3/F4: eski biçimler varsayılan olarak kapalıdır.
    assert code_of(lambda: decrypt_aes(entry["ciphertext"], entry["secret"])) == "legacy_not_allowed"
    assert code_of(lambda: decrypt_aes(entry["ciphertext"], entry["secret"], allow_legacy_ciphertext=False)) == "legacy_not_allowed"


@pytest.mark.parametrize("entry", VECTORS["legacy"]["invalid"], ids=ids(VECTORS["legacy"]["invalid"]))
def test_rejects_invalid_legacy_ciphertext(entry):
    assert code_of(lambda: _decrypt_case(entry)) == entry["code"]


def test_new_values_are_never_written_in_a_legacy_format():
    assert encrypt_aes("x", SECRET_KEY).startswith("vs2:")
    assert process_crypto_fields({"ssn": "x"}, ["ssn"], True, SECRET_KEY)["ssn"].startswith("vs2:")


def test_allow_legacy_ciphertext_must_be_a_bool():
    cipher_text = VECTORS["legacy"]["valid"][0]["ciphertext"]
    assert code_of(lambda: decrypt_aes(cipher_text, VECTORS["secret"], allow_legacy_ciphertext="no")) == "invalid_input"


# ---------------------------------------------------------------------------
# Cross-language interoperability
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("language", ["typescript", "python"])
def test_decrypts_ciphertexts_written_by_each_implementation(language):
    ciphertexts = VECTORS["interop"][language]["ciphertexts"]
    assert ciphertexts
    for entry in ciphertexts:
        opened = decrypt_aes(entry["ciphertext"], VECTORS["secret"], context=entry["context"])
        assert type(opened) is type(entry["value"]) and same(opened, entry["value"])
        other = entry["context"] + "-other"
        assert code_of(lambda: decrypt_aes(entry["ciphertext"], VECTORS["secret"], context=other)) == "decryption_failed"


@pytest.mark.parametrize("language", ["typescript", "python"])
def test_verifies_password_hashes_written_by_each_implementation(language):
    passwords = VECTORS["interop"][language]["passwords"]
    assert passwords
    for entry in passwords:
        assert verify_password(entry["password"], entry["hash"]) is True
        assert verify_password(entry["password"] + "x", entry["hash"]) is False


# ---------------------------------------------------------------------------
# process_crypto_fields
# ---------------------------------------------------------------------------

FIELDS = ["ssn", "card", "flag", "nul", "zip", "n", "obj"]


def test_every_type_survives_the_round_trip_exactly():
    """K-01 / P-32 / G-34"""
    data = {
        "ssn": "123456789",
        "card": "4111111111111111111",
        "flag": "true",
        "nul": "null",
        "zip": "1e3",
        "n": "NaN",
        "obj": '{"a":1}',
        "nested": [{"ssn": 123, "flag": True, "nul": None, "zip": 1.5, "n": 0, "obj": {"a": [1, "2"]}, "card": ["4111", 4111]}],
    }
    encrypted = process_crypto_fields(data, FIELDS, True, SECRET_KEY)
    for key in FIELDS:
        assert encrypted[key].startswith("vs2:s:")
        assert encrypted["nested"][0][key].startswith("vs2:j:")
    assert "4111" not in json.dumps(encrypted)
    assert same(process_crypto_fields(encrypted, FIELDS, False, SECRET_KEY), data)
    assert same(process_crypto_fields(json.loads(json.dumps(encrypted)), FIELDS, False, SECRET_KEY), data)


def test_with_crypto_on_a_digit_string_comes_back_as_a_string():
    stored = process_crypto_fields({"ssn": "123"}, ["ssn"], True, SECRET_KEY)
    assert same(process_crypto_fields(stored, ["ssn"], False, SECRET_KEY), {"ssn": "123"})


def test_a_ciphertext_moved_to_another_field_never_decrypts(caplog):
    """K-05"""
    alice = process_crypto_fields({"ssn": "ALICE-SSN", "note": "hello"}, ["ssn", "note"], True, SECRET_KEY)
    swapped = {"ssn": alice["note"], "note": alice["ssn"]}
    # Katı kipte hata; varsayılan kipte değer çözülmeden (şifreli metin olarak) kalır.
    with pytest.raises(VibeShieldCryptoError) as caught:
        process_crypto_fields(swapped, ["ssn", "note"], False, SECRET_KEY, allow_plaintext=False)
    assert (caught.value.code, caught.value.field) == ("decryption_failed", "ssn")
    with caplog.at_level(logging.ERROR, logger="VibeShield"):
        lenient = process_crypto_fields(swapped, ["ssn", "note"], False, SECRET_KEY)
    assert lenient == swapped and "ALICE-SSN" not in json.dumps(lenient)
    assert len(caplog.records) == 1


def test_only_plain_dicts_and_lists_are_traversed():
    """K-05"""
    class Account:
        ssn = "instance"

    date = datetime.datetime(1970, 1, 1)
    ordered = OrderedDict(ssn="ordered")
    pair = ({"ssn": "in a tuple"},)
    account = Account()
    raw = b"hi"
    for encrypt in (True, False):
        out = process_crypto_fields({"d": date, "o": ordered, "t": pair, "a": account, "b": raw, "list": [date]}, ["ssn"], encrypt, SECRET_KEY)
        assert out["d"] is date and out["o"] is ordered and out["t"] is pair and out["a"] is account and out["b"] is raw
        assert out["list"][0] is date
        assert process_crypto_fields(date, ["ssn"], encrypt, SECRET_KEY) is date
    assert ordered == OrderedDict(ssn="ordered")


def test_primitives_pass_through_and_non_string_keys_are_kept():
    for value in (None, "text", 5, True):
        assert process_crypto_fields(value, ["ssn"], True, SECRET_KEY) is value
    assert process_crypto_fields({1: "a", "name": "b"}, ["ssn"], True, SECRET_KEY) == {1: "a", "name": "b"}


def test_none_is_encrypted_like_any_other_json_value():
    out = process_crypto_fields({"ssn": None}, ["ssn"], True, SECRET_KEY)
    assert out["ssn"].startswith("vs2:j:")
    assert process_crypto_fields(out, ["ssn"], False, SECRET_KEY) == {"ssn": None}


def test_encrypt_mode_drops_prototype_keys_decrypt_mode_keeps_every_key_and_depth_is_bounded():
    data = {"__proto__": {"admin": True}, "a": {"constructor": 1, "prototype": 2, "ssn": "1"}}
    encrypted = process_crypto_fields(data, ["ssn"], True, SECRET_KEY)
    assert list(encrypted) == ["a"] and list(encrypted["a"]) == ["ssn"]
    # F5: çözme (yanıt) kipinde hiçbir anahtar atılmaz.
    assert process_crypto_fields(data, ["ssn"], False, SECRET_KEY) == data
    deep = {"ssn": "x"}
    for _ in range(400):
        deep = [deep]
    with pytest.raises(VibeShieldSanitizationError):
        process_crypto_fields(deep, ["ssn"], True, SECRET_KEY)


@pytest.mark.parametrize("name", ["__proto__", "constructor", "prototype"])
def test_a_field_with_a_prototype_key_name_is_rejected_at_setup(name):
    """F5"""
    with pytest.raises(TypeError, match="cannot be named"):
        process_crypto_fields({}, ["ssn", name], True, SECRET_KEY)
    with pytest.raises(TypeError):
        resolve_field_crypto_settings([name], SECRET_KEY)


def test_a_submitted_ciphertext_is_encrypted_like_any_other_string():
    """F2: no decryption oracle."""
    victim = process_crypto_fields({"ssn": "VICTIM-SSN"}, ["ssn"], True, SECRET_KEY)
    # Saldırgan, ele geçirdiği şifreli metni kendi alanı olarak gönderir.
    stored = process_crypto_fields({"ssn": victim["ssn"]}, ["ssn"], True, SECRET_KEY)
    assert stored["ssn"] != victim["ssn"] and stored["ssn"].startswith("vs2:s:")
    shown = process_crypto_fields(stored, ["ssn"], False, SECRET_KEY)
    assert shown == {"ssn": victim["ssn"]}
    assert "VICTIM-SSN" not in json.dumps(shown)
    once = process_crypto_fields({"ssn": "123", "list": [{"ssn": 5}]}, ["ssn"], True, SECRET_KEY)
    twice = process_crypto_fields(once, ["ssn"], True, SECRET_KEY)
    assert twice["ssn"] != once["ssn"]
    back = process_crypto_fields(process_crypto_fields(twice, ["ssn"], False, SECRET_KEY), ["ssn"], False, SECRET_KEY)
    assert same(back, {"ssn": "123", "list": [{"ssn": 5}]})


def test_a_look_alike_that_does_not_authenticate_is_ordinary_text_and_is_encrypted():
    fake = "vs2:s:AAAA:AAAA:AAAA:AAAA"
    foreign = encrypt_aes("other field", SECRET_KEY, context="iban")
    other_key = encrypt_aes("other key", OTHER_KEY, context="ssn")
    for value in (fake, foreign, other_key, "vs2:", "gcm:enc:AAAA:AAAA:AAAA:AAAA"):
        stored = process_crypto_fields({"ssn": value}, ["ssn"], True, SECRET_KEY)
        assert stored["ssn"] != value
        assert process_crypto_fields(stored, ["ssn"], False, SECRET_KEY) == {"ssn": value}


def test_decrypt_mode_allow_plaintext():
    legacy_row = {"ssn": "123-45-6789", "list": [{"ssn": 5}, {"ssn": {"a": 1}}]}
    assert same(process_crypto_fields(legacy_row, ["ssn"], False, SECRET_KEY), legacy_row)
    assert same(process_crypto_fields(legacy_row, ["ssn"], False, SECRET_KEY, allow_plaintext=True), legacy_row)
    for value in ("123-45-6789", 5, True, {"a": 1}, ["x"], ""):
        run = lambda: process_crypto_fields({"ssn": value}, ["ssn"], False, SECRET_KEY, allow_plaintext=False)  # noqa: E731
        assert code_of(run) == "plaintext_not_allowed"
    # `None` holds nothing to protect and an encrypted value still decrypts.
    stored = process_crypto_fields({"ssn": "1"}, ["ssn"], True, SECRET_KEY)
    row = {**stored, "other": None, "list": [{"ssn": None}]}
    assert process_crypto_fields(row, ["ssn"], False, SECRET_KEY, allow_plaintext=False) == {
        "ssn": "1", "other": None, "list": [{"ssn": None}],
    }


def test_a_value_with_a_ciphertext_prefix_that_does_not_decrypt_is_returned_as_text_with_one_warning(caplog):
    """F4"""
    stored = process_crypto_fields({"ssn": "1"}, ["ssn"], True, SECRET_KEY)
    poisoned = ["vs2:hello", stored["ssn"] + "x", "vs2:", "gcm:", "gcm:enc:AAAA:AAAA:AAAA:AAAA", "vs2:s:AAAA:AAAA:AAAA:AAAA"]
    rows = {"list": [{"ssn": value} for value in poisoned] + [stored]}

    with caplog.at_level(logging.ERROR, logger="VibeShield"):
        shown = process_crypto_fields(rows, ["ssn"], False, SECRET_KEY)
    assert [row["ssn"] for row in shown["list"]] == poisoned + ["1"]
    assert len(caplog.records) == 1
    message = caplog.records[0].getMessage()
    assert '"ssn" (6)' in message
    assert all(value not in message for value in poisoned if len(value) > 5)

    for value in poisoned:
        run = lambda: process_crypto_fields({"ssn": value}, ["ssn"], False, SECRET_KEY, allow_plaintext=False)  # noqa: E731
        assert code_of(run) == ("legacy_not_allowed" if value.startswith("gcm:") else "malformed_ciphertext")
    run = lambda: process_crypto_fields(stored, ["ssn"], False, OTHER_KEY, allow_plaintext=False)  # noqa: E731
    assert code_of(run) == "decryption_failed"
    # Yanlış anahtarla: düz metin asla dönmez, şifreli metin olduğu gibi kalır.
    assert process_crypto_fields(stored, ["ssn"], False, OTHER_KEY) == stored


def test_decrypt_mode_legacy_ciphertexts_are_opt_in():
    legacy_digits = next(entry for entry in VECTORS["legacy"]["valid"] if entry["value"] == "123")
    row = {"ssn": legacy_digits["ciphertext"]}
    assert same(process_crypto_fields(row, ["ssn"], False, VECTORS["secret"], allow_legacy_ciphertext=True), {"ssn": "123"})
    assert process_crypto_fields(row, ["ssn"], False, VECTORS["secret"]) == row
    run = lambda: process_crypto_fields(row, ["ssn"], False, VECTORS["secret"], allow_plaintext=False)  # noqa: E731
    assert code_of(run) == "legacy_not_allowed"


@pytest.mark.parametrize("fields", ["ssn", ["ssn", 5], [""], None, 5, b"ssn"],
                         ids=["a str", "a non-str entry", "an empty name", "None", "a number", "bytes"])
def test_rejects_an_invalid_field_list(fields):
    with pytest.raises(TypeError):
        process_crypto_fields({"ssn": "x"}, fields, True, SECRET_KEY)


def test_rejects_invalid_options_instead_of_ignoring_them():
    with pytest.raises(TypeError):
        process_crypto_fields({"ssn": "x"}, ["ssn"], False, SECRET_KEY, allow_plaintext="no")
    with pytest.raises(TypeError):
        process_crypto_fields({"ssn": "x"}, ["ssn"], False, SECRET_KEY, allow_legacy_ciphertext=0)
    with pytest.raises(TypeError):
        process_crypto_fields({"ssn": "x"}, ["ssn"], False, SECRET_KEY, allow_plain_text=False)
    with pytest.raises(TypeError):
        process_crypto_fields({"ssn": "x"}, ["ssn"], False, SECRET_KEY, 3)  # the old positional `depth`
    with pytest.raises(TypeError):
        process_crypto_fields({"ssn": "x"}, ["ssn"], "yes", SECRET_KEY)


# ---------------------------------------------------------------------------
# HMAC helpers (K-04 / G-33)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("entry", VECTORS["hmac"], ids=ids(VECTORS["hmac"]))
def test_hmac_matches_the_shared_vector(entry):
    assert generate_hmac(entry["data"], entry["secret"]) == entry["signature"]
    assert generate_hmac(entry["data"].encode("utf-8"), entry["secret"].encode("utf-8")) == entry["signature"]
    assert verify_hmac(entry["data"], entry["signature"], entry["secret"]) is True
    assert verify_hmac(entry["data"], entry["signature"].upper(), entry["secret"]) is True


def test_hmac_accepts_exactly_64_hex_characters_and_nothing_else():
    data = "payload"
    signature = generate_hmac(data, SECRET_KEY)
    assert len(signature) == 64 and signature == signature.lower()
    at = next(index for index, char in enumerate(signature) if char in "abcdef")
    mixed = signature[:at] + signature[at].upper() + signature[at + 1:]
    malformed = [
        signature + "ZZ-anything", signature + "a", signature + "00", signature[:63], signature[:62], signature[:8], "",
        " " + signature, signature + "\n", "0x" + signature[2:], mixed, signature[:63] + "g", signature[:63] + "٣",
        None, 123, bytes.fromhex(signature), [signature],
    ]
    for candidate in malformed:
        assert verify_hmac(data, candidate, SECRET_KEY) is False


def test_hmac_rejects_a_signature_with_one_flipped_bit():
    signature = generate_hmac("payload", SECRET_KEY)
    last = "1" if signature[-1] == "0" else "0"
    assert verify_hmac("payload", signature[:63] + last, SECRET_KEY) is False


@pytest.mark.parametrize("data, secret", [
    ("data", ""), ("data", None), ("data", 5), (None, "secret"), ({"a": 1}, "secret"), ("a\ud800", "secret"),
], ids=["empty secret", "None secret", "numeric secret", "None data", "dict data", "lone surrogate in data"])
def test_hmac_raises_for_unusable_input(data, secret):
    with pytest.raises(VibeShieldCryptoError):
        generate_hmac(data, secret)
    with pytest.raises(VibeShieldCryptoError):
        verify_hmac(data, "a" * 64, secret)


# ---------------------------------------------------------------------------
# Password hashing (K-04 / G-32)
# ---------------------------------------------------------------------------

PASSWORDS = VECTORS["password"]


def test_password_hash_format():
    first = hash_password("pw", iterations=FAST)
    second = hash_password("pw", iterations=FAST)
    parts = first.split("$")
    assert len(parts) == 4 and parts[0] == "pbkdf2-sha512" and parts[1] == "100000"
    assert len(base64.b64decode(parts[2])) == 16
    assert len(base64.b64decode(parts[3])) == 64
    assert first != second
    assert verify_password("pw", first) and verify_password("pw", second) and verify_password(b"pw", first)


@pytest.mark.parametrize("entry", PASSWORDS["valid"], ids=ids(PASSWORDS["valid"]))
def test_verifies_the_shared_password_vector(entry):
    assert verify_password(entry["password"], entry["hash"]) is True
    assert verify_password(entry["password"] + " ", entry["hash"]) is False
    assert needs_rehash(entry["hash"]) is entry["needsRehash"]


@pytest.mark.parametrize("entry", PASSWORDS["invalid"], ids=ids(PASSWORDS["invalid"]))
def test_rejects_invalid_stored_hash(entry):
    started = time.perf_counter()
    assert verify_password(entry["password"], entry["hash"]) is False
    assert asyncio.run(verify_password_async(entry["password"], entry["hash"])) is False
    assert time.perf_counter() - started < 5


def test_a_huge_iteration_count_is_rejected_without_deriving_anything():
    _, _, salt, digest = PASSWORDS["valid"][0]["hash"].split("$")
    started = time.perf_counter()
    for iterations in ("10000001", "4294967295", "99999999", "9" * 300):
        assert verify_password("x", f"pbkdf2-sha512${iterations}${salt}${digest}") is False
    assert time.perf_counter() - started < 0.05


def test_verify_password_never_raises_for_malformed_input():
    good = PASSWORDS["valid"][0]
    for stored in (None, 5, {}, [], "x" * 100_000, good["hash"] + "$" * 5000, "pbkdf2-sha512$١٠٠٠٠٠$a$b"):
        assert verify_password(good["password"], stored) is False
    for candidate in (None, 5, {}, "a\ud800"):
        assert verify_password(candidate, good["hash"]) is False


def test_verifies_old_hashes_of_this_language_only():
    own = PASSWORDS["legacy"]["python"]
    other = PASSWORDS["legacy"]["typescript"]
    assert verify_password(own["password"], own["hash"]) is True
    assert verify_password("wrong", own["hash"]) is False
    assert needs_rehash(own["hash"]) is True
    # TypeScript eski biçimde tuzun onaltılık metnini kullanıyordu: o özetler burada doğrulanmaz (belgelenmiştir).
    assert verify_password(other["password"], other["hash"]) is False


def test_needs_rehash():
    weak = hash_password("pw", iterations=FAST)
    assert needs_rehash(weak) is True
    assert needs_rehash(weak, iterations=FAST) is False
    assert needs_rehash(weak, iterations=100_001) is True
    assert needs_rehash("not a hash") is True
    assert needs_rehash(None) is True
    assert needs_rehash(hash_password("pw")) is False


@pytest.mark.parametrize("iterations", [99_999, 0, 10_000_001, 150_000.5, float("nan"), "210000", True],
                         ids=["below the minimum", "zero", "above the maximum", "fraction", "NaN", "str", "bool"])
def test_rejects_invalid_iterations(iterations):
    assert code_of(lambda: hash_password("pw", iterations=iterations)) == "invalid_password_options"
    assert code_of(lambda: needs_rehash("x", iterations=iterations)) == "invalid_password_options"
    assert code_of(lambda: asyncio.run(hash_password_async("pw", iterations=iterations))) == "invalid_password_options"
    with pytest.raises(TypeError):
        hash_password("pw", 210_000)  # keyword-only


@pytest.mark.parametrize("password", ["", None, 12345, "pw\ud800"], ids=["empty", "None", "number", "lone surrogate"])
def test_refuses_to_hash_an_unusable_password(password):
    assert code_of(lambda: hash_password(password, iterations=FAST)) == "invalid_input"
    assert code_of(lambda: asyncio.run(hash_password_async(password, iterations=FAST))) == "invalid_input"


def test_passwords_are_capped_at_4096_bytes():
    """F11"""
    longest = "a" * 4096
    hashed = hash_password(longest, iterations=FAST)
    assert verify_password(longest, hashed) is True
    for too_long in ("a" * 4097, "ş" * 2049, bytes(4097), "a" * 5_000_000):
        assert code_of(lambda: hash_password(too_long, iterations=FAST)) == "invalid_input"
        assert code_of(lambda: asyncio.run(hash_password_async(too_long, iterations=FAST))) == "invalid_input"
        assert verify_password(too_long, hashed) is False
        assert asyncio.run(verify_password_async(too_long, hashed)) is False
    # PBKDF2-HMAC, 128 bayttan uzun parolayı SHA-512 özetiyle değiştirir (belgelenmiştir).
    long = "p" * 200
    assert verify_password(hashlib.sha512(long.encode()).digest(), hash_password(long, iterations=FAST)) is True


@pytest.mark.asyncio
async def test_async_variants_do_not_block_the_event_loop():
    ticks = 0

    async def ticker():
        nonlocal ticks
        while True:
            await asyncio.sleep(0.001)
            ticks += 1

    task = asyncio.create_task(ticker())
    hashed = await hash_password_async("pässwörd", iterations=400_000)
    verified = await verify_password_async("pässwörd", hashed)
    task.cancel()
    assert ticks > 0
    assert verified is True
    assert hashed.startswith("pbkdf2-sha512$400000$")
    assert verify_password("pässwörd", hashed) is True
    assert await verify_password_async("wrong", hashed) is False
    assert await verify_password_async("pässwörd", hash_password("pässwörd", iterations=FAST)) is True


# ---------------------------------------------------------------------------
# decrypt_json_text: lossless decryption inside a JSON document (F5)
# ---------------------------------------------------------------------------

def _settings(**options):
    return resolve_field_crypto_settings(["ssn", "card"], SECRET_KEY, **options)


def _enc(value, field="ssn"):
    return encrypt_aes(value, SECRET_KEY, context=field)


def test_json_text_is_returned_as_is_when_nothing_is_decrypted():
    documents = [
        '{"constructor":1,"prototype":2,"__proto__":{"a":1},"big":12345678901234567890,"huge":1e999,"z":1,"a":2}',
        '{ "ssn" : "123-45-6789" ,\n "card":4111, "dup":1, "dup":2 }',
        "[]",
        '"vs2:s:just a string"',
        '{"note":"vs2:s:AAAA","other":"gcm:x"}',
        "12345678901234567890",
    ]
    for text in documents:
        assert decrypt_json_text(text, _settings()) == (text, 0, 0)


def test_json_text_replaces_only_the_decrypted_literals():
    quoted = 'ş "quoted" \\ 🔐'
    other = _enc("other")
    template = (
        '{ "__proto__": {"x": 1}, "constructor": "c", "big": 12345678901234567890, "huge": -1e999,\n\t"ssn": %s, '
        '"z": [ {"card":%s, "s\\u0073n" : %s} ], "ssn2": "' + other + '", "a": 0.10 }'
    )
    text = template % (json.dumps(_enc("123")), json.dumps(_enc({"n": 4111, "tags": ["a"]}, "card")), json.dumps(_enc(quoted)))
    result = decrypt_json_text(text, _settings())
    assert result.decrypted == 3
    assert result.text == template % ('"123"', '{"n":4111,"tags":["a"]}', json.dumps(quoted, ensure_ascii=False))


def test_json_text_does_not_look_inside_non_string_field_values_or_strings():
    inner = _enc("inner")
    text = json.dumps({"ssn": {"ssn": inner}, "card": [inner], "note": json.dumps({"ssn": inner}), "list": [{"ssn": inner}]})
    result = decrypt_json_text(text, _settings())
    assert result.decrypted == 1
    assert result.text == text.replace('[{"ssn": "%s"}]' % inner, '[{"ssn": "inner"}]')


def test_json_text_agrees_with_process_crypto_fields():
    data = {"id": 1, "ssn": _enc("123"), "rows": [{"ssn": _enc(5), "card": _enc(None, "card"), "name": "Ada"}, {"ssn": "plain", "card": None}]}
    result = decrypt_json_text(json.dumps(data), _settings())
    assert same(json.loads(result.text), process_crypto_fields(data, ["ssn", "card"], False, SECRET_KEY))
    assert result.decrypted == 3


def test_json_text_is_none_for_text_that_is_not_json():
    one = _enc("1")
    for text in ("not json vs2:", '{"ssn":"vs2:', '{"ssn":"%s"' % one, '{"ssn":"%s",}' % one):
        assert decrypt_json_text(text, _settings()) is None
    # Önek taşımayan metin hiç ayrıştırılmaz: çözülecek bir şey yoktur.
    for text in ("", "not json", '{"ssn":'):
        assert decrypt_json_text(text, _settings()) == (text, 0, 0)
        assert decrypt_json_text(text, _settings(allow_plaintext=False)) is None


def test_json_text_strict_mode():
    strict = _settings(allow_plaintext=False)
    text = '{"ssn":"%s","card":null,"x":[{"ssn":null}]}' % _enc("1")
    assert decrypt_json_text(text, strict).text == '{"ssn":"1","card":null,"x":[{"ssn":null}]}'
    for text, code in (
        ('{"ssn":"plain"}', "plaintext_not_allowed"),
        ('{"a":[{"ssn":5}]}', "plaintext_not_allowed"),
        ('{"ssn":{"a":1}}', "plaintext_not_allowed"),
        ('{"ssn":[null]}', "plaintext_not_allowed"),
        ('{"ssn":"vs2:hello"}', "malformed_ciphertext"),
        ('{"ssn":"%s"}' % _enc("1", "card"), "decryption_failed"),
    ):
        assert code_of(lambda: decrypt_json_text(text, strict)) == code


def test_json_text_lenient_mode_counts_undecryptable_values(caplog):
    good = _enc("1")
    text = '[{"ssn":"vs2:hello"},{"ssn":"%s"},{"ssn":"%s"}]' % (good, _enc("x", "card"))
    with caplog.at_level(logging.ERROR, logger="VibeShield"):
        result = decrypt_json_text(text, _settings())
    assert result.text == text.replace(good, "1")
    assert (result.decrypted, result.undecryptable) == (1, 2)
    assert len(caplog.records) == 1


def test_json_text_nesting_beyond_the_limit_is_a_crypto_error():
    """F9"""
    cipher = _enc("1")
    for depth in (300, 5000):
        deep = "[" * depth + '{"ssn":"%s"}' % cipher + "]" * depth
        assert code_of(lambda: decrypt_json_text(deep, _settings())) == "nesting_too_deep"
    fine = "[" * 200 + '{"ssn":"%s"}' % cipher + "]" * 200
    assert decrypt_json_text(fine, _settings()).decrypted == 1


def test_json_text_is_linear_on_large_and_hostile_documents():
    row = '{"ssn":"%s","name":"Ada","n":12345678901234567890}' % _enc("123-45-6789")
    big = "[" + ",".join([row] * 20_000) + "]"
    hostile = [
        '{"ssn":"%svs2:"}' % ("\\\\" * 500_000),
        '{"a":"vs2:","b":%s%s,"c":"%s"}' % ("[" * 200, "]" * 200, "x" * 1_000_000),
        '{"ssn":%s1%s,"vs2:":1}' % ('[{"a":' * 100, "}]" * 100),
    ]
    started = time.perf_counter()
    assert decrypt_json_text(big, _settings()).decrypted == 20_000
    for text in hostile:
        assert decrypt_json_text(text, _settings()).decrypted == 0
    assert time.perf_counter() - started < 10
