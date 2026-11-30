"""
`format` kuralları için metin denetleyicileri.

Her denetleyici doğrusal zamanda çalışır (geri izlemeli regex yok) ve TypeScript
tarafındaki `formats.ts` ile birebir aynı kararı verir; ortak vektörler
`test-vectors/schema-validator.json` içindedir.

Tüm desenler `fullmatch` ile ve ASCII sınıflarıyla (`[0-9]`) yazılır: `$` sondaki satır
sonunu, `\\d` ise ASCII dışı rakamları kabul ederdi.
"""

import re
from typing import Callable, Dict

# Boşluk ve kontrol karakterleri açıkça sayılır: `\s` JS ve Python'da farklı kümelerdir.
# Görünmez / yön değiştiren / tam genişlikli karakterler de yasaktır: adresin göründüğünden farklı
# okunmasına yol açarlar (sıfır genişlik U+200B–200F, çift yönlü denetimler U+202A–202E,
# U+2060–2064, yumuşak tire U+00AD, tam genişlikli biçimler U+FF00–FFEF). Eşi olmayan vekil
# kod noktaları (U+D800–DFFF) geçerli metin değildir.
_WHITESPACE_AND_CONTROL = (
    "\\u0000-\\u0020\\u007f-\\u00a0\\u00ad\\u1680\\u2000-\\u200f\\u2028-\\u202f\\u205f-\\u2064\\u3000"
    "\\ud800-\\udfff\\ufeff\\uff00-\\uffef"
)

_EMAIL_FORBIDDEN_LOCAL = re.compile(f'[{_WHITESPACE_AND_CONTROL}@"(),:;<>\\[\\]\\\\]')
_DNS_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_TOP_LEVEL_LABEL = re.compile(r"[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_IPV4_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
_IPV4 = re.compile(rf"{_IPV4_OCTET}(?:\.{_IPV4_OCTET}){{3}}")
_IPV6_GROUP = re.compile(r"[0-9a-fA-F]{1,4}")
_PHONE = re.compile(r"\+?[1-9][0-9]{6,14}")
_DATE = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})"
    r"(?:T([0-9]{2}):([0-9]{2})(?::([0-9]{2})(?:\.[0-9]{1,9})?)?(?:Z|[+-]([0-9]{2}):?([0-9]{2}))?)?"
)
_URL_SCHEME = re.compile(r"https?://", re.IGNORECASE)
_URL_FORBIDDEN = re.compile(f'[{_WHITESPACE_AND_CONTROL}"<>\\\\^`{{|}}]')
_URL_BAD_PERCENT = re.compile(r"%(?![0-9a-fA-F]{2})")
_URL_AUTHORITY_END = re.compile(r"[/?#]")
_URL_HOST_CHAR = "A-Za-z0-9¡-\U0010ffff"
_URL_HOST_LABEL = re.compile(f"[{_URL_HOST_CHAR}](?:[{_URL_HOST_CHAR}-]*[{_URL_HOST_CHAR}])?")
_PORT = re.compile(r"[0-9]{1,5}")

_MAX_EMAIL_LENGTH = 254
_MAX_EMAIL_LOCAL_LENGTH = 64
_MAX_HOSTNAME_LENGTH = 253
_MAX_URL_LENGTH = 2048
_MAX_IPV6_LENGTH = 45


def _is_hostname(host: str, label_pattern: "re.Pattern") -> bool:
    if not host or len(host) > _MAX_HOSTNAME_LENGTH:
        return False
    return all(label_pattern.fullmatch(label) for label in host.split("."))


def is_email(value: str) -> bool:
    """Tek `@`, noktayla başlamayan/bitmeyen yerel kısım, en az iki etiketli ASCII alan adı."""
    if len(value) > _MAX_EMAIL_LENGTH:
        return False
    at = value.rfind("@")
    if at < 1:
        return False
    local, domain = value[:at], value[at + 1:]
    if len(local) > _MAX_EMAIL_LOCAL_LENGTH or _EMAIL_FORBIDDEN_LOCAL.search(local):
        return False
    if local.startswith(".") or local.endswith(".") or ".." in local:
        return False
    labels = domain.split(".")
    return len(labels) >= 2 and _is_hostname(domain, _DNS_LABEL) and bool(_TOP_LEVEL_LABEL.fullmatch(labels[-1]))


def is_uuid(value: str) -> bool:
    """Sürümden bağımsız 8-4-4-4-12 biçimi (nil ve v7 dahil)."""
    return bool(_UUID.fullmatch(value))


def is_ipv4(value: str) -> bool:
    """Noktalı onluk, baştaki sıfır yok (sekizlik yorum belirsizliğini önler)."""
    return len(value) <= 15 and bool(_IPV4.fullmatch(value))


def _count_ipv6_groups(part: str, allow_ipv4_tail: bool) -> int:
    if part == "":
        return 0
    groups = part.split(":")
    count = 0
    for index, group in enumerate(groups):
        if allow_ipv4_tail and index == len(groups) - 1 and "." in group:
            if not is_ipv4(group):
                return -1
            count += 2
        elif _IPV6_GROUP.fullmatch(group):
            count += 1
        else:
            return -1
    return count


def is_ipv6(value: str) -> bool:
    """Tam ve `::` ile sıkıştırılmış biçimler, sonda gömülü IPv4 dahil. Bölge kimliği (`%eth0`) kabul edilmez."""
    if len(value) < 2 or len(value) > _MAX_IPV6_LENGTH:
        return False
    compression = value.find("::")
    if compression != -1 and value.find("::", compression + 1) != -1:
        return False
    if compression == -1:
        return _count_ipv6_groups(value, True) == 8
    head = _count_ipv6_groups(value[:compression], False)
    tail = _count_ipv6_groups(value[compression + 2:], True)
    return head != -1 and tail != -1 and head + tail <= 7


def is_phone(value: str) -> bool:
    """Ülke koduyla birlikte 7–15 hane (E.164), isteğe bağlı `+`."""
    return len(value) <= 16 and bool(_PHONE.fullmatch(value))


def _days_in_month(year: int, month: int) -> int:
    if month == 2:
        return 29 if (year % 4 == 0 and year % 100 != 0) or year % 400 == 0 else 28
    return 30 if month in (4, 6, 9, 11) else 31


def is_date(value: str) -> bool:
    """`YYYY-MM-DD` ya da `YYYY-MM-DDTHH:MM[:SS[.fff]][Z|±HH:MM]`; takvimde olmayan günler reddedilir."""
    if len(value) > 40:
        return False
    match = _DATE.fullmatch(value)
    if not match:
        return False
    year, month, day = int(match.group(1)), int(match.group(2)), int(match.group(3))
    if year < 1 or month < 1 or month > 12 or day < 1 or day > _days_in_month(year, month):
        return False
    if match.group(4) is None:
        return True
    if int(match.group(4)) > 23 or int(match.group(5)) > 59:
        return False
    if match.group(6) is not None and int(match.group(6)) > 59:
        return False
    return match.group(7) is None or (int(match.group(7)) <= 23 and int(match.group(8)) <= 59)


def is_url(value: str) -> bool:
    """
    Yalnızca http/https. Boşluk, kontrol karakteri, tırnak ve köşeli ayraç içeremez;
    kullanıcı bilgisi (`user:pass@`) taşıyan adresler reddedilir.
    """
    if len(value) > _MAX_URL_LENGTH or not _URL_SCHEME.match(value):
        return False
    if _URL_FORBIDDEN.search(value) or _URL_BAD_PERCENT.search(value):
        return False

    rest = value[value.index("//") + 2:]
    authority_end = _URL_AUTHORITY_END.search(rest)
    authority = rest[:authority_end.start()] if authority_end else rest
    if "@" in authority:
        return False

    host, port = authority, ""
    if authority.startswith("["):
        close = authority.find("]")
        if close == -1:
            return False
        host, after = authority[1:close], authority[close + 1:]
        if after != "" and not after.startswith(":"):
            return False
        port = after[1:]
        if after != "" and port == "":
            return False
        if not is_ipv6(host):
            return False
    else:
        colon = authority.find(":")
        if colon != -1:
            host, port = authority[:colon], authority[colon + 1:]
            if port == "":
                return False
        if not _is_hostname(host, _URL_HOST_LABEL):
            return False
    return port == "" or (bool(_PORT.fullmatch(port)) and int(port) <= 65535)


FORMAT_VALIDATORS: Dict[str, Callable[[str], bool]] = {
    "email": is_email,
    "uuid": is_uuid,
    "url": is_url,
    "ipv4": is_ipv4,
    "ipv6": is_ipv6,
    "date": is_date,
    "phone": is_phone,
}
