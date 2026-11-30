"""
VibeShield CORS origin parsing.

Origin metinleri düzenli ifadeyle "benzetilmez", ayrıştırılır: şema, host ve port ayrı ayrı
doğrulanır. Aynı ayrıştırıcı hem yapılandırmadaki girdileri hem de istekle gelen `Origin`
başlığını işler; karşılaştırma her zaman kanonik biçim üzerinden yapılır (ham metinde
alt dizgi / son ek araması yapılmaz).
"""

import re
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple, Union

from .ip_literal import format_ipv6, parse_canonical_ipv4, parse_ipv6

# Rejection codes: whitespace, null, scheme, path, host, port, ip-form, wildcard-position, wildcard-suffix


@dataclass(frozen=True)
class ParsedOrigin:
    scheme: str
    # Lower-case host; for a subdomain wildcard this is the part after `*.`. IPv6 without brackets.
    host: str
    # `None` when the port is the scheme default.
    port: Optional[int]
    host_kind: str  # "name" | "ipv4" | "ipv6"
    # Address bytes/groups for IP literals.
    address: Optional[Tuple[int, ...]]
    wildcard: bool


# Multi-label public suffixes under which anyone can register a name. A subdomain wildcard
# whose base is one of these (or any single label, i.e. a TLD) would match attacker domains.
# Tam Public Suffix List gömülmez (ek bağımlılık yok); yaygın olanlar yeterli bir güvenlik ağıdır.
PUBLIC_SUFFIXES: Tuple[str, ...] = (
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk",
    "com.tr", "org.tr", "net.tr", "gov.tr", "edu.tr", "gen.tr", "web.tr",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "org.nz", "net.nz",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "co.kr", "or.kr",
    "co.in", "net.in", "org.in", "firm.in", "gen.in", "ind.in",
    "com.br", "net.br", "org.br",
    "com.cn", "net.cn", "org.cn",
    "com.mx", "com.ar", "com.co", "com.sg", "com.hk", "com.tw", "com.my", "com.ph", "com.vn",
    "co.za", "org.za", "co.il", "co.id", "co.ke",
    "com.ua", "com.pl", "com.ru", "com.eg", "com.sa", "com.ng", "com.pk",
    "github.io", "gitlab.io", "vercel.app", "netlify.app", "herokuapp.com", "pages.dev", "workers.dev",
    "web.app", "firebaseapp.com", "appspot.com", "azurewebsites.net", "azurestaticapps.net",
    "cloudfront.net", "amazonaws.com", "elasticbeanstalk.com", "cloudapp.net", "windows.net",
    "onrender.com", "fly.dev", "glitch.me", "repl.co", "replit.app", "replit.dev", "surge.sh", "now.sh",
    "blogspot.com", "wordpress.com", "ngrok.io", "ngrok.app", "ngrok-free.app", "trycloudflare.com",
    "railway.app", "deno.dev", "supabase.co", "myshopify.com", "r2.dev",
)

# Shared hosting namespaces where every deeper level is also handed out to customers.
_SHARED_NAMESPACES = ("amazonaws.com", "elasticbeanstalk.com", "cloudapp.net", "windows.net")

# Host names (and every subdomain of them) that always mean "this machine / this network".
_LOCAL_HOST_NAMES = (
    "localhost", "local", "localdomain", "internal", "lan", "home.arpa", "test",
    # Herkese açık DNS'te 127.0.0.1'e çözülen yaygın adlar.
    "localtest.me", "lvh.me", "vcap.me", "lacolhost.com", "localho.st", "nip.io", "sslip.io", "xip.io",
)

_PUBLIC_SUFFIX_SET = frozenset(PUBLIC_SUFFIXES)
_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_PORT = re.compile(r"[1-9][0-9]{0,4}\Z")
_NUMERIC_LABEL = re.compile(r"(?:[0-9]+|0x[0-9a-f]*)\Z")
_FORBIDDEN_AFTER_SCHEME = ("/", "?", "#", "@", "\\")
_DEFAULT_PORTS = {"http": 80, "https": 443}
_ASCII_LOWER = {code: code + 32 for code in range(ord("A"), ord("Z") + 1)}


def _ascii_lower_case(text: str) -> str:
    # `str.lower` ASCII dışı harfleri de dönüştürür (ör. "İ"); TypeScript ile aynı sonucu vermek
    # için yalnızca A-Z çevrilir. ASCII dışı karakterler zaten daha önce reddedilmiştir.
    return text.translate(_ASCII_LOWER)


def _has_suffix(host: str, suffix: str) -> bool:
    return host == suffix or host.endswith("." + suffix)


def parse_origin(text: str) -> Union[ParsedOrigin, str]:
    """
    Parses `scheme://host[:port]`, `scheme://*.host[:port]` or the bare `*.host[:port]` form (https).
    Returns a `ParsedOrigin`, or the rejection code as a string.
    """
    if len(text) == 0 or len(text) > 2048:
        return "host"
    for character in text:
        code = ord(character)
        if code <= 0x20 or code == 0x7F:
            return "whitespace"
        if code > 0x7E:
            return "host"

    lower = _ascii_lower_case(text)
    if lower == "null":
        return "null"

    if lower.startswith("https://"):
        scheme, rest = "https", lower[8:]
    elif lower.startswith("http://"):
        scheme, rest = "http", lower[7:]
    elif lower.startswith("*."):
        scheme, rest = "https", lower
    else:
        return "scheme"
    if any(character in rest for character in _FORBIDDEN_AFTER_SCHEME):
        return "path"

    port_text: Optional[str] = None
    bracketed = False
    if rest.startswith("["):
        close = rest.find("]")
        if close == -1:
            return "host"
        bracketed = True
        host = rest[1:close]
        after = rest[close + 1:]
        if after != "":
            if not after.startswith(":"):
                return "host"
            port_text = after[1:]
    else:
        colon = rest.find(":")
        if colon == -1:
            host = rest
        else:
            host, port_text = rest[:colon], rest[colon + 1:]

    port: Optional[int] = None
    if port_text is not None:
        if not _PORT.match(port_text):
            return "host" if ":" in port_text else "port"
        value = int(port_text)
        if value > 65535:
            return "port"
        port = None if value == _DEFAULT_PORTS[scheme] else value

    if bracketed:
        groups = parse_ipv6(host)
        if groups is None:
            return "host"
        return ParsedOrigin(scheme, format_ipv6(groups), port, "ipv6", tuple(groups), False)

    wildcard = False
    if host.startswith("*."):
        wildcard = True
        host = host[2:]
    if "*" in host:
        return "wildcard-position"
    if host == "" or len(host) > 253:
        return "host"

    labels = host.split(".")
    if _NUMERIC_LABEL.match(labels[-1]):
        # Tarayıcılar sayıyla biten host'u IPv4 olarak çözer ve Origin başlığına kanonik biçimi yazar;
        # `127.1` ya da `2130706433` hiçbir gerçek istekle eşleşmez ama niyeti gizler.
        octets = parse_canonical_ipv4(host)
        if octets is None or wildcard:
            return "ip-form"
        return ParsedOrigin(scheme, host, port, "ipv4", tuple(octets), False)
    if not all(_HOST_LABEL.match(label) for label in labels):
        return "host"

    if wildcard and (
        len(labels) < 2 or host in _PUBLIC_SUFFIX_SET or any(_has_suffix(host, name) for name in _SHARED_NAMESPACES)
    ):
        return "wildcard-suffix"
    return ParsedOrigin(scheme, host, port, "name", None, wildcard)


def serialize_origin(origin: ParsedOrigin) -> str:
    """`scheme://host[:port]` exactly as a browser serialises it."""
    host = f"[{origin.host}]" if origin.host_kind == "ipv6" else origin.host
    return f"{origin.scheme}://{host}" + ("" if origin.port is None else f":{origin.port}")


def _is_local_ipv4(octets: Sequence[int]) -> bool:
    first, second = octets[0], octets[1]
    return (
        first == 0
        or first == 10
        or first == 127
        or (first == 169 and second == 254)
        or (first == 172 and 16 <= second <= 31)
        or (first == 192 and second == 168)
        or (first == 100 and 64 <= second <= 127)
    )


def _is_local_ipv6(groups: Sequence[int]) -> bool:
    leading_zeros = all(group == 0 for group in groups[:5])
    if leading_zeros and groups[5] == 0 and groups[6] == 0 and groups[7] <= 1:
        return True  # :: ve ::1
    if leading_zeros and groups[5] == 0xFFFF:
        return _is_local_ipv4([groups[6] >> 8, groups[6] & 0xFF, groups[7] >> 8, groups[7] & 0xFF])
    return (groups[0] & 0xFE00) == 0xFC00 or (groups[0] & 0xFFC0) == 0xFE80


def is_local_origin(origin: ParsedOrigin) -> bool:
    """
    Loopback / private-network classification by address, not by substring:
    IP literals in loopback, private, link-local or CGNAT ranges, `localhost`-family names,
    well-known loopback DNS names and single-label intranet names.
    """
    if origin.host_kind == "ipv4":
        return _is_local_ipv4(origin.address or ())
    if origin.host_kind == "ipv6":
        return _is_local_ipv6(origin.address or ())
    if "." not in origin.host:
        return True
    return any(_has_suffix(origin.host, name) for name in _LOCAL_HOST_NAMES)
