"""
VibeShield CORS origin parsing.

Origin metinleri düzenli ifadeyle "benzetilmez", ayrıştırılır: şema, host ve port ayrı ayrı
doğrulanır. Aynı ayrıştırıcı hem yapılandırmadaki girdileri hem de istekle gelen `Origin`
başlığını işler; karşılaştırma her zaman kanonik biçim üzerinden yapılır (ham metinde
alt dizgi / son ek araması yapılmaz).
"""

import re
from dataclasses import dataclass
from typing import Optional, Sequence, Tuple, Union

from .ip_classifier import format_ipv6, parse_canonical_ipv4, parse_ipv6

# Rejection codes: whitespace, null, scheme, path, host, underscore, port, ip-form,
# wildcard-position, wildcard-suffix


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


# Subdomain wildcards must not cover a name space in which anyone can register a host.
# Tam Public Suffix List gömülmez (ek bağımlılık yok); aşağıdaki üç kural seçilmiş bir sezgidir:
# yaygın olanları yakalar, listede olmayan bir son eki kanıtlamaz. İki dildeki listelerin aynı
# olduğu `test-vectors/cors.json` ile sınanır.

# Registry suffixes: a wildcard directly under one of these is an error (`*.co.uk`), a deeper one is fine.
REGISTRY_SUFFIXES: Tuple[str, ...] = (
    "me.uk", "ltd.uk", "plc.uk", "sch.uk", "nhs.uk", "police.uk",
    "gen.tr", "web.tr", "k12.tr", "bel.tr", "pol.tr", "av.tr", "dr.tr", "bbs.tr", "name.tr", "tel.tr", "info.tr", "biz.tr", "tv.tr",
    "firm.in", "gen.in", "ind.in", "nic.in", "res.in",
    "id.au", "asn.au", "geek.nz", "school.nz", "maori.nz",
    "gr.jp", "ad.jp", "ed.jp", "lg.jp", "re.kr", "pe.kr",
    "eu.org", "uk.com", "us.com", "eu.com", "de.com", "gb.com", "br.com", "cn.com", "jpn.com", "ru.com", "sa.com", "za.com",
    "gb.net", "uk.net", "se.net", "in.net", "us.org",
    "com.de", "co.com",
)

# Second-level labels that registries use under two-letter country codes
# (`co.uk`, `com.tr`, `net.au`, `or.jp`, `gov.in`, ...): `<label>.<cc>` is always a public suffix.
GENERIC_SECOND_LEVEL_LABELS: Tuple[str, ...] = ("co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "mil")

# Hosting platforms that hand out names at this suffix AND below it (`*.a.run.app`, `*.s3.amazonaws.com`).
HOSTING_SUFFIXES: Tuple[str, ...] = (
    "github.io", "github.dev", "githubusercontent.com", "githubpreview.dev", "gitlab.io", "gitpod.io", "codesandbox.io", "csb.app",
    "stackblitz.io", "webcontainer.io", "glitch.me", "repl.co", "replit.app", "replit.dev", "lovable.app", "bolt.host",
    "vercel.app", "vercel.dev", "now.sh", "netlify.app", "netlify.com", "pages.dev", "workers.dev", "r2.dev", "trycloudflare.com",
    "herokuapp.com", "herokudns.com", "onrender.com", "fly.dev", "railway.app", "deno.dev", "surge.sh", "ondigitalocean.app",
    "web.app", "firebaseapp.com", "firebaseio.com", "appspot.com", "run.app", "cloudfunctions.net", "googleusercontent.com",
    "azurewebsites.net", "azurestaticapps.net", "azureedge.net", "azurefd.net", "cloudapp.net", "cloudapp.azure.com", "windows.net",
    "cloudfront.net", "amazonaws.com", "elasticbeanstalk.com", "amplifyapp.com", "awsapprunner.com", "on.aws",
    "ngrok.io", "ngrok.app", "ngrok.dev", "ngrok-free.app", "ngrok-free.dev", "loca.lt", "serveo.net",
    "supabase.co", "myshopify.com", "hf.space", "streamlit.app", "webflow.io", "wixsite.com", "wordpress.com", "blogspot.com",
    "duckdns.org", "dyndns.org", "no-ip.org", "nip.io", "sslip.io",
)

# Host names (and every subdomain of them) that always mean "this machine / this network".
_LOCAL_HOST_NAMES = (
    "localhost", "local", "localdomain", "internal", "intranet", "private", "corp", "home", "lan", "home.arpa",
    "test", "invalid", "example",
    # Herkese açık DNS'te 127.0.0.1'e çözülen yaygın adlar.
    "localtest.me", "lvh.me", "vcap.me", "lacolhost.com", "localho.st", "nip.io", "sslip.io", "xip.io",
)

_REGISTRY_SUFFIX_SET = frozenset(REGISTRY_SUFFIXES)
_GENERIC_SECOND_LEVEL_SET = frozenset(GENERIC_SECOND_LEVEL_LABELS)
_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_HOST_LABEL_WITH_UNDERSCORE = re.compile(r"[a-z0-9_-]{1,63}\Z")
_COUNTRY_CODE = re.compile(r"[a-z]{2}\Z")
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


def _is_public_suffix(host: str, labels: Sequence[str]) -> bool:
    """Whether a wildcard directly under `labels` would cover names that strangers can register."""
    if len(labels) < 2:
        return True  # bir TLD
    if len(labels) == 2 and labels[0] in _GENERIC_SECOND_LEVEL_SET and _COUNTRY_CODE.match(labels[1]):
        return True
    if labels[0] == "blogspot" and len(labels) <= 3:
        return True  # blogspot.com, blogspot.co.uk, blogspot.de
    return host in _REGISTRY_SUFFIX_SET or any(_has_suffix(host, suffix) for suffix in HOSTING_SUFFIXES)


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
        only_underscores = "_" in host and all(_HOST_LABEL_WITH_UNDERSCORE.match(label) for label in labels)
        return "underscore" if only_underscores else "host"

    if wildcard and _is_public_suffix(host, labels):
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
        or (first == 198 and second in (18, 19))  # 198.18.0.0/15 (benchmarking)
    )


def _is_local_ipv6(groups: Sequence[int]) -> bool:
    leading_zeros = all(group == 0 for group in groups[:5])
    if leading_zeros and groups[5] == 0:
        return True  # ::/96 — ::, ::1 ve IPv4 uyumlu adresler
    if leading_zeros and groups[5] == 0xFFFF:
        return _is_local_ipv4([groups[6] >> 8, groups[6] & 0xFF, groups[7] >> 8, groups[7] & 0xFF])
    if groups[0] == 0x64 and groups[1] == 0xFF9B and all(group == 0 for group in groups[2:6]):
        return True  # NAT64
    return (
        (groups[0] & 0xFE00) == 0xFC00  # fc00::/7 unique local
        or (groups[0] & 0xFFC0) == 0xFE80  # fe80::/10 link-local
        or (groups[0] & 0xFFC0) == 0xFEC0  # fec0::/10 site-local (deprecated)
    )


def is_local_origin(origin: ParsedOrigin) -> bool:
    """
    Loopback / private-network classification by address, not by substring:
    IP literals in loopback, private, link-local, CGNAT or benchmarking ranges, `localhost`-family
    and special-use names, well-known loopback DNS names and single-label intranet names.
    """
    if origin.host_kind == "ipv4":
        return _is_local_ipv4(origin.address or ())
    if origin.host_kind == "ipv6":
        return _is_local_ipv6(origin.address or ())
    if "." not in origin.host:
        return True
    return any(_has_suffix(origin.host, name) for name in _LOCAL_HOST_NAMES)
