"""
VibeShield SSRF URL Validator (static part).

The URL is parsed by the code in this file, not by ``urllib``, so that Python and TypeScript return the
same verdict for the same string (pinned by ``test-vectors/ssrf.json``). The host is normalised the way a
WHATWG URL parser would see it (percent-decoding, Unicode compatibility mapping, ideographic dots,
trailing dot, numeric IPv4 spellings) and anything ambiguous is rejected.

This check is static: it never resolves a name. ``resolve_and_validate_url`` in ``ssrf_security.py`` adds DNS.
"""

import re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Mapping, Optional

from .ip_classifier import (
    ADDRESS_CATEGORY_REASONS,
    PRIVATE_NETWORK_CATEGORIES,
    classify_ipv4,
    classify_ipv6,
    ends_in_ipv4_number,
    format_ipv4,
    format_ipv6,
    normalize_ipv6,
    parse_ipv4,
    parse_ipv4_value,
    parse_ipv6,
)

__all__ = ["validate_url", "parse_ipv4", "normalize_ipv6", "URL_REASONS"]

# Reason text for every non-address verdict. Shared with TypeScript through test-vectors/ssrf.json.
URL_REASONS: Dict[str, str] = {
    "invalid_url": "Invalid URL",
    "control_characters": "URL contains control characters or whitespace",
    "backslash": "URL contains a backslash",
    "forbidden_protocol": "Forbidden protocol",
    "credentials": "URL contains credentials",
    "invalid_host": "Missing or invalid hostname",
    "invalid_port": "Invalid port",
    "international_host": "Internationalized hostname blocked",
    "loopback_hostname": "Loopback hostname blocked",
    "metadata_hostname": "Cloud metadata hostname blocked",
    "internal_hostname": "Cluster-internal hostname blocked",
    "dns_failure": "DNS resolution failed",
    "resolved_address": "Hostname resolves to a blocked IP address",
}

SCHEME = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*):", re.ASCII)
# U+0000-U+0020 ve U+007F: WHATWG ayrıştırıcısı bunların bir kısmını sessizce siler, biz reddederiz.
CONTROL_OR_SPACE = re.compile(r"[\u0000- \u007f]")
AUTHORITY_END = re.compile(r"[/?#]")
PORT_DIGITS = re.compile(r"[0-9]*", re.ASCII)
VALID_PERCENT_ESCAPE = re.compile(r"%[0-9a-fA-F]{2}", re.ASCII)
# U+3002, U+FF0E, U+FF61: dot variants that a WHATWG parser treats as a label separator.
IDEOGRAPHIC_DOTS = re.compile("[" + "".join(map(chr, (0x3002, 0xFF0E, 0xFF61))) + "]")
ASCII_LABEL = re.compile(r"[a-z0-9_-]+", re.ASCII)
ALLOWED_UNICODE_CATEGORIES = frozenset({"Lu", "Ll", "Lt", "Lm", "Lo", "Mn", "Mc", "Nd"})
MAX_HOST_LENGTH = 253
MAX_LABEL_LENGTH = 63
MAX_RAW_HOST_CODE_POINTS = 2048
ACE_PREFIX = "xn--"
# U+1E9E: UTS #46 maps the capital sharp s to "ss" (plain lowercasing would give U+00DF instead).
CAPITAL_SHARP_S = 0x1E9E

# Default_Ignorable_Code_Point aralıkları. UTS #46 bunların çoğunu siler (araya U+00AD konmuş "localhost" yine
# "localhost" olur), bu yüzden host içinde görülürlerse URL reddedilir.
DEFAULT_IGNORABLE = (
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F),
    (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF),
)

# IDNA contextual rules (RFC 5892, appendix A). These characters are valid only next to specific neighbours.
MIDDLE_DOT = 0x00B7  # between two "l": Catalan "paral·lel"
ZERO_WIDTH_NON_JOINER = 0x200C
ZERO_WIDTH_JOINER = 0x200D
# Canonical_Combining_Class=Virama. Listed explicitly so the table is the same as in TypeScript.
VIRAMAS = frozenset({
    0x094d, 0x09cd, 0x0a4d, 0x0acd, 0x0b4d, 0x0bcd, 0x0c4d, 0x0ccd, 0x0d3b, 0x0d3c, 0x0d4d, 0x0dca, 0x0e3a, 0x0eba,
    0x0f84, 0x1039, 0x103a, 0x1714, 0x1715, 0x1734, 0x17d2, 0x1a60, 0x1b44, 0x1baa, 0x1bab, 0x1bf2, 0x1bf3, 0x2d7f,
    0xa806, 0xa82c, 0xa8c4, 0xa953, 0xa9c0, 0xaaf6, 0xabed, 0x10a3f, 0x11046, 0x11070, 0x1107f, 0x110b9, 0x11133,
    0x11134, 0x111c0, 0x11235, 0x112ea, 0x1134d, 0x11442, 0x114c2, 0x115bf, 0x1163f, 0x116b6, 0x1172b, 0x11839,
    0x1193d, 0x1193e, 0x119e0, 0x11a34, 0x11a47, 0x11a99, 0x11c3f, 0x11d44, 0x11d45, 0x11d97, 0x11f41, 0x11f42,
})
# Arabic-script letters (the joining context ZWNJ is used in, e.g. Persian). Deliberately a plain range list.
ARABIC_LETTERS = ((0x0620, 0x064A), (0x066E, 0x06D3), (0x06FA, 0x06FF), (0x0750, 0x077F), (0x08A0, 0x08C9))

LOOPBACK_HOSTNAMES = frozenset({
    "localhost", "localhost.localdomain", "localhost6", "localhost6.localdomain6", "ip6-localhost", "ip6-loopback",
})
METADATA_HOSTNAMES = frozenset({
    "metadata", "metadata.google.internal", "metadata.goog", "instance-data", "instance-data.ec2.internal",
})
INTERNAL_HOSTNAMES = frozenset({"kubernetes", "kubernetes.default", "kubernetes.default.svc"})
INTERNAL_HOSTNAME_PREFIX = "kubernetes.default.svc."
SSRF_OPTION_KEYS = frozenset({"allow_hosts", "allow_private_networks", "allow_international_hosts", "lookup"})


@dataclass(frozen=True)
class SsrfPolicy:
    """Validated SSRF options."""

    allow_hosts: FrozenSet[str] = frozenset()
    allow_private_networks: bool = False
    allow_international_hosts: bool = True
    lookup: Optional[Callable[[str], Any]] = None
    # Internal: skip every host and address block (``vibe_fetch`` with ``ssrf=False``). Syntax rules still apply.
    unrestricted: bool = False


@dataclass(frozen=True)
class UrlAnalysis:
    """Everything the DNS-aware check and ``vibe_fetch`` need to know about a statically validated URL."""

    safe: bool
    reason: Optional[str] = None
    code: Optional[str] = None
    # Canonical URL: lowercase scheme, ASCII host, default port removed. Only set when ``safe``.
    url: Optional[str] = None
    scheme: Optional[str] = None
    # Canonical ASCII host without IPv6 brackets.
    hostname: Optional[str] = None
    host_kind: Optional[str] = None
    port: Optional[int] = None
    # Path, query and fragment exactly as submitted.
    rest: str = ""
    # True when the host is listed in ``allow_hosts``; such a host is not resolved or range-checked.
    allow_listed: bool = False

    def verdict(self) -> Dict[str, Any]:
        if self.safe:
            return {"safe": True}
        return {"safe": False, "reason": self.reason, "code": self.code}


def blocked_verdict(code: str) -> UrlAnalysis:
    """Builds a blocked verdict. The reason is a fixed text; the submitted URL is never echoed."""
    reason = URL_REASONS.get(code) or ADDRESS_CATEGORY_REASONS[code]
    return UrlAnalysis(safe=False, reason=reason, code=code)


# --- Punycode (RFC 3492) ------------------------------------------------------------------------------
# TypeScript tarafıyla birebir aynı sonucu vermesi için elle yazıldı; "punycode" codec'i kullanılmaz.
PUNY_BASE = 36
PUNY_TMIN = 1
PUNY_TMAX = 26
PUNY_SKEW = 38
PUNY_DAMP = 700
PUNY_INITIAL_BIAS = 72
PUNY_INITIAL_N = 128
PUNY_LIMIT = 0x7FFFFFFF


def _punycode_adapt(delta: int, num_points: int, first: bool) -> int:
    d = delta // PUNY_DAMP if first else delta // 2
    d += d // num_points
    k = 0
    while d > ((PUNY_BASE - PUNY_TMIN) * PUNY_TMAX) // 2:
        d //= PUNY_BASE - PUNY_TMIN
        k += PUNY_BASE
    return k + ((PUNY_BASE - PUNY_TMIN + 1) * d) // (d + PUNY_SKEW)


def _punycode_threshold(k: int, bias: int) -> int:
    if k <= bias:
        return PUNY_TMIN
    if k >= bias + PUNY_TMAX:
        return PUNY_TMAX
    return k - bias


def _punycode_digit(value: int) -> str:
    return chr(97 + value if value < 26 else 22 + value)


def _punycode_encode(code_points: List[int]) -> Optional[str]:
    basic = [point for point in code_points if point < 128]
    output = [chr(point) for point in basic]
    handled = len(basic)
    if handled > 0:
        output.append("-")
    n = PUNY_INITIAL_N
    delta = 0
    bias = PUNY_INITIAL_BIAS
    while handled < len(code_points):
        following = PUNY_LIMIT
        for point in code_points:
            if n <= point < following:
                following = point
        delta += (following - n) * (handled + 1)
        if delta > PUNY_LIMIT:
            return None
        n = following
        for point in code_points:
            if point < n:
                delta += 1
            if point == n:
                q = delta
                k = PUNY_BASE
                while True:
                    t = _punycode_threshold(k, bias)
                    if q < t:
                        break
                    output.append(_punycode_digit(t + ((q - t) % (PUNY_BASE - t))))
                    q = (q - t) // (PUNY_BASE - t)
                    k += PUNY_BASE
                output.append(_punycode_digit(q))
                bias = _punycode_adapt(delta, handled + 1, handled == len(basic))
                delta = 0
                handled += 1
        delta += 1
        n += 1
    return "".join(output)


def _punycode_decode(text: str) -> Optional[List[int]]:
    delimiter = text.rfind("-")
    output = [ord(char) for char in text[:delimiter]] if delimiter > 0 else []
    n = PUNY_INITIAL_N
    i = 0
    bias = PUNY_INITIAL_BIAS
    index = 0 if delimiter < 0 else delimiter + 1
    while index < len(text):
        old_i = i
        weight = 1
        k = PUNY_BASE
        while True:
            if index >= len(text):
                return None
            code = ord(text[index])
            index += 1
            if 97 <= code <= 122:
                digit = code - 97
            elif 48 <= code <= 57:
                digit = code - 22
            else:
                return None
            i += digit * weight
            if i > PUNY_LIMIT:
                return None
            t = _punycode_threshold(k, bias)
            if digit < t:
                break
            weight *= PUNY_BASE - t
            if weight > PUNY_LIMIT:
                return None
            k += PUNY_BASE
        bias = _punycode_adapt(i - old_i, len(output) + 1, old_i == 0)
        n += i // (len(output) + 1)
        if n > 0x10FFFF:
            return None
        i %= len(output) + 1
        output.insert(i, n)
        i += 1
    return output


# --- Host normalisation -------------------------------------------------------------------------------

def _is_default_ignorable(point: int) -> bool:
    return any(start <= point <= end for start, end in DEFAULT_IGNORABLE)


def _map_unicode(text: str) -> str:
    """Compatibility mapping close to UTS #46: NFKC, per-character lowercase, NFKC again."""
    lowered = "".join("ss" if ord(char) == CAPITAL_SHARP_S else char.lower() for char in unicodedata.normalize("NFKC", text))
    return unicodedata.normalize("NFKC", lowered)


def _is_arabic_letter(point: Optional[int]) -> bool:
    return point is not None and any(start <= point <= end for start, end in ARABIC_LETTERS)


def _is_allowed_in_context(point: int, previous: Optional[int], following: Optional[int]) -> bool:
    """
    True when a contextual character sits in a position IDNA permits: the middle dot between two "l",
    a zero-width joiner or non-joiner after a virama, or a non-joiner between two Arabic-script letters.
    """
    if point == MIDDLE_DOT:
        return previous == 0x6C and following == 0x6C
    if point == ZERO_WIDTH_JOINER:
        return previous in VIRAMAS
    if point == ZERO_WIDTH_NON_JOINER:
        return previous in VIRAMAS or (_is_arabic_letter(previous) and _is_arabic_letter(following))
    return False


def _is_allowed_unicode_label(label: str) -> bool:
    points = [ord(char) for char in label]
    for index, point in enumerate(points):
        if point < 128:
            if not ASCII_LABEL.fullmatch(chr(point)):
                return False
        elif point in (MIDDLE_DOT, ZERO_WIDTH_NON_JOINER, ZERO_WIDTH_JOINER):
            previous = points[index - 1] if index > 0 else None
            following = points[index + 1] if index + 1 < len(points) else None
            if not _is_allowed_in_context(point, previous, following):
                return False
        elif unicodedata.category(chr(point)) not in ALLOWED_UNICODE_CATEGORIES or _is_default_ignorable(point):
            return False
    return True


def _label_to_ascii(label: str) -> Optional[tuple]:
    """Converts one mapped label to ``(ascii, international)``. Returns None for a label that must be rejected."""
    if label == "":
        return None
    if label.isascii():
        if not ASCII_LABEL.fullmatch(label) or len(label) > MAX_LABEL_LENGTH:
            return None
        if not label.startswith(ACE_PREFIX):
            return label, False
        # "xn--" etiketi: çözülür, Unicode yazımıyla aynı kurallardan geçer ve geri kodlandığında aynı kalmalıdır.
        decoded = _punycode_decode(label[len(ACE_PREFIX):])
        if decoded is None or all(point < 128 for point in decoded):
            return None
        if any(0xD800 <= point <= 0xDFFF for point in decoded):
            return None
        text = "".join(chr(point) for point in decoded)
        if not _is_allowed_unicode_label(text) or _map_unicode(text) != text:
            return None
        if _punycode_encode(decoded) != label[len(ACE_PREFIX):]:
            return None
        return label, True
    if not _is_allowed_unicode_label(label):
        return None
    encoded = _punycode_encode([ord(char) for char in label])
    if encoded is None:
        return None
    ascii_label = ACE_PREFIX + encoded
    return None if len(ascii_label) > MAX_LABEL_LENGTH else (ascii_label, True)


@dataclass(frozen=True)
class CanonicalHost:
    kind: str  # "ipv4" | "ipv6" | "domain"
    hostname: str  # ASCII host; an IPv6 address is in its shortest form without brackets
    international: bool = False
    ipv4: Optional[int] = None
    ipv6: Optional[List[int]] = field(default=None, compare=False)


def canonicalize_host(raw_host: Any) -> Optional[CanonicalHost]:
    """
    Normalises the host part of an authority (no port, no credentials).
    Returns None when the host is missing, malformed or ambiguous.
    """
    if not isinstance(raw_host, str) or raw_host == "":
        return None
    if raw_host.startswith("["):
        if not raw_host.endswith("]"):
            return None
        groups = parse_ipv6(raw_host[1:-1])
        return None if groups is None else CanonicalHost("ipv6", format_ipv6(groups), ipv6=groups)

    # 1) Yüzde kodlamasını çöz (geçersiz kaçış veya geçersiz UTF-8 → ret).
    decoded = raw_host
    escapes = raw_host.count("%")
    if escapes:
        if len(VALID_PERCENT_ESCAPE.findall(raw_host)) != escapes:
            return None
        try:
            decoded = urllib.parse.unquote_to_bytes(raw_host).decode("utf-8", "strict")
        except (UnicodeError, ValueError):
            return None

    # Geçerli bir ad bu sınıra yaklaşamaz; pahalı Unicode adımlarından önce kes.
    if len(decoded) > MAX_RAW_HOST_CODE_POINTS:
        return None

    # 2) Unicode eşlemesi ve nokta çeşitleri.
    host = IDEOGRAPHIC_DOTS.sub(".", _map_unicode(IDEOGRAPHIC_DOTS.sub(".", decoded)))
    # 3) Sondaki tek nokta kök etiketidir; karşılaştırmalardan önce atılır.
    if host.endswith("."):
        host = host[:-1]
    if host == "":
        return None

    if host.isascii() and ends_in_ipv4_number(host):
        value = parse_ipv4_value(host)
        return None if value is None else CanonicalHost("ipv4", format_ipv4(value), ipv4=value)

    labels: List[str] = []
    international = False
    for label in host.split("."):
        converted = _label_to_ascii(label)
        if converted is None:
            return None
        labels.append(converted[0])
        international = international or converted[1]
    hostname = ".".join(labels)
    if len(hostname) > MAX_HOST_LENGTH:
        return None
    return CanonicalHost("domain", hostname, international=international)


# --- Options ------------------------------------------------------------------------------------------

def normalize_ssrf_options(
    allow_hosts: Optional[Iterable[str]] = None,
    allow_private_networks: bool = False,
    allow_international_hosts: bool = True,
    lookup: Optional[Callable[[str], Any]] = None,
) -> SsrfPolicy:
    """Validates SSRF options. Wrong types raise, so a mistake cannot silently change the policy."""
    if not isinstance(allow_private_networks, bool):
        raise TypeError("[VibeShield] SSRF option allow_private_networks must be a bool")
    if not isinstance(allow_international_hosts, bool):
        raise TypeError("[VibeShield] SSRF option allow_international_hosts must be a bool")
    if lookup is not None and not callable(lookup):
        raise TypeError("[VibeShield] SSRF option lookup must be callable")
    hosts = set()
    if allow_hosts is not None:
        if isinstance(allow_hosts, (str, bytes)) or not isinstance(allow_hosts, (list, tuple, set, frozenset)):
            raise TypeError("[VibeShield] SSRF option allow_hosts must be a list of hostnames")
        for entry in allow_hosts:
            # Köşeli parantezsiz IPv6 yazımı da kabul edilir ("::1").
            bracketed = f"[{entry}]" if isinstance(entry, str) and ":" in entry and not entry.startswith("[") else entry
            canonical = canonicalize_host(bracketed)
            if canonical is None:
                raise TypeError("[VibeShield] SSRF option allow_hosts must contain valid hostnames without scheme or port")
            hosts.add(canonical.hostname)
    return SsrfPolicy(frozenset(hosts), allow_private_networks, allow_international_hosts, lookup)


def ssrf_policy_from_mapping(options: Any) -> SsrfPolicy:
    """Builds the policy from a dict (the ``ssrf`` option of ``vibe_fetch``). Unknown keys raise."""
    if options is None:
        return SsrfPolicy()
    if not isinstance(options, Mapping):
        raise TypeError("[VibeShield] SSRF options must be a dict")
    for key in options:
        if key not in SSRF_OPTION_KEYS:
            raise TypeError(f"[VibeShield] Unknown SSRF option: {key}")
    return normalize_ssrf_options(**options)


def is_category_allowed(category: Optional[str], policy: SsrfPolicy) -> bool:
    """True when the policy lets this address category through."""
    return category is None or (policy.allow_private_networks and category in PRIVATE_NETWORK_CATEGORIES)


def _classify_hostname(hostname: str) -> Optional[str]:
    if hostname in LOOPBACK_HOSTNAMES or hostname.endswith(".localhost"):
        return "loopback_hostname"
    if hostname in METADATA_HOSTNAMES:
        return "metadata_hostname"
    if hostname in INTERNAL_HOSTNAMES or hostname.startswith(INTERNAL_HOSTNAME_PREFIX):
        return "internal_hostname"
    return None


# --- URL analysis -------------------------------------------------------------------------------------

def analyze_url(target_url: Any, policy: SsrfPolicy) -> UrlAnalysis:
    """
    Static analysis of a URL with an already validated policy. Used by ``validate_url``, the DNS-aware
    check and ``vibe_fetch``, so all three agree on what the host is.
    """
    if not isinstance(target_url, str) or target_url == "":
        return blocked_verdict("invalid_url")
    if CONTROL_OR_SPACE.search(target_url):
        return blocked_verdict("control_characters")
    if "\\" in target_url:
        return blocked_verdict("backslash")

    scheme_match = SCHEME.match(target_url)
    if scheme_match is None:
        return blocked_verdict("invalid_url")
    scheme = scheme_match.group(1).lower()
    if scheme not in ("http", "https"):
        return blocked_verdict("forbidden_protocol")
    after_scheme = target_url[scheme_match.end():]
    # "http:/host", "http:host" ve "http:///host" yazımlarını ayrıştırıcılar farklı yorumlar; yalnızca "//" kabul edilir.
    if not after_scheme.startswith("//"):
        return blocked_verdict("invalid_url")
    after_slashes = after_scheme[2:]
    end = AUTHORITY_END.search(after_slashes)
    authority = after_slashes if end is None else after_slashes[:end.start()]
    rest = "" if end is None else after_slashes[end.start():]
    if "@" in authority:
        return blocked_verdict("credentials")

    raw_host = authority
    raw_port = ""
    if authority.startswith("["):
        close = authority.find("]")
        if close == -1:
            return blocked_verdict("invalid_host")
        raw_host = authority[:close + 1]
        after_host = authority[close + 1:]
        if after_host != "":
            if not after_host.startswith(":"):
                return blocked_verdict("invalid_host")
            raw_port = after_host[1:]
    else:
        colon = authority.find(":")
        if colon != -1:
            raw_host = authority[:colon]
            raw_port = authority[colon + 1:]
    if not PORT_DIGITS.fullmatch(raw_port):
        return blocked_verdict("invalid_port")
    # Baştaki sıfırlar tek geçişte atılır (dilimleyerek döngü kurmak uzun girdide karesel olur).
    port_digits = raw_port.lstrip("0") or raw_port[-1:]
    if len(port_digits) > 5 or (port_digits != "" and int(port_digits) > 65535):
        return blocked_verdict("invalid_port")

    host = canonicalize_host(raw_host)
    if host is None:
        return blocked_verdict("invalid_host")

    allow_listed = policy.unrestricted or host.hostname in policy.allow_hosts
    if not allow_listed:
        if host.international and not policy.allow_international_hosts:
            return blocked_verdict("international_host")
        if host.kind == "domain":
            code = _classify_hostname(host.hostname)
            # Metadata adları yalnızca allow_hosts ile açılır; allow_private_networks onları kapsamaz.
            if code is not None and not (policy.allow_private_networks and code != "metadata_hostname"):
                return blocked_verdict(code)
        else:
            category = classify_ipv4(host.ipv4) if host.kind == "ipv4" else classify_ipv6(host.ipv6)
            if not is_category_allowed(category, policy):
                return blocked_verdict(category)

    default_port = 80 if scheme == "http" else 443
    port = default_port if port_digits == "" else int(port_digits)
    printed_port = "" if port == default_port else f":{port}"
    printed_host = f"[{host.hostname}]" if host.kind == "ipv6" else host.hostname
    return UrlAnalysis(
        safe=True,
        url=f"{scheme}://{printed_host}{printed_port}{rest}",
        scheme=scheme,
        hostname=host.hostname,
        host_kind=host.kind,
        port=port,
        rest=rest,
        allow_listed=allow_listed,
    )


def validate_url(
    target_url: str,
    *,
    allow_hosts: Optional[Iterable[str]] = None,
    allow_private_networks: bool = False,
    allow_international_hosts: bool = True,
) -> Dict[str, Any]:
    """
    Validates a target URL against SSRF threats without touching the network.

    Only ``http`` and ``https`` are accepted. URLs with credentials, backslashes, control characters or
    whitespace are rejected. Loopback, private, link-local, carrier-grade NAT, multicast, reserved and
    documentation ranges are blocked for IPv4 and IPv6 (including IPv6 forms that embed an IPv4 address),
    together with ``localhost`` names and well-known cloud-metadata and cluster-internal hostnames.

    A hostname that only resolves to an internal address is NOT detected here; use
    ``resolve_and_validate_url`` or ``vibe_fetch`` for that.

    Returns:
        ``{'safe': True}`` or ``{'safe': False, 'reason': ..., 'code': ...}``.
        The reason never contains the submitted URL.
    """
    policy = normalize_ssrf_options(allow_hosts, allow_private_networks, allow_international_hosts)
    return analyze_url(target_url, policy).verdict()
