"""
IP address parsing and classification: the one place that decides "is this text an IP, and which range is it".
Used by the SSRF protector, the CORS origin parser and the stack-trace sanitizer.

Every range is listed here explicitly. Nothing is delegated to the ``ipaddress`` module, whose
``is_private`` / ``is_reserved`` answers changed between interpreter patch releases, so the verdict for
an address is the same on every Python version and the same as in TypeScript.
The TypeScript counterpart is ``core/network/ip-classifier.ts``; keep both tables identical.
"""

import re
from typing import Any, Dict, FrozenSet, List, Optional

# Reason text for every category. The wording is shared with TypeScript through test-vectors/ssrf.json.
ADDRESS_CATEGORY_REASONS: Dict[str, str] = {
    "unspecified": "Unspecified or this-network IP address blocked",
    "loopback": "Loopback IP address blocked",
    "private": "Private IP address blocked",
    "cgnat": "Carrier-grade NAT IP address blocked",
    "link_local": "Link-local IP address blocked",
    "metadata": "Cloud metadata IP address blocked",
    "unique_local": "Unique local IP address blocked",
    "site_local": "Site-local IP address blocked",
    "multicast": "Multicast IP address blocked",
    "documentation": "Documentation IP address blocked",
    "benchmarking": "Benchmarking IP address blocked",
    "discard": "Discard-only IP address blocked",
    "reserved": "Reserved IP address blocked",
}

# Categories that ``allow_private_networks`` opens up. Metadata endpoints are deliberately not in this set.
PRIVATE_NETWORK_CATEGORIES: FrozenSet[str] = frozenset(
    {"loopback", "private", "cgnat", "link_local", "unique_local", "site_local"}
)

# re.ASCII + fullmatch: "\d" ve "$" Unicode rakamlarını / sondaki satır sonunu kabul etmesin.
DECIMAL_NUMBER = re.compile(r"[0-9]+", re.ASCII)
OCTAL_DIGITS = re.compile(r"[0-7]*", re.ASCII)
HEX_DIGITS = re.compile(r"[0-9a-f]*", re.ASCII)
HEX_GROUP = re.compile(r"[0-9a-f]{1,4}", re.ASCII)
STRICT_DECIMAL_OCTET = re.compile(r"0|[1-9][0-9]{0,2}", re.ASCII)
MAX_IPV4 = 0xFFFFFFFF


def _parse_ipv4_number(part: str) -> Optional[int]:
    """One IPv4 component, WHATWG style: ``0x`` is hexadecimal, a leading ``0`` octal, otherwise decimal."""
    if part == "":
        return None
    digits = part
    radix = 10
    if digits.startswith("0x"):
        digits = digits[2:]
        radix = 16
    elif len(digits) > 1 and digits.startswith("0"):
        digits = digits[1:]
        radix = 8
    if digits == "":
        return 0
    pattern = HEX_DIGITS if radix == 16 else OCTAL_DIGITS if radix == 8 else DECIMAL_NUMBER
    if not pattern.fullmatch(digits):
        return None
    # Çok uzun rakam dizileri zaten 2^32'yi aşar; devasa tamsayı üretmeden kes.
    if len(digits.lstrip("0")) > 12:
        return MAX_IPV4 + 1
    return int(digits, radix)


def ends_in_ipv4_number(host: str) -> bool:
    """True when the last label makes a WHATWG parser treat the whole host as an IPv4 address."""
    last = host[host.rfind(".") + 1:]
    if last == "":
        return False
    if DECIMAL_NUMBER.fullmatch(last):
        return True
    return _parse_ipv4_number(last) is not None


def parse_ipv4_value(text: Any) -> Optional[int]:
    """
    Parses an IPv4 address in any form a WHATWG URL parser accepts: dotted decimal, octal
    (``0177.0.0.1``), hexadecimal (``0x7f.0.0.1``), fewer than four parts (``127.1``, ``2130706433``)
    and one trailing dot.

    Returns:
        The address as an unsigned 32-bit integer, or None when the text is not a valid IPv4 address.
    """
    if not isinstance(text, str) or text == "" or len(text) > 64:
        return None
    host = text.lower()
    if host.endswith("."):
        host = host[:-1]
    parts = host.split(".")
    if len(parts) > 4:
        return None
    numbers: List[int] = []
    for part in parts:
        value = _parse_ipv4_number(part)
        if value is None:
            return None
        numbers.append(value)
    if any(number > 255 for number in numbers[:-1]):
        return None
    last = numbers[-1]
    if last >= 256 ** (5 - len(numbers)):
        return None
    value = last
    for index, number in enumerate(numbers[:-1]):
        value += number * 256 ** (3 - index)
    return None if value > MAX_IPV4 else value


def _ipv4_octets(value: int) -> List[int]:
    return [(value >> 24) & 0xFF, (value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF]


def parse_ipv4(hostname: str) -> Optional[List[int]]:
    """
    Decodes hex, octal and decimal IPv4 spellings (including fewer than four parts).

    Returns:
        The four octets, or None when the text is not an IPv4 address.
    """
    value = parse_ipv4_value(hostname)
    return None if value is None else _ipv4_octets(value)


def format_ipv4(value: int) -> str:
    """Dotted-decimal text of an unsigned 32-bit IPv4 value."""
    return ".".join(str(octet) for octet in _ipv4_octets(value))


def parse_canonical_ipv4(text: Any) -> Optional[List[int]]:
    """
    Parses a canonical dotted quad: four decimal octets, no leading zeros, no other spelling.
    CORS origins and the IPv6 tail use this strict form; ``parse_ipv4`` is the WHATWG-style decoder for URLs.
    """
    if not isinstance(text, str) or len(text) < 7 or len(text) > 15:
        return None
    parts = text.split(".")
    if len(parts) != 4:
        return None
    octets: List[int] = []
    for part in parts:
        if not STRICT_DECIMAL_OCTET.fullmatch(part):
            return None
        value = int(part)
        if value > 255:
            return None
        octets.append(value)
    return octets


def _parse_ipv6_side(side: str, allow_ipv4_tail: bool) -> Optional[List[int]]:
    if side == "":
        return []
    pieces = side.split(":")
    groups: List[int] = []
    for index, piece in enumerate(pieces):
        if allow_ipv4_tail and index == len(pieces) - 1 and "." in piece:
            octets = parse_canonical_ipv4(piece)
            if octets is None:
                return None
            groups.extend([octets[0] * 256 + octets[1], octets[2] * 256 + octets[3]])
        else:
            if not HEX_GROUP.fullmatch(piece):
                return None
            groups.append(int(piece, 16))
    return groups


def parse_ipv6(text: Any) -> Optional[List[int]]:
    """
    Parses an IPv6 address (no brackets, no zone id) into its eight 16-bit groups.
    Accepts ``::`` compression and a dotted IPv4 tail; rejects everything else.
    """
    if not isinstance(text, str) or len(text) < 2 or len(text) > 45:
        return None
    value = text.lower()
    compression = value.find("::")
    if compression != -1 and value.find("::", compression + 1) != -1:
        return None
    if compression == -1:
        groups = _parse_ipv6_side(value, True)
        return groups if groups is not None and len(groups) == 8 else None
    head = _parse_ipv6_side(value[:compression], False)
    tail = _parse_ipv6_side(value[compression + 2:], True)
    if head is None or tail is None:
        return None
    missing = 8 - len(head) - len(tail)
    # "::" en az bir sıfır grubunun yerini tutar.
    if missing < 1:
        return None
    return head + [0] * missing + tail


def normalize_ipv6(ip: Any) -> Optional[str]:
    """
    Expands an IPv6 address to its full form: eight groups of four lowercase hex digits.

    Returns:
        The expanded address, or None when the text is not a valid IPv6 address.
    """
    if not isinstance(ip, str):
        return None
    groups = parse_ipv6(ip.strip())
    return None if groups is None else ":".join(format(group, "04x") for group in groups)


def format_ipv6(groups: List[int]) -> str:
    """Shortest serialization of an IPv6 address (RFC 5952, the form a WHATWG URL parser prints)."""
    best_start, best_length, run_start = -1, 0, -1
    for index in range(9):
        if index < 8 and groups[index] == 0:
            if run_start == -1:
                run_start = index
        elif run_start != -1:
            if index - run_start > best_length:
                best_start, best_length = run_start, index - run_start
            run_start = -1
    if best_length < 2:
        return ":".join(format(group, "x") for group in groups)
    head = ":".join(format(group, "x") for group in groups[:best_start])
    tail = ":".join(format(group, "x") for group in groups[best_start + best_length:])
    return f"{head}::{tail}"


METADATA_IPV4: FrozenSet[int] = frozenset({
    0xA9FEA9FE,  # 169.254.169.254  AWS, GCP, Azure, DigitalOcean, OpenStack
    0xA9FEAA02,  # 169.254.170.2    AWS ECS task metadata and credentials
    0xA9FEAA17,  # 169.254.170.23   AWS EKS Pod Identity
    0xA9FE0017,  # 169.254.0.23     Tencent Cloud
    0xA83F8110,  # 168.63.129.16    Azure WireServer (a public-range address)
    0x646464C8,  # 100.100.100.200  Alibaba Cloud
    0xC00000C0,  # 192.0.0.192      Oracle Cloud
})


def classify_ipv4(value: int) -> Optional[str]:
    """Classifies an IPv4 address. Returns None for an address that is not in any blocked range."""
    if value in METADATA_IPV4:
        return "metadata"
    a, b, c, _ = _ipv4_octets(value)
    if a == 0:
        return "unspecified"  # 0.0.0.0/8
    if a == 10:
        return "private"  # 10.0.0.0/8
    if a == 100 and 64 <= b <= 127:
        return "cgnat"  # 100.64.0.0/10
    if a == 127:
        return "loopback"  # 127.0.0.0/8
    if a == 169 and b == 254:
        return "link_local"  # 169.254.0.0/16
    if a == 172 and 16 <= b <= 31:
        return "private"  # 172.16.0.0/12
    if a == 192 and b == 0 and c == 0:
        return "reserved"  # 192.0.0.0/24 IETF protocol assignments
    if a == 192 and b == 0 and c == 2:
        return "documentation"  # 192.0.2.0/24 TEST-NET-1
    if a == 192 and b == 88 and c == 99:
        return "reserved"  # 192.88.99.0/24 6to4 relay anycast
    if a == 192 and b == 168:
        return "private"  # 192.168.0.0/16
    if a == 198 and b in (18, 19):
        return "benchmarking"  # 198.18.0.0/15
    if a == 198 and b == 51 and c == 100:
        return "documentation"  # 198.51.100.0/24 TEST-NET-2
    if a == 203 and b == 0 and c == 113:
        return "documentation"  # 203.0.113.0/24 TEST-NET-3
    if 224 <= a <= 239:
        return "multicast"  # 224.0.0.0/4
    if a >= 240:
        return "reserved"  # 240.0.0.0/4 and broadcast
    return None


def _ipv4_from_groups(high: int, low: int) -> int:
    return high * 65536 + low


def _classify_embedded(*candidates: int) -> Optional[str]:
    """First blocked category among several embedded IPv4 candidates."""
    for candidate in candidates:
        category = classify_ipv4(candidate)
        if category is not None:
            return category
    return None


def classify_ipv6(groups: List[int]) -> Optional[str]:
    """
    Classifies an IPv6 address given as eight 16-bit groups. Transition formats that carry an IPv4
    address are judged by that embedded address. Returns None for an address that is not blocked.
    """
    g0, g1, g2, g3, g4, g5, g6, g7 = groups
    tail = _ipv4_from_groups(g6, g7)

    if g0 == 0 and g1 == 0 and g2 == 0 and g3 == 0:
        if g4 == 0 and g5 == 0:
            if g6 == 0 and g7 == 0:
                return "unspecified"  # ::
            if g6 == 0 and g7 == 1:
                return "loopback"  # ::1
            return _classify_embedded(tail)  # ::a.b.c.d  IPv4-compatible (deprecated)
        if g4 == 0 and g5 == 0xFFFF:
            return _classify_embedded(tail)  # ::ffff:a.b.c.d  IPv4-mapped
        if g4 == 0xFFFF and g5 == 0:
            return _classify_embedded(tail)  # ::ffff:0:a.b.c.d  IPv4-translated
    if g2 == 0 and g3 == 0 and g4 == 0 and g5 == 0 and g6 == 0:
        if g0 == 0xFD00 and g1 == 0x0EC2 and g7 in (0x254, 0x23):
            return "metadata"  # fd00:ec2::254 AWS IMDS, fd00:ec2::23 EKS Pod Identity
        if g0 == 0xFD20 and g1 == 0x00CE and g7 == 0x254:
            return "metadata"  # fd20:ce::254  GCP metadata over IPv6
    if g0 == 0x64 and g1 == 0xFF9B:
        if g2 == 0 and g3 == 0 and g4 == 0 and g5 == 0:
            return _classify_embedded(tail)  # 64:ff9b::/96  NAT64
        if g2 == 1:
            # 64:ff9b:1::/48 yerel NAT64: RFC 6052 /48 yerleşimi ve /96 alt öneki birlikte denetlenir (boş olan aday atlanır).
            rfc6052 = _ipv4_from_groups(g3, (g4 % 256) * 256 + g5 // 256)
            candidates = [candidate for candidate in (rfc6052, tail) if candidate != 0]
            return _classify_embedded(*candidates) if candidates else "unspecified"
        return "reserved"
    if g0 == 0x2002:
        return _classify_embedded(_ipv4_from_groups(g1, g2))  # 2002::/16  6to4
    if g0 == 0x2001 and g1 == 0:
        # 2001::/32 Teredo: sunucu adresi düz, istemci adresi bitleri ters çevrilmiş olarak gömülüdür.
        return _classify_embedded(_ipv4_from_groups(g2, g3), MAX_IPV4 - tail)
    if g0 == 0x2001 and g1 == 0x0DB8:
        return "documentation"  # 2001:db8::/32
    if g0 == 0x2001 and g1 < 0x0200:
        return "reserved"  # 2001::/23 IETF protocol assignments
    if g0 == 0x3FFF and g1 < 0x1000:
        return "documentation"  # 3fff::/20
    if g0 == 0x0100 and g1 == 0 and g2 == 0 and g3 == 0:
        return "discard"  # 100::/64
    if 0xFE80 <= g0 <= 0xFEBF:
        return "link_local"  # fe80::/10
    if 0xFEC0 <= g0 <= 0xFEFF:
        return "site_local"  # fec0::/10
    if 0xFC00 <= g0 <= 0xFDFF:
        return "unique_local"  # fc00::/7
    if g0 >= 0xFF00:
        return "multicast"  # ff00::/8
    if g0 < 0x2000 or g0 > 0x3FFF:
        return "reserved"  # 2000::/3 dışındaki her şey ayrılmış alandır
    if g5 == 0x5EFE and g4 in (0, 0x0200):
        return _classify_embedded(tail)  # ISATAP arayüz kimliği
    return None


def classify_address(address: Any) -> Optional[str]:
    """
    Classifies an IP address literal (IPv4 dotted decimal or IPv6, optional brackets or zone id).
    An address that cannot be parsed is reported as ``reserved``, so callers fail closed.
    """
    if not isinstance(address, str):
        return "reserved"
    text = address.strip().lower()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    zone = text.find("%")
    if zone != -1:
        text = text[:zone]
    if ":" in text:
        groups = parse_ipv6(text)
        return "reserved" if groups is None else classify_ipv6(groups)
    octets = text.split(".")
    if len(octets) != 4 or not all(STRICT_DECIMAL_OCTET.fullmatch(octet) and int(octet) <= 255 for octet in octets):
        return "reserved"
    numbers = [int(octet) for octet in octets]
    return classify_ipv4(_ipv4_from_groups(numbers[0] * 256 + numbers[1], numbers[2] * 256 + numbers[3]))
