"""
Strict parsers for IP address literals.

Yalnızca metnin kendisine bakar (DNS yok). CORS origin sınıflandırması ve yığın izi
temizleyicisi aynı ayrıştırıcıyı kullanır; böylece "bu bir IP mi" sorusunun tek cevabı olur.
"""

import re
from typing import List, Optional, Sequence

_DECIMAL_OCTET = re.compile(r"(?:0|[1-9][0-9]{0,2})\Z")
_HEX_GROUP = re.compile(r"[0-9A-Fa-f]{1,4}\Z")


def parse_canonical_ipv4(text: str) -> Optional[List[int]]:
    """Parses a canonical dotted quad (four decimal octets, no leading zeros)."""
    if len(text) < 7 or len(text) > 15:
        return None
    parts = text.split(".")
    if len(parts) != 4:
        return None
    octets: List[int] = []
    for part in parts:
        if not _DECIMAL_OCTET.match(part):
            return None
        value = int(part)
        if value > 255:
            return None
        octets.append(value)
    return octets


def _parse_ipv6_side(side: str, allow_embedded_ipv4: bool) -> Optional[List[int]]:
    if side == "":
        return []
    parts = side.split(":")
    groups: List[int] = []
    for index, part in enumerate(parts):
        if allow_embedded_ipv4 and index == len(parts) - 1 and "." in part:
            ipv4 = parse_canonical_ipv4(part)
            if ipv4 is None:
                return None
            groups.extend(((ipv4[0] << 8) | ipv4[1], (ipv4[2] << 8) | ipv4[3]))
            continue
        if not _HEX_GROUP.match(part):
            return None
        groups.append(int(part, 16))
    return groups


def parse_ipv6(text: str) -> Optional[List[int]]:
    """
    Parses an IPv6 literal (without brackets or zone) into its eight 16-bit groups.
    Accepts `::` compression and an embedded IPv4 tail (`::ffff:192.0.2.1`).
    """
    if len(text) < 2 or len(text) > 45:
        return None
    compression = text.find("::")
    if compression == -1:
        groups = _parse_ipv6_side(text, True)
        return groups if groups is not None and len(groups) == 8 else None
    if text.find("::", compression + 1) != -1:
        return None
    head = _parse_ipv6_side(text[:compression], False)
    tail = _parse_ipv6_side(text[compression + 2:], True)
    if head is None or tail is None or len(head) + len(tail) > 7:
        return None
    return head + [0] * (8 - len(head) - len(tail)) + tail


def format_ipv6(groups: Sequence[int]) -> str:
    """Serialises eight groups the way browsers do (RFC 5952: lower case, longest zero run compressed)."""
    best_start, best_length, run_start = -1, 0, -1
    for index in range(9):
        if index < 8 and groups[index] == 0:
            if run_start == -1:
                run_start = index
            continue
        if run_start != -1 and index - run_start > best_length:
            best_start, best_length = run_start, index - run_start
        run_start = -1
    parts = [format(group, "x") for group in groups]
    if best_length < 2:
        return ":".join(parts)
    return ":".join(parts[:best_start]) + "::" + ":".join(parts[best_start + best_length:])
