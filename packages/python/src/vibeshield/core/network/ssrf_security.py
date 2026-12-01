"""
VibeShield SSRF enforcement.

``enforce_safe_url`` raises on a URL that fails the static check; ``resolve_and_validate_url`` adds a
DNS lookup and rejects a hostname when any of its addresses is in a blocked range.
"""

import asyncio
import inspect
import logging
import socket
from typing import Any, Callable, Dict, Iterable, List, Optional

from .ip_classifier import classify_address
from .ssrf_protector import (
    SsrfPolicy,
    UrlAnalysis,
    analyze_url,
    blocked_verdict,
    is_category_allowed,
    normalize_ssrf_options,
)

logger = logging.getLogger("VibeShield")


class VibeShieldSSRFError(ValueError):
    """
    Raised when a URL is blocked by VibeShield's SSRF policy.

    The message carries the fixed reason only. The blocked URL is available on ``url`` for server-side
    handling, but it is not part of the message, so it does not leak into responses or logs by accident
    (a URL can hold tokens in its query string).
    """

    def __init__(self, url: str, reason: str, code: Optional[str] = None):
        super().__init__(f"[VibeShield] SSRF Protection: URL blocked. Reason: {reason}")
        self.url = url
        self.reason = reason
        self.code = code


def raise_if_blocked(target_url: Any, verdict: Dict[str, Any]) -> None:
    """Raises ``VibeShieldSSRFError`` for a blocked verdict. The URL itself is never logged."""
    if not verdict["safe"]:
        reason = verdict.get("reason") or "Blocked by SSRF policy"
        logger.warning("[VibeShield] SSRF safety violation: URL blocked. Reason: %s", reason)
        raise VibeShieldSSRFError(target_url, reason, verdict.get("code"))


def enforce_safe_url(
    target_url: str,
    *,
    allow_hosts: Optional[Iterable[str]] = None,
    allow_private_networks: bool = False,
    allow_international_hosts: bool = True,
) -> None:
    """
    Enforces that the URL passes the static SSRF check (``validate_url``).
    It does not resolve the hostname; use ``resolve_and_validate_url`` or ``vibe_fetch`` for a DNS-aware check.

    Raises:
        VibeShieldSSRFError: If the URL fails SSRF safety validation.
    """
    policy = normalize_ssrf_options(allow_hosts, allow_private_networks, allow_international_hosts)
    raise_if_blocked(target_url, analyze_url(target_url, policy).verdict())


def _system_lookup(hostname: str) -> List[str]:
    return [info[4][0] for info in socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)]


async def resolve_analysis(analysis: UrlAnalysis, policy: SsrfPolicy) -> Dict[str, Any]:
    """DNS-aware check on an already analysed URL. Shared by ``resolve_and_validate_url`` and ``vibe_fetch``."""
    if not analysis.safe:
        return analysis.verdict()
    # IP yazımı statik denetimden zaten geçti; izin listesindeki ad ise bilerek çözümlenmez.
    if analysis.allow_listed or analysis.host_kind != "domain":
        addresses = [] if analysis.host_kind == "domain" else [analysis.hostname]
        return {"safe": True, "url": analysis.url, "addresses": addresses}

    try:
        if policy.lookup is None:
            # getaddrinfo engelleyicidir; olay döngüsünü tutmamak için iş parçacığında çalışır.
            answers = await asyncio.to_thread(_system_lookup, analysis.hostname)
        else:
            answers = policy.lookup(analysis.hostname)
            if inspect.isawaitable(answers):
                answers = await answers
        answers = list(answers)
    except asyncio.CancelledError:
        raise
    except Exception:
        return blocked_verdict("dns_failure").verdict()
    if not answers:
        return blocked_verdict("dns_failure").verdict()

    addresses: List[str] = []
    for address in answers:
        # Tek bir yasak adres yeterlidir: bağlantının hangi kayda gideceği garanti edilemez.
        if not is_category_allowed(classify_address(address), policy):
            return blocked_verdict("resolved_address").verdict()
        addresses.append(address.split("%", 1)[0])
    return {"safe": True, "url": analysis.url, "addresses": addresses}


async def resolve_and_validate_url(
    target_url: str,
    *,
    allow_hosts: Optional[Iterable[str]] = None,
    allow_private_networks: bool = False,
    allow_international_hosts: bool = True,
    lookup: Optional[Callable[[str], Any]] = None,
) -> Dict[str, Any]:
    """
    Validates a URL like ``validate_url``, then resolves the hostname and rejects the URL if ANY resolved
    address is in a blocked range. A name that cannot be resolved is rejected.

    ``lookup`` is an injectable resolver: a sync or async callable that takes the hostname and returns
    its addresses. The default runs ``socket.getaddrinfo`` in a worker thread.

    Limitation: the answer can change between this check and a connection made later (DNS rebinding).
    ``vibe_fetch`` closes that window by connecting to the checked address.

    Returns:
        ``{'safe': True, 'url': canonical_url, 'addresses': [...]}`` or
        ``{'safe': False, 'reason': ..., 'code': ...}``.
    """
    policy = normalize_ssrf_options(allow_hosts, allow_private_networks, allow_international_hosts, lookup)
    return await resolve_analysis(analyze_url(target_url, policy), policy)
