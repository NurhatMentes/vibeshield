"""Heuristic detector for code-execution sinks in source text."""
from typing import Any, Dict, Optional

from .call_scanner import scan_calls
from .scan_context import ScanContext, run_scan


def detect_rce_patterns(code: str, *, language: Optional[str] = None, max_length: Optional[int] = None) -> Dict[str, Any]:
    """
    Looks for code-execution sinks in source text: ``eval``, ``exec``, ``compile``, shell commands and
    ``subprocess`` with ``shell=True`` (Python); ``eval``, the ``Function`` constructor, ``child_process``
    and ``vm`` calls, dynamic ``require`` (``language="javascript"`` or ``"typescript"``).

    This is an experimental heuristic over tokens, not a replacement for a SAST tool or code review:
    it does not follow data flow, so it cannot tell attacker-controlled input from a constant held in a
    variable, and a determined author can hide a sink from it. Comments and string contents are ignored.
    The rules are listed in ``STATIC_DETECTOR_RULES``.

    Args:
        code: Source text. Input longer than ``max_length`` is reported as ``scan-limit`` and not scanned.
        language: ``"python"`` (default), ``"javascript"`` or ``"typescript"``.
        max_length: Maximum input length in code points (default 1 048 576).

    Returns:
        ``{"safe", "heuristic", "complete", "findings"}``; each finding has ``rule``, ``line``,
        ``severity``, ``pattern``, ``suggestion`` and ``excerpt``.

    Raises:
        TypeError: ``code`` is not a string or an option is invalid.
    """
    return run_scan(code, language, max_length, _scan)


def _scan(context: ScanContext) -> None:
    scan_calls(context, "rce")
    context.scan_template_text(lambda text: scan_calls(text, "rce"))
