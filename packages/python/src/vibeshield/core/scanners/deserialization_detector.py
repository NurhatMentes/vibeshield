"""Heuristic detector for unsafe deserialization in source text."""
from typing import Any, Dict, Optional

from .call_scanner import scan_calls
from .scan_context import ScanContext, run_scan


def detect_unsafe_deserialization(code: str, *, language: Optional[str] = None, max_length: Optional[int] = None) -> Dict[str, Any]:
    """
    Looks for unsafe deserialization in source text: ``pickle``, ``marshal``, ``dill``, ``jsonpickle``,
    ``shelve``, unsafe ``yaml.load`` and pickle-based loaders (Python); ``node-serialize`` /
    ``serialize-to-js`` / ``funcster``, ``eval`` and ``new Function`` on non-literal input,
    ``v8.deserialize`` (``language="javascript"`` or ``"typescript"``).

    Experimental heuristic, not a replacement for a SAST tool or code review; see
    ``detect_rce_patterns`` for what that means and for the arguments and the result.

    Raises:
        TypeError: ``code`` is not a string or an option is invalid.
    """
    return run_scan(code, language, max_length, _scan)


def _scan(context: ScanContext) -> None:
    scan_calls(context, "deserialization")
    context.scan_template_text(lambda text: scan_calls(text, "deserialization"))
