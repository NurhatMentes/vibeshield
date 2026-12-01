import logging
from typing import Any, Dict, Tuple

from .log_format import to_single_line
from .stack_sanitizer import describe_throwable, sanitize_text
from .tracking_id import generate_tracking_id as _generate_tracking_id

# Kütüphane logger'ı: yalnızca bir NullHandler eklenir. Seviye ve çıktı uygulamaya aittir
# (`logging.basicConfig()` ya da kendi handler'ı). Eskiden burada seviye ERROR'a sabitleniyor,
# paketin diğer modüllerindeki tüm `logger.warning` çağrıları sessizce düşüyordu.
logger = logging.getLogger("VibeShield")
logger.addHandler(logging.NullHandler())


def generate_tracking_id() -> str:
    """
    Generates a tracking ID: ``VS-`` followed by eight upper-case base32 characters from a CSPRNG.
    """
    return _generate_tracking_id("VS-")


def _message_of(error: Any) -> str:
    if isinstance(error, BaseException):
        try:
            return str(error)
        except Exception:
            return f"[unprintable {type(error).__name__}]"
    return describe_throwable(error)


def handle_exception(e: Any, mask_errors: bool = True, log_errors: bool = True) -> Tuple[Dict[str, str], str]:
    """
    Logs the sanitized exception and returns the safe client payload with its tracking ID.

    The server log gets one line: tracking ID, sanitized traceback and cause chain (credentials,
    paths, IPs and SQL redacted; line breaks escaped so entries cannot be forged). The client gets
    ``{"error": "Internal Server Error", "message": "An unexpected error occurred. Reference: VS-XXXXXXXX",
    "trackingId": "VS-XXXXXXXX"}`` - the same shape as the TypeScript package. With
    ``mask_errors=False`` the message is the error text, passed through the same sanitizer and cut
    to the same length (after redaction).
    """
    tracking_id = generate_tracking_id()

    # Yalnızca açıkça `False` verilirse kapatılır; hatalı türde bir değer korumayı devre dışı bırakmaz.
    if log_errors is not False:
        sanitized = to_single_line(sanitize_text(describe_throwable(e)))
        logger.error("[VibeShield] [%s] Unhandled exception captured: %s", tracking_id, sanitized)

    if mask_errors is not False:
        message = f"An unexpected error occurred. Reference: {tracking_id}"
    else:
        message = sanitize_text(_message_of(e))

    masked_payload = {
        "error": "Internal Server Error",
        "message": message,
        "trackingId": tracking_id,
    }
    return masked_payload, tracking_id
