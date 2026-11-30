import time

from .log_format import format_milliseconds, to_single_line


def start_audit_timer() -> int:
    """Starts a monotonic timer (`time.perf_counter_ns()`, nanoseconds)."""
    return time.perf_counter_ns()


def end_audit_timer(start_time: int) -> float:
    """Elapsed time since `start_time` in milliseconds."""
    return (time.perf_counter_ns() - start_time) / 1_000_000


def _request_label(method: str, path: str) -> str:
    # Yöntem ve yol istemciden gelir; satır sonu içerirlerse sahte log satırı üretemesinler.
    return f"{to_single_line(str(method))} {to_single_line(str(path))}"


def log_audit(method: str, path: str, status: int, duration_ms: float) -> None:
    """`[VIBESHIELD AUDIT] GET /api/users - Status: 200 - Duration: 12.345ms`"""
    print(
        f"[VIBESHIELD AUDIT] {_request_label(method, path)} - Status: {int(status)} - "
        f"Duration: {format_milliseconds(duration_ms)}ms"
    )


def log_performance_warning(method: str, path: str, duration_ms: float, threshold: float) -> None:
    """`[VIBESHIELD PERFORMANCE WARNING] POST /api/checkout - Duration: 600.000ms - Threshold: 500.000ms`"""
    print(
        f"[VIBESHIELD PERFORMANCE WARNING] {_request_label(method, path)} - "
        f"Duration: {format_milliseconds(duration_ms)}ms - Threshold: {format_milliseconds(threshold)}ms"
    )
