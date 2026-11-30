import os
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Mapping, Optional

from .command_sanitizer import (
    MAX_COMMAND_TIMEOUT_MS,
    VibeShieldCommandPolicyError,
    resolve_safe_command,
)

DEFAULT_EXEC_TIMEOUT_MS = 10_000
DEFAULT_MAX_OUTPUT_BYTES = 1024 * 1024
MAX_OUTPUT_BYTES_LIMIT = 64 * 1024 * 1024

_OPTION_KEYS = ("timeout_ms", "max_output_bytes", "cwd", "env")
_POSIX_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "LC_CTYPE")
_WINDOWS_ENV_KEYS = ("PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "TEMP", "TMP")
_READ_CHUNK = 65536


class VibeShieldExecLimitError(RuntimeError):
    """Raised when a program is killed because it ran too long (``limit == 'timeout'``) or printed too much (``'output'``)."""
    def __init__(self, limit: str, message: str):
        super().__init__(f"[VibeShield] Command Execution: {message}")
        self.limit = limit
        self.message = message


def _is_integer_in_range(value: Any, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def _minimal_env() -> Dict[str, str]:
    """The child only needs PATH to be found and a locale; secrets in the parent environment stay behind."""
    if sys.platform == "win32":
        return {key: value for key, value in os.environ.items() if key.upper() in _WINDOWS_ENV_KEYS}
    return {key: os.environ[key] for key in _POSIX_ENV_KEYS if key in os.environ}


def _normalize_options(options: Any) -> Dict[str, Any]:
    if options is None:
        options = {}
    if not isinstance(options, Mapping):
        raise VibeShieldCommandPolicyError("safe_exec options must be a dict.")
    for key in options:
        if key == "shell":
            raise VibeShieldCommandPolicyError('The "shell" option is not supported: safe_exec never runs a shell.')
        if key not in _OPTION_KEYS:
            raise VibeShieldCommandPolicyError(
                f'Unsupported safe_exec option "{key}". Output is always captured; '
                f"supported options: {', '.join(_OPTION_KEYS)}."
            )
    timeout_ms = options.get("timeout_ms")
    if timeout_ms is not None and not _is_integer_in_range(timeout_ms, 1, MAX_COMMAND_TIMEOUT_MS):
        raise VibeShieldCommandPolicyError(f"timeout_ms must be an integer between 1 and {MAX_COMMAND_TIMEOUT_MS}.")
    max_output_bytes = options.get("max_output_bytes")
    if max_output_bytes is not None and not _is_integer_in_range(max_output_bytes, 1, MAX_OUTPUT_BYTES_LIMIT):
        raise VibeShieldCommandPolicyError(
            f"max_output_bytes must be an integer between 1 and {MAX_OUTPUT_BYTES_LIMIT}."
        )
    cwd = options.get("cwd")
    if cwd is not None and (not isinstance(cwd, str) or cwd == "" or "\x00" in cwd):
        raise VibeShieldCommandPolicyError("cwd must be a non-empty string.")
    env = options.get("env")
    if env is None:
        env = _minimal_env()
    else:
        valid = isinstance(env, Mapping) and all(
            isinstance(key, str) and isinstance(value, str)
            and key != "" and "=" not in key and "\x00" not in key and "\x00" not in value
            for key, value in env.items()
        )
        if not valid:
            raise VibeShieldCommandPolicyError("env must be a dict of string values.")
        env = dict(env)
    return {
        "timeout_ms": timeout_ms,
        "max_output_bytes": DEFAULT_MAX_OUTPUT_BYTES if max_output_bytes is None else max_output_bytes,
        "cwd": cwd,
        "env": env,
    }


class _OutputCollector:
    """Reads both pipes on daemon threads and kills the process as soon as the shared cap is exceeded."""

    def __init__(self, process: "subprocess.Popen[bytes]", max_bytes: int):
        self._process = process
        self._max_bytes = max_bytes
        self._lock = threading.Lock()
        self._total = 0
        self.overflowed = False
        self.stdout: List[bytes] = []
        self.stderr: List[bytes] = []
        self._threads = [
            threading.Thread(target=self._drain, args=(process.stdout, self.stdout), daemon=True),
            threading.Thread(target=self._drain, args=(process.stderr, self.stderr), daemon=True),
        ]
        for thread in self._threads:
            thread.start()

    def _drain(self, stream: Any, chunks: List[bytes]) -> None:
        try:
            while True:
                chunk = stream.read1(_READ_CHUNK)
                if not chunk:
                    return
                with self._lock:
                    if self.overflowed:
                        return
                    self._total += len(chunk)
                    if self._total > self._max_bytes:
                        self.overflowed = True
                        _kill(self._process)
                        return
                    chunks.append(chunk)
        except (OSError, ValueError):
            # Süreç öldürülürken boru kapanmış olabilir; sonuç ana iş parçacığında belirlenir.
            return

    def join(self, deadline: float) -> bool:
        """Waits for both readers until the deadline; False when a pipe is still open (held by a descendant)."""
        for thread in self._threads:
            thread.join(max(0.0, deadline - time.monotonic()))
        return not any(thread.is_alive() for thread in self._threads)


def _kill(process: "subprocess.Popen[bytes]") -> None:
    try:
        process.kill()
    except OSError:
        pass


def safe_exec(
    command: str,
    args: List[str],
    options: Optional[Mapping[str, Any]] = None,
    allowed_commands: Optional[Mapping[str, Any]] = None,
) -> dict:
    """
    Runs an allow-listed external program with validated arguments, without a shell.

    It is not a way to evaluate code: only programs that have a policy can run, and only with the
    options and arguments their policy allows. The program gets no stdin, a minimal environment,
    a timeout and an output cap; when a limit is hit the program is killed and
    ``VibeShieldExecLimitError`` is raised.

    Args:
        command: Program to run; a key of the policy map (default: ping, nslookup, dig, host, whois).
        args: Arguments for the program.
        options: ``timeout_ms`` (default: the policy's value, else 10 000), ``max_output_bytes``
            (stdout + stderr, default 1 MiB), ``cwd``, ``env``. Anything else is rejected.
        allowed_commands: Optional policy map replacing the built-in one.

    Returns:
        Dict with ``stdout`` (str), ``stderr`` (str) and ``code`` (int, or None when the program
        was ended by a signal).

    Raises:
        VibeShieldCommandInjectionError: If the command or an argument is rejected.
        VibeShieldCommandPolicyError: If the policy map or an option is invalid.
        VibeShieldExecLimitError: If the timeout or the output cap is hit.
    """
    opts = _normalize_options(options)
    resolved = resolve_safe_command(command, args, allowed_commands)
    timeout_ms = opts["timeout_ms"] or resolved.timeout_ms or DEFAULT_EXEC_TIMEOUT_MS

    process = subprocess.Popen(
        [resolved.command] + resolved.args,
        shell=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=opts["env"],
        cwd=opts["cwd"],
    )
    deadline = time.monotonic() + timeout_ms / 1000
    collector = _OutputCollector(process, opts["max_output_bytes"])
    timed_out = False
    try:
        try:
            process.wait(timeout=timeout_ms / 1000)
        except subprocess.TimeoutExpired:
            timed_out = True
        # Süreç bitse bile boruyu elinde tutan bir torun süreç okumayı sonsuza dek bekletebilir.
        if not timed_out and not collector.join(deadline):
            timed_out = True
    finally:
        if process.poll() is None:
            _kill(process)
            process.wait()
        # Okuyucular daemon'dur: boru bir torun süreçte açık kaldıysa çağıran yine de beklemez.
        # Akışlar yalnızca okuyucular bittiyse kapatılır (read() içindeki bir akışı kapatmak kilitlenir).
        if collector.join(time.monotonic() + 1.0):
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    stream.close()

    if collector.overflowed:
        raise VibeShieldExecLimitError("output", f"Command output exceeded {opts['max_output_bytes']} bytes.")
    if timed_out:
        raise VibeShieldExecLimitError("timeout", f"Command timed out after {timeout_ms} ms.")

    code = process.returncode
    return {
        "stdout": b"".join(collector.stdout).decode("utf-8", errors="replace"),
        "stderr": b"".join(collector.stderr).decode("utf-8", errors="replace"),
        "code": code if code is not None and code >= 0 else None,
    }
