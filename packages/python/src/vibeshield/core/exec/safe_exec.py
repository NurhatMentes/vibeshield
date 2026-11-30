import errno
import os
import signal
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
# Öldürme isteğinden sonra sürecin toplanması ve okuyucuların bitmesi için tanınan süre (saniye).
_CLEANUP_GRACE = 1.0
_START_ERROR_CODES = {
    errno.ENOENT: "not-found",
    errno.ENOTDIR: "not-found",
    errno.EACCES: "permission-denied",
    errno.EPERM: "permission-denied",
    errno.EMFILE: "resource-exhausted",
    errno.ENFILE: "resource-exhausted",
    errno.EAGAIN: "resource-exhausted",
    errno.ENOMEM: "resource-exhausted",
}
# POSIX'te çocuk kendi oturumunda (süreç grubunda) başlatılır; böylece torunlarıyla birlikte öldürülebilir.
# Windows'ta süreç grubu yoktur: yalnızca doğrudan çocuk öldürülür.
_USE_PROCESS_GROUP = os.name == "posix"


class VibeShieldExecLimitError(RuntimeError):
    """Raised when a program is killed because it ran too long (``limit == 'timeout'``) or printed too much (``'output'``)."""
    def __init__(self, limit: str, message: str):
        super().__init__(f"[VibeShield] Command Execution: {message}")
        self.limit = limit
        self.message = message


class VibeShieldExecStartError(RuntimeError):
    """
    Raised when the program could not be started. ``code`` is one of ``'not-found'``,
    ``'permission-denied'``, ``'resource-exhausted'``, ``'spawn-failed'``; the operating-system error,
    the path and the arguments are deliberately left out.
    """
    def __init__(self, code: str):
        message = f"The program could not be started ({code})."
        super().__init__(f"[VibeShield] Command Execution: {message}")
        self.code = code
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


def _start_error_code(error: BaseException) -> str:
    """Maps an operating-system spawn error to the short public code; nothing else of the error is kept."""
    if isinstance(error, MemoryError):
        return "resource-exhausted"
    if isinstance(error, OSError):
        return _START_ERROR_CODES.get(error.errno, "spawn-failed")
    return "spawn-failed"


def _start_process(argv: List[str], env: Dict[str, str], cwd: Optional[str]) -> "subprocess.Popen[bytes]":
    code = None
    try:
        return subprocess.Popen(
            argv,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            cwd=cwd,
            start_new_session=_USE_PROCESS_GROUP,
        )
    except (OSError, ValueError, MemoryError, subprocess.SubprocessError) as error:
        code = _start_error_code(error)
    # except bloğunun dışında yükseltilir: özgün hata (dosya adı ve argümanlarla) __context__ olarak kalmaz.
    raise VibeShieldExecStartError(code)


def _kill_tree(process: "subprocess.Popen[bytes]") -> None:
    """Kills the program and, where process groups exist, everything it started. Never raises."""
    if _USE_PROCESS_GROUP:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            # Grup çoktan bitmiş (ESRCH) ya da öldürülemiyor (EPERM) olabilir; çağıran yine de beklemez.
            pass
    try:
        process.kill()
    except OSError:
        pass


class _OutputCollector:
    """Reads both pipes on daemon threads and kills the process tree as soon as the shared cap is exceeded."""

    def __init__(self, process: "subprocess.Popen[bytes]", max_bytes: int):
        self._process = process
        self._max_bytes = max_bytes
        self._lock = threading.Lock()
        self._total = 0
        self._threads: List[threading.Thread] = []
        self.overflowed = False
        self.stdout: List[bytes] = []
        self.stderr: List[bytes] = []

    def start(self) -> None:
        """Starts the readers. May raise RuntimeError when no thread can be started."""
        for stream, chunks in ((self._process.stdout, self.stdout), (self._process.stderr, self.stderr)):
            thread = threading.Thread(target=self._drain, args=(stream, chunks), daemon=True)
            thread.start()
            self._threads.append(thread)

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
                        _kill_tree(self._process)
                        return
                    chunks.append(chunk)
        except (OSError, ValueError):
            # Süreç öldürülürken boru kapanmış olabilir; sonuç ana iş parçacığında belirlenir.
            return

    def join(self, deadline: float) -> bool:
        """Waits for the started readers until the deadline; False when a pipe is still open."""
        for thread in self._threads:
            thread.join(max(0.0, deadline - time.monotonic()))
        return not any(thread.is_alive() for thread in self._threads)


def _close_pipes(process: "subprocess.Popen[bytes]") -> None:
    for stream in (process.stdout, process.stderr):
        if stream is not None:
            try:
                stream.close()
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
    a timeout and an output cap. When a limit is hit the program is killed together with the
    processes it started (its process group; on Windows only the program itself) and
    ``VibeShieldExecLimitError`` is raised. The call never waits longer than the timeout plus a
    short clean-up grace, even when the program cannot be killed.

    Args:
        command: Program to run; a key of the policy map (default: ping, nslookup, dig, host, whois).
        args: Arguments for the program.
        options: ``timeout_ms`` (default: the policy's value, else 10 000), ``max_output_bytes``
            (stdout + stderr, default 1 MiB), ``cwd``, ``env``. ``None`` means the default;
            anything else is rejected.
        allowed_commands: Optional policy map replacing the built-in one.

    Returns:
        Dict with ``stdout`` (str), ``stderr`` (str) and ``code`` (int, or None when the program
        was ended by a signal).

    Raises:
        VibeShieldCommandInjectionError: If the command or an argument is rejected.
        VibeShieldCommandPolicyError: If the policy map or an option is invalid.
        VibeShieldExecStartError: If the program could not be started.
        VibeShieldExecLimitError: If the timeout or the output cap is hit.
    """
    opts = _normalize_options(options)
    resolved = resolve_safe_command(command, args, allowed_commands)
    timeout_ms = opts["timeout_ms"] or resolved.timeout_ms or DEFAULT_EXEC_TIMEOUT_MS

    process = _start_process([resolved.command] + resolved.args, opts["env"], opts["cwd"])
    deadline = time.monotonic() + timeout_ms / 1000
    collector = _OutputCollector(process, opts["max_output_bytes"])
    timed_out = False
    readers_failed = False
    finished = False
    try:
        try:
            collector.start()
        except RuntimeError:
            # "can't start new thread": çıktı okunamaz; süreç aşağıda öldürülür ve toplanır.
            readers_failed = True
        if not readers_failed:
            try:
                process.wait(timeout=timeout_ms / 1000)
            except subprocess.TimeoutExpired:
                timed_out = True
            # Süreç bitse bile boruyu elinde tutan bir torun süreç okumayı sonsuza dek bekletebilir.
            if not timed_out and not collector.join(deadline):
                timed_out = True
        finished = not (timed_out or readers_failed or collector.overflowed)
    finally:
        cleanup_deadline = time.monotonic() + _CLEANUP_GRACE
        if not finished:
            _kill_tree(process)
            try:
                # Öldürülemeyen bir süreç (EPERM) çağıranı ömrü boyunca bekletmesin.
                process.wait(timeout=_CLEANUP_GRACE)
            except subprocess.TimeoutExpired:
                pass
        # Okuyucular daemon'dur ve grup öldürülünce boru kapandığı için biter. Bir boru yine de açık
        # kaldıysa (oturumdan ayrılmış ya da öldürülemeyen süreç) akış kapatılmaz: read() içindeki bir
        # akışı kapatmak kilitlenir; çağıran beklemeden döner.
        if collector.join(cleanup_deadline):
            _close_pipes(process)

    if readers_failed:
        raise VibeShieldExecStartError("resource-exhausted")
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
