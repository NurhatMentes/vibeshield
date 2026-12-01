"""
Runs every Python code block of the README files against the real package.

A block is executed (top-level ``await`` allowed) in a namespace that supplies the names a sample uses
without defining them (``request``, ``secret``, ``db``, ...): they stand for the reader's own code, everything
imported from ``vibeshield`` is real. Nothing touches the network: DNS is answered locally, and the one sample
that performs an outbound call (``vibe_fetch``) is compiled and its call is bound to the real signature.

Run with: python scripts/check_readme_examples.py
"""

import ast
import asyncio
import inspect
import os
import re
import socket
import types
from pathlib import Path
from typing import Any, Dict, List, Tuple
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
README_FILES = ["README.md", "packages/typescript/README.md", "packages/python/README.md"]


def extract_blocks(files: List[str] = README_FILES) -> List[Tuple[str, int, str, str]]:
    blocks: List[Tuple[str, int, str, str]] = []
    for name in files:
        text = (REPO_ROOT / name).read_text(encoding="utf-8")
        for match in re.finditer(r"^```(\w+)[^\n]*\n(.*?)^```", text, re.S | re.M):
            blocks.append((name, text[: match.start()].count("\n") + 1, match.group(1), match.group(2)))
    return blocks


class _Anything:
    """Stands for the reader's database, ORM or client: any attribute, any call."""

    def __getattr__(self, name: str) -> "_Anything":
        return _Anything()

    def __call__(self, *args: Any, **kwargs: Any) -> "_Anything":
        return _Anything()


def _namespace() -> Dict[str, Any]:
    from fastapi import FastAPI, HTTPException, Request
    from werkzeug.middleware.proxy_fix import ProxyFix

    import vibeshield

    webhook_secret = "w" * 40
    raw_body = b'{"event": "paid"}'
    request = types.SimpleNamespace(
        method="POST",
        headers={"x-signature": vibeshield.generate_hmac(raw_body, webhook_secret), "origin": "https://app.example.com"},
        state=types.SimpleNamespace(),
    )

    async def json() -> Dict[str, str]:
        return {"prompt": "Hello"}

    request.json = json

    async def call_model(*messages: str) -> str:
        return "Hello! How can I help?"

    return {
        "__name__": "readme_sample",
        "os": os,
        "request": request,
        "raw_body": raw_body,
        "WEBHOOK_SECRET": webhook_secret,
        "HTTPException": HTTPException,
        "Request": Request,
        "FastAPI": FastAPI,
        "ProxyFix": ProxyFix,
        "app": FastAPI(),
        "secret": "k" * 40,
        "payload": "{}",
        "password": "Correct-horse-battery-7",
        "user": types.SimpleNamespace(password_hash=""),
        "db": _Anything(),
        "BILLING_SYSTEM_PROMPT": "You are a billing assistant.",
        "call_model": call_model,
    }


def _local_dns(host: str, *args: Any, **kwargs: Any):
    if host.endswith(".nip.io"):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]
    raise OSError(f"the README check does not use the network ({host})")


def _bind_calls(code: str, function_name: str, function: Any) -> None:
    """Every call of `function_name` in the block must fit the real signature."""
    signature = inspect.signature(function)
    for node in ast.walk(ast.parse(code)):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == function_name:
            signature.bind(*[None] * len(node.args), **{keyword.arg: None for keyword in node.keywords if keyword.arg})


async def _run(code: str, namespace: Dict[str, Any]) -> None:
    compiled = compile(code, "<readme block>", "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)
    result = eval(compiled, namespace)
    if asyncio.iscoroutine(result):
        await result


def _no_process(*args: Any, **kwargs: Any):
    from vibeshield.core.exec.safe_exec import VibeShieldExecStartError

    raise VibeShieldExecStartError("[VibeShield] README check: no process is started.")


def check_readme_python() -> Tuple[int, List[str]]:
    """Returns (number of blocks checked, errors as `file:line: message`)."""
    import vibeshield
    from vibeshield.core.exec.safe_exec import VibeShieldExecStartError

    errors: List[str] = []
    checked = 0
    for name, line, language, code in extract_blocks():
        if language != "python":
            continue
        checked += 1
        where = f"{name}:{line}"
        try:
            if "vibe_fetch(" in code:
                compile(code, "<readme block>", "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)
                _bind_calls(code, "vibe_fetch", vibeshield.vibe_fetch)
                continue
            namespace = _namespace()
            # Örnekler hiçbir zaman gerçek bir program başlatmaz (ağ yok, makineye bağımlılık yok):
            # komut satırı ilkeden geçtiyse başlatma adımı burada kesilir.
            with mock.patch("vibeshield.core.exec.safe_exec._start_process", side_effect=_no_process), mock.patch("socket.getaddrinfo", _local_dns), mock.patch.dict(os.environ, {"VIBESHIELD_SECRET": "s" * 40, "JWT_SECRET": "mQ7vK2xR9tLw4NbZp8Yc1HdF6jUe3SaGoXiT5VnB0rEkPzCyAqWhDfMuJlOg"}):
                asyncio.run(_run(code, namespace))
        except VibeShieldExecStartError:
            # safe_exec accepted the command line (policy passed); the check starts no program.
            pass
        except BaseException as error:  # noqa: BLE001 - report every kind of failure
            errors.append(f"{where}: {type(error).__name__}: {str(error)[:200]}")
    return checked, errors
