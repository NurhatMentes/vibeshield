"""
Command-injection protection: an allow-list of programs, each with its own argument policy.

A single character whitelist cannot make an argument safe: ``-f``, ``--output`` or ``-K`` are made of
harmless characters and still let most programs read files, write files or start other programs.
So every allowed command declares which options it accepts and what its positional arguments
must look like; everything else is rejected.

A policy is a dict::

    {
        "allowed_flags": ["-4", {"flag": "-c", "value": {"pattern": "[0-9]{1,3}"}}],
        "max_args": 4,            # default 8, at most 64
        "min_positionals": 1,     # default 0
        "max_positionals": 1,     # default 1 when "argument" is set
        "argument": "hostname-or-ip",
        "default_flags": [{"flag": "-c", "value": "4"}],
        "timeout_ms": 10000,
    }

``argument`` (and a flag ``value``) is 'hostname', 'fqdn' (at least two labels), 'ip', 'hostname-or-ip',
'fqdn-or-ip', 'url' or a pattern. A pattern is ``{"pattern": "..."}`` or a compiled ``re.Pattern``; it must
match the whole value and is always evaluated with ASCII character classes (digit and word classes as in JavaScript).
``None`` for a field means "use the default".
"""

import re
import sys
from types import MappingProxyType
from typing import Any, Callable, Dict, List, Mapping, NamedTuple, Optional, Tuple


class VibeShieldCommandInjectionError(ValueError):
    """Raised when a command or one of its arguments is rejected. Never contains the submitted value."""
    def __init__(self, message: str):
        super().__init__(f"[VibeShield] Command Injection Protection: {message}")
        self.message = message


class VibeShieldCommandPolicyError(ValueError):
    """Raised at setup when a command policy map or a ``safe_exec`` option is invalid."""
    def __init__(self, message: str):
        super().__init__(f"[VibeShield] Command Policy: {message}")
        self.message = message


MAX_COMMAND_TIMEOUT_MS = 300_000
_DEFAULT_MAX_ARGS = 8
_MAX_MAX_ARGS = 64
_MAX_ARGUMENT_LENGTH = 2048
_MAX_URL_LENGTH = 2048
_POLICY_KEYS = (
    "allowed_flags", "max_args", "min_positionals", "max_positionals", "argument", "default_flags", "timeout_ms",
)
_ARGUMENT_KINDS = ("hostname", "fqdn", "ip", "hostname-or-ip", "fqdn-or-ip", "url")
_ASCII_ALNUM = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
_DIGITS = frozenset("0123456789")
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_HOST_LABEL_CHARS = _ASCII_ALNUM | {"-"}
_FLAG_CHARS = _ASCII_ALNUM | frozenset("=._:+-")
_BARE_COMMAND_CHARS = _ASCII_ALNUM | frozenset("._+-")
_TOKEN_CHARS = _ASCII_ALNUM | frozenset("_-.@:")
_URL_TAIL_CHARS = _ASCII_ALNUM | frozenset("-._~!$&'()*+,;=:@/?%#")


# ── Value validators (hand-written and linear so both implementations agree byte for byte) ──

def _is_digits(text: str) -> bool:
    # str.isdigit() tam genişlikli ve diğer Unicode rakamlarını da kabul eder; yalnızca ASCII istenir.
    return len(text) > 0 and all(ch in _DIGITS for ch in text)


def is_strict_ipv4(value: str) -> bool:
    """Dotted decimal only: four parts, 0-255, no leading zeros, no hex/octal/short forms."""
    if len(value) < 7 or len(value) > 15:
        return False
    parts = value.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if len(part) > 3 or not _is_digits(part):
            return False
        if len(part) > 1 and part[0] == "0":
            return False
        if int(part) > 255:
            return False
    return True


def _is_hex_group(part: str) -> bool:
    return 1 <= len(part) <= 4 and all(ch in _HEX_DIGITS for ch in part)


def is_strict_ipv6(value: str) -> bool:
    """RFC 4291 text form without zone id (``%eth0`` is rejected)."""
    if len(value) < 2 or len(value) > 45:
        return False
    compressed_at = value.find("::")
    if compressed_at != value.rfind("::"):
        return False
    compressed = compressed_at >= 0
    head = value[:compressed_at] if compressed else value
    tail = value[compressed_at + 2:] if compressed else ""
    head_parts = head.split(":") if head != "" else []
    tail_parts = tail.split(":") if tail != "" else []
    parts = head_parts + tail_parts
    groups = 0
    for i, part in enumerate(parts):
        if "." in part:
            # Gömülü IPv4 yalnızca en sonda olabilir ("1.2.3.4::" geçersizdir).
            is_last = i == len(parts) - 1 and (not compressed or len(tail_parts) > 0)
            if not is_last or not is_strict_ipv4(part):
                return False
            groups += 2
        else:
            if not _is_hex_group(part):
                return False
            groups += 1
    return groups <= 7 if compressed else groups == 8


def is_hostname(value: str) -> bool:
    """
    ASCII host name: labels of letters, digits and inner hyphens, at most 253 characters.

    A name whose last label is numeric (``1.2.3``, ``2130706433``, ``0x7f000001``) is not a host name:
    resolvers read those as IP addresses, so they must pass the strict IP check instead.
    """
    if len(value) < 1 or len(value) > 253:
        return False
    labels = value.split(".")
    for label in labels:
        if len(label) < 1 or len(label) > 63:
            return False
        if label[0] == "-" or label[-1] == "-":
            return False
        if not all(ch in _HOST_LABEL_CHARS for ch in label):
            return False
    last = labels[-1]
    if _is_digits(last):
        return False
    if len(last) >= 2 and last[0] == "0" and last[1] in ("x", "X"):
        return False
    return True


def is_fqdn(value: str) -> bool:
    """A host name with at least two labels (``example.com``, not ``localhost``)."""
    return "." in value and is_hostname(value)


def _is_ip(value: str) -> bool:
    return is_strict_ipv4(value) or is_strict_ipv6(value)


def _is_hostname_or_ip(value: str) -> bool:
    return is_hostname(value) or _is_ip(value)


def _is_fqdn_or_ip(value: str) -> bool:
    return is_fqdn(value) or _is_ip(value)


def _is_port(value: str) -> bool:
    return 1 <= len(value) <= 5 and _is_digits(value) and int(value) <= 65535


def is_http_url(value: str) -> bool:
    """``http(s)://host[:port][/path][?query][#fragment]``, no credentials, conservative character set."""
    if len(value) > _MAX_URL_LENGTH:
        return False
    lower = value[:8].lower()
    if lower.startswith("https://"):
        rest = value[8:]
    elif lower.startswith("http://"):
        rest = value[7:]
    else:
        return False

    end = len(rest)
    for i, ch in enumerate(rest):
        if ch in "/?#":
            end = i
            break
    authority = rest[:end]
    tail = rest[end:]

    port: Optional[str] = None
    if authority.startswith("["):
        close = authority.find("]")
        if close < 0:
            return False
        host = authority[1:close]
        if not is_strict_ipv6(host):
            return False
        after = authority[close + 1:]
        if after != "":
            if after[0] != ":":
                return False
            port = after[1:]
    else:
        colon = authority.find(":")
        if colon >= 0:
            host = authority[:colon]
            port = authority[colon + 1:]
        else:
            host = authority
        if not is_hostname(host) and not is_strict_ipv4(host):
            return False
    if port is not None and not _is_port(port):
        return False
    return all(ch in _URL_TAIL_CHARS for ch in tail)


# ── Policy compilation ──

class _Matcher(NamedTuple):
    test: Callable[[str], bool]
    label: str


class _CompiledPolicy(NamedTuple):
    flags: Dict[str, Optional[_Matcher]]
    max_args: int
    min_positionals: int
    max_positionals: int
    argument: Optional[_Matcher]
    default_flags: List[Tuple[str, Optional[str]]]
    timeout_ms: Optional[int]


def _full_matcher(source: Any, flags: int, where: str) -> _Matcher:
    # ASCII: \d ve \w JavaScript'teki gibi yalnızca ASCII karakterleri kapsar ("４" ya da "é" eşleşmez).
    # fullmatch: "$" Python'da sondaki satır sonundan önce de eşleşir; tam eşleşme bunu kapatır.
    if not isinstance(source, str):
        raise VibeShieldCommandPolicyError(f"{where} is not a valid pattern.")
    try:
        pattern = re.compile(source, (flags & ~re.UNICODE & ~re.MULTILINE) | re.ASCII)
    except (re.error, ValueError, RecursionError, OverflowError):
        raise VibeShieldCommandPolicyError(f"{where} is not a valid pattern.") from None
    return _Matcher(lambda value: pattern.fullmatch(value) is not None, "value matching the allowed pattern")


def _compile_kind(kind: Any, where: str) -> _Matcher:
    if isinstance(kind, re.Pattern):
        return _full_matcher(kind.pattern, kind.flags, where)
    if isinstance(kind, Mapping):
        if list(kind.keys()) != ["pattern"]:
            raise VibeShieldCommandPolicyError(f"{where} is not a valid pattern.")
        return _full_matcher(kind["pattern"], 0, where)
    if isinstance(kind, str):
        if kind == "hostname":
            return _Matcher(is_hostname, "hostname")
        if kind == "fqdn":
            return _Matcher(is_fqdn, "fully qualified domain name")
        if kind == "ip":
            return _Matcher(_is_ip, "IP address")
        if kind == "hostname-or-ip":
            return _Matcher(_is_hostname_or_ip, "hostname or IP address")
        if kind == "fqdn-or-ip":
            return _Matcher(_is_fqdn_or_ip, "fully qualified domain name or IP address")
        if kind == "url":
            return _Matcher(is_http_url, "URL")
    kinds = ", ".join(f"'{k}'" for k in _ARGUMENT_KINDS)
    raise VibeShieldCommandPolicyError(f"{where} must be one of {kinds} or a pattern.")


def _is_valid_flag_name(flag: Any) -> bool:
    if not isinstance(flag, str) or len(flag) < 2 or len(flag) > 64 or flag == "--":
        return False
    if flag[0] not in "-+":
        return False
    return all(ch in _FLAG_CHARS for ch in flag[1:])


def _is_integer_in_range(value: Any, low: int, high: int) -> bool:
    # bool, int'in alt sınıfıdır; True bir sınır değeri olarak kabul edilmez.
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def _is_command_key(key: Any) -> bool:
    if not isinstance(key, str) or len(key) == 0 or len(key) > 4096:
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in key):
        return False
    # Toplu iş dosyaları cmd.exe üzerinden çalışır; kabuksuz çalıştırma güvencesi onlar için geçerli değildir.
    if key.lower().endswith((".bat", ".cmd")):
        return False
    is_posix_absolute = key[0] == "/"
    is_windows_absolute = (
        len(key) > 3 and key[0] in _ASCII_ALNUM and key[0] not in _DIGITS and key[1] == ":" and key[2] in "\\/"
    )
    if is_posix_absolute or is_windows_absolute:
        segments = re.split(r"[\\/]", key[1:] if is_posix_absolute else key[3:])
        return all(segment not in ("", ".", "..") for segment in segments)
    # Bare program name: PATH üzerinden çözülür, yol ayırıcı içeremez.
    if key[0] not in _ASCII_ALNUM or ".." in key:
        return False
    return all(ch in _BARE_COMMAND_CHARS for ch in key[1:])


def _compile_policy(name: str, policy: Any) -> _CompiledPolicy:
    where = f'Policy for command "{name}"'
    if not isinstance(policy, Mapping):
        raise VibeShieldCommandPolicyError(f"{where} must be a dict.")
    for key in policy:
        if key not in _POLICY_KEYS:
            raise VibeShieldCommandPolicyError(f'{where} has an unknown option "{key}".')

    flags: Dict[str, Optional[_Matcher]] = {}
    allowed_flags = policy.get("allowed_flags")
    if allowed_flags is not None:
        if not isinstance(allowed_flags, (list, tuple)):
            raise VibeShieldCommandPolicyError(f"{where}: allowed_flags must be a list.")
        for entry in allowed_flags:
            if isinstance(entry, str):
                if not _is_valid_flag_name(entry):
                    raise VibeShieldCommandPolicyError(f"{where}: invalid flag name in allowed_flags.")
                flags[entry] = None
            elif (
                isinstance(entry, Mapping)
                and _is_valid_flag_name(entry.get("flag"))
                and all(k in ("flag", "value") for k in entry)
            ):
                flags[entry["flag"]] = _compile_kind(entry.get("value"), f'{where}: value of flag "{entry["flag"]}"')
            else:
                raise VibeShieldCommandPolicyError(f"{where}: invalid flag name in allowed_flags.")

    max_args = _DEFAULT_MAX_ARGS
    if policy.get("max_args") is not None:
        if not _is_integer_in_range(policy["max_args"], 0, _MAX_MAX_ARGS):
            raise VibeShieldCommandPolicyError(f"{where}: max_args must be an integer between 0 and {_MAX_MAX_ARGS}.")
        max_args = policy["max_args"]

    argument = None if policy.get("argument") is None else _compile_kind(policy["argument"], f"{where}: argument")

    # Konumsal argüman sayısı açıkça yükseltilmedikçe birdir: "host ad çözümleyici" gibi ikinci bir
    # konumsal argüman çoğu araçta başka bir anlam taşır.
    max_positionals = 0 if argument is None else min(1, max_args)
    if policy.get("max_positionals") is not None:
        if not _is_integer_in_range(policy["max_positionals"], 0, max_args):
            raise VibeShieldCommandPolicyError(f"{where}: max_positionals must be an integer between 0 and max_args.")
        if policy["max_positionals"] > 0 and argument is None:
            raise VibeShieldCommandPolicyError(f"{where}: max_positionals needs an argument kind.")
        max_positionals = policy["max_positionals"]

    min_positionals = 0
    if policy.get("min_positionals") is not None:
        if not _is_integer_in_range(policy["min_positionals"], 0, max_args):
            raise VibeShieldCommandPolicyError(f"{where}: min_positionals must be an integer between 0 and max_args.")
        min_positionals = policy["min_positionals"]
    if min_positionals > 0 and argument is None:
        raise VibeShieldCommandPolicyError(f"{where}: min_positionals needs an argument kind.")
    if min_positionals > max_positionals:
        raise VibeShieldCommandPolicyError(f"{where}: min_positionals must not exceed max_positionals.")

    timeout_ms = policy.get("timeout_ms")
    if timeout_ms is not None and not _is_integer_in_range(timeout_ms, 1, MAX_COMMAND_TIMEOUT_MS):
        raise VibeShieldCommandPolicyError(
            f"{where}: timeout_ms must be an integer between 1 and {MAX_COMMAND_TIMEOUT_MS}."
        )

    default_flags: List[Tuple[str, Optional[str]]] = []
    raw_defaults = policy.get("default_flags")
    if raw_defaults is not None:
        if not isinstance(raw_defaults, (list, tuple)):
            raise VibeShieldCommandPolicyError(f"{where}: default_flags must be a list.")
        for entry in raw_defaults:
            valid = (
                isinstance(entry, Mapping)
                and isinstance(entry.get("flag"), str)
                and entry.get("flag") in flags
                and all(k in ("flag", "value") for k in entry)
            )
            if not valid:
                raise VibeShieldCommandPolicyError(f"{where}: every default flag must be listed in allowed_flags.")
            matcher = flags[entry["flag"]]
            value = entry.get("value")
            value_ok = value is None if matcher is None else isinstance(value, str) and matcher.test(value)
            if not value_ok:
                raise VibeShieldCommandPolicyError(
                    f"{where}: the value of a default flag does not satisfy its own policy."
                )
            default_flags.append((entry["flag"], value))

    return _CompiledPolicy(flags, max_args, min_positionals, max_positionals, argument, default_flags, timeout_ms)


def _compile_policies(allowed_commands: Any) -> Dict[str, _CompiledPolicy]:
    if isinstance(allowed_commands, (list, tuple, set, frozenset)):
        raise VibeShieldCommandPolicyError(
            "allowed_commands must be a policy map ({ command: policy }). A list of command names is no longer "
            "accepted: every command needs an argument policy that says which options and arguments it may receive."
        )
    if not isinstance(allowed_commands, Mapping):
        raise VibeShieldCommandPolicyError("allowed_commands must be a policy map ({ command: policy }).")
    compiled: Dict[str, _CompiledPolicy] = {}
    for name, policy in allowed_commands.items():
        if not _is_command_key(name):
            raise VibeShieldCommandPolicyError(
                "A command name in allowed_commands must be a bare program name or an absolute path, "
                "and not a .bat/.cmd file."
            )
        compiled[name] = _compile_policy(name, policy)
    return compiled


# ── Built-in policies ──

_DNS_RECORD_TYPE = MappingProxyType({"pattern": "(A|AAAA|CAA|CNAME|MX|NS|PTR|SOA|SRV|TXT)"})
_PING_COUNT = MappingProxyType({"pattern": "[1-9][0-9]{0,2}"})


def build_default_command_policies(is_windows: bool) -> Mapping[str, Mapping[str, Any]]:
    """
    Built-in policies. Only programs that cannot read or write local files or start other programs
    through their options are listed; anything else needs an explicit policy from the developer.
    Each accepts exactly one target: a second positional argument would choose the resolver
    (``host name server``) or, for dig, add queries and bare type/class keywords.
    """
    # ping sınırsız çalışmasın: Windows varsayılanı zaten 4 pakettir, POSIX'te sayı verilmezse sonsuzdur.
    count_flag = "-n" if is_windows else "-c"
    policies: Dict[str, Dict[str, Any]] = {
        "ping": {
            "allowed_flags": ({"flag": count_flag, "value": _PING_COUNT}, "-4", "-6"),
            "default_flags": ({"flag": count_flag, "value": "4"},),
            "argument": "hostname-or-ip",
            "min_positionals": 1,
            "max_positionals": 1,
            "max_args": 4,
        },
        "nslookup": {
            "allowed_flags": (
                "-type=A", "-type=AAAA", "-type=CNAME", "-type=MX", "-type=NS", "-type=PTR", "-type=SOA", "-type=TXT",
            ),
            "argument": "hostname-or-ip",
            "min_positionals": 1,
            "max_positionals": 1,
            "max_args": 2,
        },
        "dig": {
            "allowed_flags": (
                "+short", "+noall", "+answer", "+tcp", "-4", "-6",
                {"flag": "-t", "value": _DNS_RECORD_TYPE},
                {"flag": "-x", "value": "ip"},
            ),
            # dig, noktasız bir konumsal argümanı kayıt türü ya da sınıf (any, axfr, ch, type255) olarak
            # yorumlayabilir; en az iki etiketli ad zorunlu tutulduğunda bu anahtar sözcükler geçemez.
            "argument": "fqdn-or-ip",
            "max_positionals": 1,
            "max_args": 8,
        },
        "host": {
            "allowed_flags": ("-4", "-6", {"flag": "-t", "value": _DNS_RECORD_TYPE}),
            "argument": "hostname-or-ip",
            "min_positionals": 1,
            "max_positionals": 1,
            "max_args": 5,
        },
        "whois": {
            "argument": "hostname-or-ip",
            "min_positionals": 1,
            "max_positionals": 1,
            "max_args": 1,
        },
    }
    return MappingProxyType({
        name: MappingProxyType({
            key: tuple(MappingProxyType(dict(v)) if isinstance(v, dict) else v for v in value)
            if isinstance(value, tuple) else value
            for key, value in policy.items()
        })
        for name, policy in policies.items()
    })


#: Default allow-list: ``ping``, ``nslookup``, ``dig``, ``host``, ``whois`` (read-only).
DEFAULT_COMMAND_POLICIES = build_default_command_policies(sys.platform == "win32")

_DEFAULT_COMPILED = _compile_policies(DEFAULT_COMMAND_POLICIES)


# ── Argument validation ──

def _has_forbidden_character(value: str) -> bool:
    """True for control characters, line/paragraph separators and lone surrogates."""
    for ch in value:
        code = ord(ch)
        if code < 0x20 or 0x7F <= code <= 0x9F or code in (0x2028, 0x2029) or 0xD800 <= code <= 0xDFFF:
            return True
    return False


def _utf16_length(value: str) -> int:
    # Uzunluk sınırı TypeScript ile aynı birimde (UTF-16 kod birimi) ölçülür.
    return len(value) + sum(1 for ch in value if ord(ch) > 0xFFFF)


def _check_argument_basics(arg: Any, index: int) -> None:
    if not isinstance(arg, str):
        raise VibeShieldCommandInjectionError(f"Argument at index {index} must be a string.")
    if len(arg) == 0:
        raise VibeShieldCommandInjectionError(f"Argument at index {index} is empty.")
    if _utf16_length(arg) > _MAX_ARGUMENT_LENGTH:
        raise VibeShieldCommandInjectionError(f"Argument at index {index} is too long.")
    if _has_forbidden_character(arg):
        raise VibeShieldCommandInjectionError(f"Argument at index {index} contains control or invalid characters.")


class ResolvedCommand(NamedTuple):
    """Validated command line, ready to be spawned without a shell."""
    command: str
    args: List[str]
    timeout_ms: Optional[int]


def resolve_safe_command(command: Any, args: Any, allowed_commands: Optional[Mapping[str, Any]] = None) -> ResolvedCommand:
    """
    Validates a command line against the allow-list and returns the exact command and argument
    vector to execute (default flags included). The command is looked up as given: no stripping,
    so what is validated is what runs.

    Raises:
        VibeShieldCommandInjectionError: If the command or an argument is rejected.
        VibeShieldCommandPolicyError: If ``allowed_commands`` is not a valid policy map.
    """
    policies = _DEFAULT_COMPILED if allowed_commands is None else _compile_policies(allowed_commands)
    if not isinstance(command, str):
        raise VibeShieldCommandInjectionError("Command must be a string.")
    policy = policies.get(command)
    if policy is None:
        if "/" in command or "\\" in command or ".." in command:
            raise VibeShieldCommandInjectionError("Path injection or traversal detected in command.")
        raise VibeShieldCommandInjectionError("Command is not in the allowed list.")
    if not isinstance(args, (list, tuple)):
        raise VibeShieldCommandInjectionError("Arguments must be an array of strings.")
    if len(args) > policy.max_args:
        raise VibeShieldCommandInjectionError(f"Too many arguments (maximum {policy.max_args}).")

    accepted: List[str] = []
    seen_flags = set()
    positionals = 0
    i = 0
    while i < len(args):
        arg = args[i]
        _check_argument_basics(arg, i)
        if arg in policy.flags:
            seen_flags.add(arg)
            accepted.append(arg)
            value_matcher = policy.flags[arg]
            if value_matcher is not None:
                i += 1
                if i >= len(args):
                    raise VibeShieldCommandInjectionError(f"Option at index {i - 1} requires a value.")
                value = args[i]
                _check_argument_basics(value, i)
                if not value_matcher.test(value):
                    raise VibeShieldCommandInjectionError(f"Value at index {i} is not valid for its option.")
                accepted.append(value)
        elif arg.startswith("-"):
            raise VibeShieldCommandInjectionError(f"Option at index {i} is not allowed for this command.")
        else:
            if policy.argument is None:
                raise VibeShieldCommandInjectionError("Positional arguments are not allowed for this command.")
            if positionals >= policy.max_positionals:
                raise VibeShieldCommandInjectionError(
                    f"Too many positional arguments (maximum {policy.max_positionals})."
                )
            if not policy.argument.test(arg):
                raise VibeShieldCommandInjectionError(
                    f"Argument at index {i} is not a valid {policy.argument.label}."
                )
            positionals += 1
            accepted.append(arg)
        i += 1
    if positionals < policy.min_positionals:
        raise VibeShieldCommandInjectionError("Missing required argument.")

    defaults: List[str] = []
    for flag, value in policy.default_flags:
        if flag in seen_flags:
            continue
        defaults.append(flag)
        if value is not None:
            defaults.append(value)
    return ResolvedCommand(command, defaults + accepted, policy.timeout_ms)


def validate_safe_command(command: str, args: List[str], allowed_commands: Optional[Mapping[str, Any]] = None) -> List[str]:
    """
    Validates that a command and its arguments satisfy the command's policy.

    Args:
        command: Program to run; must be a key of the policy map, exactly as written there.
        args: Arguments for the program.
        allowed_commands: Optional policy map replacing the built-in one.

    Returns:
        The argument vector that would be executed (default flags included).

    Raises:
        VibeShieldCommandInjectionError: If validation fails.
        VibeShieldCommandPolicyError: If ``allowed_commands`` is not a valid policy map.
    """
    return resolve_safe_command(command, args, allowed_commands).args


def sanitize_shell_input(input_str: str) -> str:
    """
    Checks one value that is going to be passed as a single positional argument: letters, digits
    and ``_ - . @ :`` only, and it must not start with ``-`` (that would make it an option).

    This is a character check for one token. It does not know which program receives the value;
    use ``validate_safe_command`` / ``safe_exec`` for a whole command line.

    Raises:
        VibeShieldCommandInjectionError: If the value is rejected.
    """
    if not isinstance(input_str, str):
        raise VibeShieldCommandInjectionError("Input must be a string.")
    if "\x00" in input_str:
        raise VibeShieldCommandInjectionError("Null byte injection detected.")
    if len(input_str) == 0 or len(input_str) > _MAX_ARGUMENT_LENGTH:
        raise VibeShieldCommandInjectionError("Input contains forbidden characters.")
    if not all(ch in _TOKEN_CHARS for ch in input_str):
        raise VibeShieldCommandInjectionError("Input contains forbidden characters.")
    if input_str[0] == "-":
        raise VibeShieldCommandInjectionError("Input must not start with \"-\".")
    return input_str
