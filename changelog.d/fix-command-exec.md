### Security — command execution and runtime JSON guard (TypeScript + Python)
- **Option injection closed.** `validateSafeCommand` / `safeExec` (`validate_safe_command` / `safe_exec`) used one character whitelist for every argument, which accepted `-o`, `-K`, `-T`, `-f` and friends: with the default allow-list this gave file read (`curl -K cfg`, `git grep --no-index`, `dig -f .env`), file write (`curl -o`, `wget -O`) and execution of programs outside the allow-list (`git config core.fsmonitor …`). Every allowed command now has an argument policy: an argument starting with `-` is rejected unless it is exactly one of the command's allowed flags, and positional arguments must match the policy's kind (`hostname`, `ip`, `hostname-or-ip`, `url` or a pattern).
- Host names and IP addresses are validated strictly and identically in both languages: no control characters, no trailing newline (Python accepted `"example.com\n"`), no `/`, no shorthand IP forms (`2130706433`, `0x7f000001`, `0177.0.0.1`), no IPv6 zone id.
- `safeExec` / `safe_exec` can no longer crash or hang the caller: default timeout of 10 s (at most 300 s) and a 1 MiB cap on stdout + stderr together. On either limit the program is killed and `VibeShieldExecLimitError` is raised (a rejected promise in TypeScript). In TypeScript an endless output used to throw `RangeError: Invalid string length` inside a stream handler and kill the whole process.
- The child process gets no stdin and, unless `env` is passed, only `PATH` and the locale variables instead of the whole parent environment.
- The command is looked up exactly as given and executed in that same form (`" git "` used to pass validation and then fail to start). Non-string and nested-array arguments are a `VibeShieldCommandInjectionError` instead of a `TypeError` (a nested array used to be spawned in TypeScript).
- `safeJsonParse` / `enforceSafeJson` accept only strings (TypeScript) or `str` / UTF-8 `bytes` / `bytearray` (Python). A `Buffer`, a one-element array or a `bytes` body used to skip the depth limit entirely. `maxDepth` / `max_depth` must be a positive integer (`NaN` or `"abc"` disabled the check) and is clamped to 256, so a huge value can no longer end in a stack overflow reported as malformed JSON.
- New size limit `maxBytes` / `max_bytes` (default 1 MiB), checked before anything is parsed.
- `NaN`, `Infinity`, `-Infinity` and numbers outside the double range (`1e999`, 400-digit integers) are rejected in both languages; Python used to accept them.
- Error messages of this area never contain the submitted command, argument or JSON text (the JSON engine's message, which quotes the input, is no longer appended to `Malformed JSON payload`).

### Changed (breaking) — command execution and runtime JSON guard
- Default allow-list is now `ping`, `nslookup`, `dig`, `host`, `whois`. **`curl`, `wget` and `git` were removed**: their options read and write files and run other programs. Register a policy for them explicitly if you need them.
- `allowedCommands` / `allowed_commands` (4th argument of `safeExec`, 3rd of `validateSafeCommand`) is a policy map `{ command: policy }`. The old list of bare command names is refused with `VibeShieldCommandPolicyError`, which explains that every command needs an argument policy.
- `ping` always runs with a bounded count: `-c 4` (`-n 4` on Windows) is added when the caller passes none. Only `-c <1-999>`, `-4`, `-6` are accepted.
- `safeExec` options are limited to `timeoutMs`, `maxOutputBytes`, `cwd`, `env` (`timeout_ms`, `max_output_bytes`, `cwd`, `env` in Python). `shell`, `stdio`, `stdout`, `stderr`, `capture_output`, `text` and every other spawn option are refused with a clear `VibeShieldCommandPolicyError` (Python used to fail with a `ValueError` from `subprocess`, TypeScript passed them through).
- Python `safe_exec` returns output decoded as UTF-8 without newline translation, `code` is `None` when the program was ended by a signal, and failures to start are no longer logged before being re-raised.
- `sanitizeShellInput` / `sanitize_shell_input` rejects values starting with `-` and no longer quotes the input in its error message. It remains a character check for a single token.
- Validation messages changed (they no longer contain the value), e.g. `Command is not in the allowed list.`, `Option at index 0 is not allowed for this command.`.
- `safeJsonParse` / `safe_json_parse` keep keys named `constructor` and `prototype` as ordinary own data properties (they used to be dropped silently, losing data); `__proto__` is still dropped at every level. Code that deep-merges the parsed value into another object must guard those keys itself.
- `enforceSafeJson` / `enforce_safe_json` return an object as documented: JSON that is not an object (`null`, arrays, numbers, strings) and `null` / `undefined` / `None` input are rejected with `VibeShieldDeserializationError`. An empty or JSON-whitespace body still yields `{}`. The TypeScript return type is `Record<string, unknown>` (was `any`); the second parameter accepts a number or `{ maxDepth, maxBytes }`.
- `safeJsonReviver` (TypeScript, deep import only) was removed.

### Added — command execution and runtime JSON guard
- `CommandPolicy` / `CommandPolicyMap` (`allowedFlags`, `argument`, `maxArgs`, `minPositionals`, `defaultFlags`, `timeoutMs`; snake_case keys in Python), `DEFAULT_COMMAND_POLICIES`, `VibeShieldCommandPolicyError`, `VibeShieldExecLimitError` (`limit` is `'timeout'` or `'output'`).
- `validateSafeCommand` / `validate_safe_command` return the argument vector that would be executed (default flags included).
- Shared vectors `test-vectors/command-policy.json` and `test-vectors/safe-json.json`, asserted by both test suites.
- AI rule templates in `ai-rules/` no longer present `safeExec` as the alternative to `eval()` / `exec()`: it runs an allow-listed external program with validated arguments and is not a way to evaluate code.

### Security — command execution, review round (TypeScript + Python)
- TypeScript: a failed spawn (file-descriptor exhaustion, missing program) no longer produces an untyped `TypeError`, an unhandled `'error'` event that killed the Node process, or a second uncaught error from the timeout timer. The `error` listener is attached before any stream is touched, missing stdio streams are tolerated and the promise settles exactly once.
- Python: the timeout is honoured even when the program cannot be killed (`PermissionError`, e.g. a setuid child): the call returns after the timeout plus a clean-up grace of one second instead of blocking for the child's whole lifetime. If a reader thread cannot be started the child is killed and reaped instead of being left running.
- The program runs in its own process group (`detached` in Node, `start_new_session` in Python) and the whole group is killed on a timeout or on the output cap: descendants no longer outlive the call, and Python no longer leaks two reader threads and two pipe descriptors per call. On Windows only the program itself is killed.
- The built-in policies accept exactly one target. `host name attacker-ns` and `nslookup name evil-ns` let the caller choose the resolver; `dig +tcp axfr name`, `dig name any` and `dig version.bind txt ch` bypassed the `-t` allow-list through bare type/class keywords and ran several queries per call; `ping` accepted several hosts. `dig` additionally requires a name with at least two labels (or an IP address), which no type or class keyword can satisfy.
- Custom patterns behave the same in both languages for `\d` and `\w`: Python evaluates every pattern with ASCII character classes (it accepted `４`, `٣`, `é`).
- TypeScript: the exported `DEFAULT_COMMAND_POLICIES` contain no `RegExp` object any more (one shared instance could be rewritten with `.compile()` and weakened every policy map built from the defaults); the object is deeply frozen and the built-in policies are compiled from a private copy.
- Python: typed JSON errors no longer keep the decoder's exception reachable through `__context__` (`JSONDecodeError.doc` and `UnicodeDecodeError.object` hold the whole payload).

### Changed (breaking) — command execution, review round
- New policy field `maxPositionals` / `max_positionals`, default **1**. A policy that needs more positional arguments must say so.
- Built-in policies: one positional argument each; `nslookup name server` and `dig name TYPE` are rejected (use `-type=` / `-t`), `dig` rejects single-label names.
- A program that cannot be started raises `VibeShieldExecStartError` with `code` `not-found`, `permission-denied`, `resource-exhausted` or `spawn-failed` (was Node's `Error: spawn … ENOENT` carrying `spawnargs`, and `FileNotFoundError` / `PermissionError` in Python).
- `null` / `None` for an option or a policy field means "use the default" in both languages (TypeScript used to reject `null`); `max_depth` / `max_bytes` above 2^53 − 1 are rejected in Python as in TypeScript.
- Policy keys ending in `.bat` / `.cmd` are refused (Windows runs them through `cmd.exe`).

### Added — command execution, review round
- `VibeShieldExecStartError`; argument kinds `fqdn` and `fqdn-or-ip`; the portable pattern form `{ pattern: '...' }` for `argument` and flag values, compiled identically in both languages.
