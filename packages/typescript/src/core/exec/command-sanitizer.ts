/**
 * Command-injection protection: an allow-list of programs, each with its own argument policy.
 *
 * A single character whitelist cannot make an argument safe: `-f`, `--output` or `-K` are made of
 * harmless characters and still let most programs read files, write files or start other programs.
 * So every allowed command declares which options it accepts and what its positional arguments
 * must look like; everything else is rejected.
 */

/**
 * Thrown when a command or one of its arguments is rejected.
 * Messages never contain the submitted value.
 */
export class VibeShieldCommandInjectionError extends Error {
  constructor(message: string) {
    super(`[VibeShield] Command Injection Protection: ${message}`);
    this.name = 'VibeShieldCommandInjectionError';
    Object.setPrototypeOf(this, VibeShieldCommandInjectionError.prototype);
  }
}

/**
 * Thrown at setup when a command policy map or a `safeExec` option is invalid.
 * This is a programming error of the caller, not a rejected user input.
 */
export class VibeShieldCommandPolicyError extends Error {
  constructor(message: string) {
    super(`[VibeShield] Command Policy: ${message}`);
    this.name = 'VibeShieldCommandPolicyError';
    Object.setPrototypeOf(this, VibeShieldCommandPolicyError.prototype);
  }
}

/** A pattern written as text: `{ pattern: '[0-9]{1,3}' }`. Compiled identically in TypeScript and Python. */
export interface PatternSpec {
  pattern: string;
}

/**
 * What a positional argument (or an option value) must look like.
 * `fqdn` is a host name with at least two labels. A pattern (RegExp or `{ pattern }`) must match the whole value.
 */
export type ArgumentKind = 'hostname' | 'fqdn' | 'ip' | 'hostname-or-ip' | 'fqdn-or-ip' | 'url' | RegExp | PatternSpec;

/** An option that consumes the next argument as its value, e.g. `{ flag: '-c', value: { pattern: '[0-9]{1,3}' } }`. */
export interface FlagWithValue {
  flag: string;
  value: ArgumentKind;
}

/** An option that is added in front of the arguments when the caller did not pass it. */
export interface DefaultFlag {
  flag: string;
  value?: string | null;
}

/** Argument policy of one allowed command. `null` or `undefined` for a field means "use the default". */
export interface CommandPolicy {
  /** Options the command accepts. Any other argument starting with `-` is rejected. */
  allowedFlags?: ReadonlyArray<string | FlagWithValue> | null;
  /** Maximum number of arguments the caller may pass (default 8, at most 64). */
  maxArgs?: number | null;
  /** Minimum number of positional arguments (default 0). */
  minPositionals?: number | null;
  /** Maximum number of positional arguments (default 1 when `argument` is set). */
  maxPositionals?: number | null;
  /** Shape of positional arguments. Without it the command accepts no positional argument. */
  argument?: ArgumentKind | null;
  /** Options added when missing (e.g. a bounded count for ping). Each must be listed in `allowedFlags`. */
  defaultFlags?: ReadonlyArray<DefaultFlag> | null;
  /** Timeout used by `safeExec` for this command, in milliseconds. */
  timeoutMs?: number | null;
}

/** Allowed commands. A key is a bare program name or an absolute path (never a `.bat` / `.cmd` file). */
export type CommandPolicyMap = Readonly<Record<string, CommandPolicy>>;

export const MAX_COMMAND_TIMEOUT_MS = 300_000;
const DEFAULT_MAX_ARGS = 8;
const MAX_MAX_ARGS = 64;
const MAX_ARGUMENT_LENGTH = 2048;
const MAX_URL_LENGTH = 2048;
const POLICY_KEYS = ['allowedFlags', 'maxArgs', 'minPositionals', 'maxPositionals', 'argument', 'defaultFlags', 'timeoutMs'];
const ARGUMENT_KINDS = ['hostname', 'fqdn', 'ip', 'hostname-or-ip', 'fqdn-or-ip', 'url'];
const URL_TAIL_CHARS = new Set(
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:@/?%#"
);

// ── Value validators (hand-written and linear so both implementations agree byte for byte) ──

function isAsciiAlnum(code: number): boolean {
  return (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isHexDigit(code: number): boolean {
  return (code >= 48 && code <= 57) || (code >= 65 && code <= 70) || (code >= 97 && code <= 102);
}

function isDigits(text: string): boolean {
  if (text.length === 0) return false;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code < 48 || code > 57) return false;
  }
  return true;
}

/** Dotted decimal only: four parts, 0-255, no leading zeros, no hex/octal/short forms. */
export function isStrictIPv4(value: string): boolean {
  if (value.length < 7 || value.length > 15) return false;
  const parts = value.split('.');
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (part.length > 3 || !isDigits(part)) return false;
    if (part.length > 1 && part[0] === '0') return false;
    if (Number(part) > 255) return false;
  }
  return true;
}

function isHexGroup(part: string): boolean {
  if (part.length < 1 || part.length > 4) return false;
  for (let i = 0; i < part.length; i++) {
    if (!isHexDigit(part.charCodeAt(i))) return false;
  }
  return true;
}

/** RFC 4291 text form without zone id (`%eth0` is rejected). */
export function isStrictIPv6(value: string): boolean {
  if (value.length < 2 || value.length > 45) return false;
  const compressedAt = value.indexOf('::');
  if (compressedAt !== value.lastIndexOf('::')) return false;
  const compressed = compressedAt >= 0;
  const head = compressed ? value.slice(0, compressedAt) : value;
  const tail = compressed ? value.slice(compressedAt + 2) : '';
  const headParts = head === '' ? [] : head.split(':');
  const tailParts = tail === '' ? [] : tail.split(':');
  const parts = headParts.concat(tailParts);
  let groups = 0;
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i];
    if (part.includes('.')) {
      // Gömülü IPv4 yalnızca en sonda olabilir ("1.2.3.4::" geçersizdir).
      const isLast = i === parts.length - 1 && (!compressed || tailParts.length > 0);
      if (!isLast || !isStrictIPv4(part)) return false;
      groups += 2;
    } else {
      if (!isHexGroup(part)) return false;
      groups += 1;
    }
  }
  return compressed ? groups <= 7 : groups === 8;
}

/**
 * ASCII host name: labels of letters, digits and inner hyphens, at most 253 characters.
 * A name whose last label is numeric (`1.2.3`, `2130706433`, `0x7f000001`) is not a host name:
 * resolvers read those as IP addresses, so they must pass the strict IP check instead.
 */
export function isHostname(value: string): boolean {
  if (value.length < 1 || value.length > 253) return false;
  const labels = value.split('.');
  for (const label of labels) {
    if (label.length < 1 || label.length > 63) return false;
    if (label[0] === '-' || label[label.length - 1] === '-') return false;
    for (let i = 0; i < label.length; i++) {
      const code = label.charCodeAt(i);
      if (!isAsciiAlnum(code) && code !== 45) return false;
    }
  }
  const last = labels[labels.length - 1];
  if (isDigits(last)) return false;
  if (last.length >= 2 && last[0] === '0' && (last[1] === 'x' || last[1] === 'X')) return false;
  return true;
}

/** A host name with at least two labels (`example.com`, not `localhost`). */
export function isFqdn(value: string): boolean {
  return value.includes('.') && isHostname(value);
}

function isIp(value: string): boolean {
  return isStrictIPv4(value) || isStrictIPv6(value);
}

function isPort(value: string): boolean {
  return value.length >= 1 && value.length <= 5 && isDigits(value) && Number(value) <= 65535;
}

/** `http(s)://host[:port][/path][?query][#fragment]`, no credentials, conservative character set. */
export function isHttpUrl(value: string): boolean {
  if (value.length > MAX_URL_LENGTH) return false;
  const lower = value.slice(0, 8).toLowerCase();
  let rest: string;
  if (lower.startsWith('https://')) rest = value.slice(8);
  else if (lower.startsWith('http://')) rest = value.slice(7);
  else return false;

  let end = rest.length;
  for (let i = 0; i < rest.length; i++) {
    const ch = rest[i];
    if (ch === '/' || ch === '?' || ch === '#') {
      end = i;
      break;
    }
  }
  const authority = rest.slice(0, end);
  const tail = rest.slice(end);

  let host: string;
  let port: string | null = null;
  if (authority.startsWith('[')) {
    const close = authority.indexOf(']');
    if (close < 0) return false;
    host = authority.slice(1, close);
    if (!isStrictIPv6(host)) return false;
    const after = authority.slice(close + 1);
    if (after !== '') {
      if (after[0] !== ':') return false;
      port = after.slice(1);
    }
  } else {
    const colon = authority.indexOf(':');
    if (colon >= 0) {
      host = authority.slice(0, colon);
      port = authority.slice(colon + 1);
    } else {
      host = authority;
    }
    if (!isHostname(host) && !isStrictIPv4(host)) return false;
  }
  if (port !== null && !isPort(port)) return false;

  for (let i = 0; i < tail.length; i++) {
    if (!URL_TAIL_CHARS.has(tail[i])) return false;
  }
  return true;
}

// ── Policy compilation ──

interface Matcher {
  test(value: string): boolean;
  label: string;
}

interface CompiledPolicy {
  flags: Map<string, Matcher | null>;
  maxArgs: number;
  minPositionals: number;
  maxPositionals: number;
  argument: Matcher | null;
  defaultFlags: Array<{ flag: string; value?: string }>;
  timeoutMs?: number;
}

type CompiledPolicies = Map<string, CompiledPolicy>;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object') return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/** `null` and `undefined` both mean "not set, use the default" for every optional field. */
function isUnset(value: unknown): value is null | undefined {
  return value === undefined || value === null;
}

function fullMatcher(source: string, flags: string, where: string): Matcher {
  // Tam eşleşme (Python'daki fullmatch gibi): desen sarılarak iki uca sabitlenir. g/y bayrakları
  // lastIndex durumu taşıdığı, m bayrağı da "$" anlamını değiştirdiği için kopyadan çıkarılır.
  let pattern: RegExp;
  try {
    pattern = new RegExp(`^(?:${source})$`, flags.replace(/[gym]/g, ''));
  } catch {
    throw new VibeShieldCommandPolicyError(`${where} is not a valid pattern.`);
  }
  return { label: 'value matching the allowed pattern', test: (value) => pattern.test(value) };
}

function compileKind(kind: unknown, where: string): Matcher {
  if (kind instanceof RegExp) {
    return fullMatcher(kind.source, kind.flags, where);
  }
  if (isPlainObject(kind)) {
    if (typeof kind.pattern !== 'string' || Object.keys(kind).length !== 1) {
      throw new VibeShieldCommandPolicyError(`${where} is not a valid pattern.`);
    }
    return fullMatcher(kind.pattern, '', where);
  }
  switch (kind) {
    case 'hostname':
      return { label: 'hostname', test: isHostname };
    case 'fqdn':
      return { label: 'fully qualified domain name', test: isFqdn };
    case 'ip':
      return { label: 'IP address', test: isIp };
    case 'hostname-or-ip':
      return { label: 'hostname or IP address', test: (value) => isHostname(value) || isIp(value) };
    case 'fqdn-or-ip':
      return { label: 'fully qualified domain name or IP address', test: (value) => isFqdn(value) || isIp(value) };
    case 'url':
      return { label: 'URL', test: isHttpUrl };
    default:
      throw new VibeShieldCommandPolicyError(
        `${where} must be one of ${ARGUMENT_KINDS.map((k) => `'${k}'`).join(', ')} or a pattern.`
      );
  }
}

function isValidFlagName(flag: unknown): flag is string {
  if (typeof flag !== 'string' || flag.length < 2 || flag.length > 64 || flag === '--') return false;
  if (flag[0] !== '-' && flag[0] !== '+') return false;
  for (let i = 1; i < flag.length; i++) {
    const code = flag.charCodeAt(i);
    if (!isAsciiAlnum(code) && !'=._:+-'.includes(flag[i])) return false;
  }
  return true;
}

function isIntegerInRange(value: unknown, min: number, max: number): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= min && value <= max;
}

function isCommandKey(key: string): boolean {
  if (key.length === 0 || key.length > 4096) return false;
  for (let i = 0; i < key.length; i++) {
    const code = key.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return false;
  }
  // Toplu iş dosyaları cmd.exe üzerinden çalışır; kabuksuz çalıştırma güvencesi onlar için geçerli değildir.
  const lower = key.toLowerCase();
  if (lower.endsWith('.bat') || lower.endsWith('.cmd')) return false;
  const isPosixAbsolute = key[0] === '/';
  const isWindowsAbsolute =
    key.length > 3 && isAsciiAlnum(key.charCodeAt(0)) && !isDigits(key[0]) && key[1] === ':' && (key[2] === '\\' || key[2] === '/');
  if (isPosixAbsolute || isWindowsAbsolute) {
    const segments = (isPosixAbsolute ? key.slice(1) : key.slice(3)).split(/[\\/]/);
    return segments.every((segment) => segment !== '' && segment !== '.' && segment !== '..');
  }
  // Bare program name: PATH üzerinden çözülür, yol ayırıcı içeremez.
  if (!isAsciiAlnum(key.charCodeAt(0)) || key.includes('..')) return false;
  for (let i = 1; i < key.length; i++) {
    if (!isAsciiAlnum(key.charCodeAt(i)) && !'._+-'.includes(key[i])) return false;
  }
  return true;
}

function compilePolicy(name: string, policy: unknown): CompiledPolicy {
  const where = `Policy for command "${name}"`;
  if (!isPlainObject(policy)) {
    throw new VibeShieldCommandPolicyError(`${where} must be an object.`);
  }
  for (const key of Object.keys(policy)) {
    if (!POLICY_KEYS.includes(key)) {
      throw new VibeShieldCommandPolicyError(`${where} has an unknown option "${key}".`);
    }
  }

  const flags = new Map<string, Matcher | null>();
  if (!isUnset(policy.allowedFlags)) {
    if (!Array.isArray(policy.allowedFlags)) {
      throw new VibeShieldCommandPolicyError(`${where}: allowedFlags must be an array.`);
    }
    for (const entry of policy.allowedFlags) {
      if (typeof entry === 'string') {
        if (!isValidFlagName(entry)) throw new VibeShieldCommandPolicyError(`${where}: invalid flag name in allowedFlags.`);
        flags.set(entry, null);
      } else if (isPlainObject(entry) && isValidFlagName(entry.flag) && Object.keys(entry).every((k) => k === 'flag' || k === 'value')) {
        flags.set(entry.flag, compileKind(entry.value, `${where}: value of flag "${entry.flag}"`));
      } else {
        throw new VibeShieldCommandPolicyError(`${where}: invalid flag name in allowedFlags.`);
      }
    }
  }

  let maxArgs = DEFAULT_MAX_ARGS;
  if (!isUnset(policy.maxArgs)) {
    if (!isIntegerInRange(policy.maxArgs, 0, MAX_MAX_ARGS)) {
      throw new VibeShieldCommandPolicyError(`${where}: maxArgs must be an integer between 0 and ${MAX_MAX_ARGS}.`);
    }
    maxArgs = policy.maxArgs;
  }

  const argument = isUnset(policy.argument) ? null : compileKind(policy.argument, `${where}: argument`);

  // Konumsal argüman sayısı açıkça yükseltilmedikçe birdir: "host ad çözümleyici" gibi ikinci bir
  // konumsal argüman çoğu araçta başka bir anlam taşır.
  let maxPositionals = argument === null ? 0 : Math.min(1, maxArgs);
  if (!isUnset(policy.maxPositionals)) {
    if (!isIntegerInRange(policy.maxPositionals, 0, maxArgs)) {
      throw new VibeShieldCommandPolicyError(`${where}: maxPositionals must be an integer between 0 and maxArgs.`);
    }
    if (policy.maxPositionals > 0 && argument === null) {
      throw new VibeShieldCommandPolicyError(`${where}: maxPositionals needs an argument kind.`);
    }
    maxPositionals = policy.maxPositionals;
  }

  let minPositionals = 0;
  if (!isUnset(policy.minPositionals)) {
    if (!isIntegerInRange(policy.minPositionals, 0, maxArgs)) {
      throw new VibeShieldCommandPolicyError(`${where}: minPositionals must be an integer between 0 and maxArgs.`);
    }
    minPositionals = policy.minPositionals;
  }
  if (minPositionals > 0 && argument === null) {
    throw new VibeShieldCommandPolicyError(`${where}: minPositionals needs an argument kind.`);
  }
  if (minPositionals > maxPositionals) {
    throw new VibeShieldCommandPolicyError(`${where}: minPositionals must not exceed maxPositionals.`);
  }

  let timeoutMs: number | undefined;
  if (!isUnset(policy.timeoutMs)) {
    if (!isIntegerInRange(policy.timeoutMs, 1, MAX_COMMAND_TIMEOUT_MS)) {
      throw new VibeShieldCommandPolicyError(
        `${where}: timeoutMs must be an integer between 1 and ${MAX_COMMAND_TIMEOUT_MS}.`
      );
    }
    timeoutMs = policy.timeoutMs;
  }

  const defaultFlags: Array<{ flag: string; value?: string }> = [];
  if (!isUnset(policy.defaultFlags)) {
    if (!Array.isArray(policy.defaultFlags)) {
      throw new VibeShieldCommandPolicyError(`${where}: defaultFlags must be an array.`);
    }
    for (const entry of policy.defaultFlags) {
      const valid =
        isPlainObject(entry) &&
        typeof entry.flag === 'string' &&
        flags.has(entry.flag) &&
        Object.keys(entry).every((k) => k === 'flag' || k === 'value');
      if (!valid) {
        throw new VibeShieldCommandPolicyError(`${where}: every default flag must be listed in allowedFlags.`);
      }
      const matcher = flags.get(entry.flag as string) ?? null;
      const value = entry.value;
      const valueOk = matcher === null ? isUnset(value) : typeof value === 'string' && matcher.test(value);
      if (!valueOk) {
        throw new VibeShieldCommandPolicyError(`${where}: the value of a default flag does not satisfy its own policy.`);
      }
      defaultFlags.push(isUnset(value) ? { flag: entry.flag as string } : { flag: entry.flag as string, value: value as string });
    }
  }

  return { flags, maxArgs, minPositionals, maxPositionals, argument, defaultFlags, timeoutMs };
}

function compilePolicies(allowedCommands: unknown): CompiledPolicies {
  if (Array.isArray(allowedCommands)) {
    throw new VibeShieldCommandPolicyError(
      'allowedCommands must be a policy map ({ command: policy }). A list of command names is no longer accepted: ' +
        'every command needs an argument policy that says which options and arguments it may receive.'
    );
  }
  if (!isPlainObject(allowedCommands)) {
    throw new VibeShieldCommandPolicyError('allowedCommands must be a policy map ({ command: policy }).');
  }
  const compiled: CompiledPolicies = new Map();
  for (const name of Object.keys(allowedCommands)) {
    if (!isCommandKey(name)) {
      throw new VibeShieldCommandPolicyError(
        'A command name in allowedCommands must be a bare program name or an absolute path, and not a .bat/.cmd file.'
      );
    }
    compiled.set(name, compilePolicy(name, allowedCommands[name]));
  }
  return compiled;
}

// ── Built-in policies ──

// Desenler metin olarak tutulur: dışa açılan varsayılanlarda değiştirilebilir bir RegExp nesnesi
// (compile() ile yeniden yazılabilir) bulunmaz.
const DNS_RECORD_TYPE = '(A|AAAA|CAA|CNAME|MX|NS|PTR|SOA|SRV|TXT)';
const PING_COUNT = '[1-9][0-9]{0,2}';

function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === 'object') {
    for (const key of Object.keys(value)) deepFreeze((value as Record<string, unknown>)[key]);
    Object.freeze(value);
  }
  return value;
}

/**
 * Built-in policies. Only programs that cannot read or write local files or start other programs
 * through their options are listed; anything else needs an explicit policy from the developer.
 * Each accepts exactly one target: a second positional argument would choose the resolver
 * (`host name server`) or, for dig, add queries and bare type/class keywords.
 */
export function buildDefaultCommandPolicies(isWindows: boolean): CommandPolicyMap {
  // ping sınırsız çalışmasın: Windows varsayılanı zaten 4 pakettir, POSIX'te sayı verilmezse sonsuzdur.
  const countFlag = isWindows ? '-n' : '-c';
  return deepFreeze({
    ping: {
      allowedFlags: [{ flag: countFlag, value: { pattern: PING_COUNT } }, '-4', '-6'],
      defaultFlags: [{ flag: countFlag, value: '4' }],
      argument: 'hostname-or-ip',
      minPositionals: 1,
      maxPositionals: 1,
      maxArgs: 4
    },
    nslookup: {
      allowedFlags: ['-type=A', '-type=AAAA', '-type=CNAME', '-type=MX', '-type=NS', '-type=PTR', '-type=SOA', '-type=TXT'],
      argument: 'hostname-or-ip',
      minPositionals: 1,
      maxPositionals: 1,
      maxArgs: 2
    },
    dig: {
      allowedFlags: [
        '+short',
        '+noall',
        '+answer',
        '+tcp',
        '-4',
        '-6',
        { flag: '-t', value: { pattern: DNS_RECORD_TYPE } },
        { flag: '-x', value: 'ip' }
      ],
      // dig, noktasız bir konumsal argümanı kayıt türü ya da sınıf (any, axfr, ch, type255) olarak
      // yorumlayabilir; en az iki etiketli ad zorunlu tutulduğunda bu anahtar sözcükler geçemez.
      argument: 'fqdn-or-ip',
      maxPositionals: 1,
      maxArgs: 8
    },
    host: {
      allowedFlags: ['-4', '-6', { flag: '-t', value: { pattern: DNS_RECORD_TYPE } }],
      argument: 'hostname-or-ip',
      minPositionals: 1,
      maxPositionals: 1,
      maxArgs: 5
    },
    whois: {
      argument: 'hostname-or-ip',
      minPositionals: 1,
      maxPositionals: 1,
      maxArgs: 1
    }
  } satisfies Record<string, CommandPolicy>);
}

/** Default allow-list: `ping`, `nslookup`, `dig`, `host`, `whois`. Deeply frozen; contains no RegExp object. */
export const DEFAULT_COMMAND_POLICIES: CommandPolicyMap = buildDefaultCommandPolicies(process.platform === 'win32');

// Yerleşik politika dışa açılan nesneden değil, taze bir kopyadan derlenir.
const DEFAULT_COMPILED = compilePolicies(buildDefaultCommandPolicies(process.platform === 'win32'));

// ── Argument validation ──

/** True for control characters, line/paragraph separators and lone surrogates. */
function hasForbiddenCharacter(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f) || code === 0x2028 || code === 0x2029) return true;
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) return true;
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

function checkArgumentBasics(arg: unknown, index: number): asserts arg is string {
  if (typeof arg !== 'string') {
    throw new VibeShieldCommandInjectionError(`Argument at index ${index} must be a string.`);
  }
  if (arg.length === 0) {
    throw new VibeShieldCommandInjectionError(`Argument at index ${index} is empty.`);
  }
  if (arg.length > MAX_ARGUMENT_LENGTH) {
    throw new VibeShieldCommandInjectionError(`Argument at index ${index} is too long.`);
  }
  if (hasForbiddenCharacter(arg)) {
    throw new VibeShieldCommandInjectionError(`Argument at index ${index} contains control or invalid characters.`);
  }
}

/** Validated command line, ready to be spawned without a shell. */
export interface ResolvedCommand {
  command: string;
  args: string[];
  timeoutMs?: number;
}

/**
 * Validates a command line against the allow-list and returns the exact command and argument
 * vector to execute (default flags included). The command is looked up as given: no trimming,
 * so what is validated is what runs.
 *
 * @throws {VibeShieldCommandInjectionError} If the command or an argument is rejected.
 * @throws {VibeShieldCommandPolicyError} If `allowedCommands` is not a valid policy map.
 */
export function resolveSafeCommand(command: unknown, args: unknown, allowedCommands?: CommandPolicyMap | null): ResolvedCommand {
  const policies = isUnset(allowedCommands) ? DEFAULT_COMPILED : compilePolicies(allowedCommands);
  if (typeof command !== 'string') {
    throw new VibeShieldCommandInjectionError('Command must be a string.');
  }
  const policy = policies.get(command);
  if (policy === undefined) {
    if (command.includes('/') || command.includes('\\') || command.includes('..')) {
      throw new VibeShieldCommandInjectionError('Path injection or traversal detected in command.');
    }
    throw new VibeShieldCommandInjectionError('Command is not in the allowed list.');
  }
  if (!Array.isArray(args)) {
    throw new VibeShieldCommandInjectionError('Arguments must be an array of strings.');
  }
  if (args.length > policy.maxArgs) {
    throw new VibeShieldCommandInjectionError(`Too many arguments (maximum ${policy.maxArgs}).`);
  }

  const accepted: string[] = [];
  const seenFlags = new Set<string>();
  let positionals = 0;
  for (let i = 0; i < args.length; i++) {
    const arg: unknown = args[i];
    checkArgumentBasics(arg, i);
    if (policy.flags.has(arg)) {
      seenFlags.add(arg);
      accepted.push(arg);
      const valueMatcher = policy.flags.get(arg) ?? null;
      if (valueMatcher !== null) {
        i++;
        if (i >= args.length) {
          throw new VibeShieldCommandInjectionError(`Option at index ${i - 1} requires a value.`);
        }
        const value: unknown = args[i];
        checkArgumentBasics(value, i);
        if (!valueMatcher.test(value)) {
          throw new VibeShieldCommandInjectionError(`Value at index ${i} is not valid for its option.`);
        }
        accepted.push(value);
      }
    } else if (arg.startsWith('-')) {
      throw new VibeShieldCommandInjectionError(`Option at index ${i} is not allowed for this command.`);
    } else {
      if (policy.argument === null) {
        throw new VibeShieldCommandInjectionError('Positional arguments are not allowed for this command.');
      }
      if (positionals >= policy.maxPositionals) {
        throw new VibeShieldCommandInjectionError(`Too many positional arguments (maximum ${policy.maxPositionals}).`);
      }
      if (!policy.argument.test(arg)) {
        throw new VibeShieldCommandInjectionError(`Argument at index ${i} is not a valid ${policy.argument.label}.`);
      }
      positionals++;
      accepted.push(arg);
    }
  }
  if (positionals < policy.minPositionals) {
    throw new VibeShieldCommandInjectionError('Missing required argument.');
  }

  const defaults: string[] = [];
  for (const entry of policy.defaultFlags) {
    if (seenFlags.has(entry.flag)) continue;
    defaults.push(entry.flag);
    if (entry.value !== undefined) defaults.push(entry.value);
  }
  return { command, args: defaults.concat(accepted), timeoutMs: policy.timeoutMs };
}

/**
 * Validates that a command and its arguments satisfy the command's policy.
 *
 * @param command - Program to run; must be a key of the policy map, exactly as written there.
 * @param args - Arguments for the program.
 * @param allowedCommands - Optional policy map replacing the built-in one.
 * @returns The argument vector that would be executed (default flags included).
 * @throws {VibeShieldCommandInjectionError} If validation fails.
 * @throws {VibeShieldCommandPolicyError} If `allowedCommands` is not a valid policy map.
 */
export function validateSafeCommand(command: string, args: string[], allowedCommands?: CommandPolicyMap | null): string[] {
  return resolveSafeCommand(command, args, allowedCommands).args;
}

/**
 * Checks one value that is going to be passed as a single positional argument: letters, digits
 * and `_ - . @ :` only, and it must not start with `-` (that would make it an option).
 *
 * This is a character check for one token. It does not know which program receives the value;
 * use `validateSafeCommand` / `safeExec` for a whole command line.
 *
 * @throws {VibeShieldCommandInjectionError} If the value is rejected.
 */
export function sanitizeShellInput(input: string): string {
  if (typeof input !== 'string') {
    throw new VibeShieldCommandInjectionError('Input must be a string.');
  }
  if (input.includes('\0')) {
    throw new VibeShieldCommandInjectionError('Null byte injection detected.');
  }
  if (input.length === 0 || input.length > MAX_ARGUMENT_LENGTH) {
    throw new VibeShieldCommandInjectionError('Input contains forbidden characters.');
  }
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (!isAsciiAlnum(code) && !'_-.@:'.includes(input[i])) {
      throw new VibeShieldCommandInjectionError('Input contains forbidden characters.');
    }
  }
  if (input[0] === '-') {
    throw new VibeShieldCommandInjectionError('Input must not start with "-".');
  }
  return input;
}
