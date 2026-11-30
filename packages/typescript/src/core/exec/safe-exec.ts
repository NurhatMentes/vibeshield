import { spawn, type ChildProcess } from 'child_process';
import {
  resolveSafeCommand,
  MAX_COMMAND_TIMEOUT_MS,
  VibeShieldCommandPolicyError,
  type CommandPolicyMap
} from './command-sanitizer.js';

/**
 * Result structure of a safe command execution.
 */
export interface ExecResult {
  stdout: string;
  stderr: string;
  /** Exit code, or `null` when the program was ended by a signal. */
  code: number | null;
}

/** Options of `safeExec`. Anything else (`shell`, `stdio`, ...) is rejected. `null` means "use the default". */
export interface SafeExecOptions {
  /** Kill the program and reject after this many milliseconds (default: the policy's value, else 10 000). */
  timeoutMs?: number | null;
  /** Cap for stdout + stderr together, in bytes (default 1 MiB). */
  maxOutputBytes?: number | null;
  /** Working directory of the program. */
  cwd?: string | null;
  /** Environment of the program. Default: a minimal copy (PATH and locale) of the current one. */
  env?: Record<string, string> | null;
}

/**
 * Thrown (as a rejection) when a program is killed because it ran too long or printed too much.
 */
export class VibeShieldExecLimitError extends Error {
  readonly limit: 'timeout' | 'output';

  constructor(limit: 'timeout' | 'output', message: string) {
    super(`[VibeShield] Command Execution: ${message}`);
    this.name = 'VibeShieldExecLimitError';
    this.limit = limit;
    Object.setPrototypeOf(this, VibeShieldExecLimitError.prototype);
  }
}

/** Why a program could not be started. */
export type ExecStartErrorCode = 'not-found' | 'permission-denied' | 'resource-exhausted' | 'spawn-failed';

/**
 * Thrown (as a rejection) when the program could not be started. It carries only a short code:
 * the operating-system error, the path and the arguments are deliberately left out.
 */
export class VibeShieldExecStartError extends Error {
  readonly code: ExecStartErrorCode;

  constructor(code: ExecStartErrorCode) {
    super(`[VibeShield] Command Execution: The program could not be started (${code}).`);
    this.name = 'VibeShieldExecStartError';
    this.code = code;
    Object.setPrototypeOf(this, VibeShieldExecStartError.prototype);
  }
}

export const DEFAULT_EXEC_TIMEOUT_MS = 10_000;
export const DEFAULT_MAX_OUTPUT_BYTES = 1024 * 1024;
export const MAX_OUTPUT_BYTES_LIMIT = 64 * 1024 * 1024;

const OPTION_KEYS = ['timeoutMs', 'maxOutputBytes', 'cwd', 'env'];
const POSIX_ENV_KEYS = ['PATH', 'LANG', 'LC_ALL', 'LC_CTYPE'];
const WINDOWS_ENV_KEYS = ['PATH', 'PATHEXT', 'SYSTEMROOT', 'WINDIR', 'TEMP', 'TMP'];
const START_ERROR_CODES: Record<string, ExecStartErrorCode> = {
  ENOENT: 'not-found',
  ENOTDIR: 'not-found',
  EACCES: 'permission-denied',
  EPERM: 'permission-denied',
  EMFILE: 'resource-exhausted',
  ENFILE: 'resource-exhausted',
  EAGAIN: 'resource-exhausted',
  ENOMEM: 'resource-exhausted'
};

interface NormalizedOptions {
  timeoutMs?: number;
  maxOutputBytes: number;
  cwd?: string;
  env: Record<string, string>;
}

function isIntegerInRange(value: unknown, min: number, max: number): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= min && value <= max;
}

/** `null` and `undefined` both mean "not set, use the default". */
function isUnset(value: unknown): value is null | undefined {
  return value === undefined || value === null;
}

/** Child only needs PATH to be found and a locale; secrets in the parent environment stay behind. */
function minimalEnv(): Record<string, string> {
  const env: Record<string, string> = {};
  if (process.platform === 'win32') {
    for (const key of Object.keys(process.env)) {
      const value = process.env[key];
      if (value !== undefined && WINDOWS_ENV_KEYS.includes(key.toUpperCase())) env[key] = value;
    }
  } else {
    for (const key of POSIX_ENV_KEYS) {
      const value = process.env[key];
      if (value !== undefined) env[key] = value;
    }
  }
  return env;
}

function normalizeOptions(options: unknown): NormalizedOptions {
  if (isUnset(options)) options = {};
  if (typeof options !== 'object' || Array.isArray(options)) {
    throw new VibeShieldCommandPolicyError('safeExec options must be an object.');
  }
  const input = options as Record<string, unknown>;
  for (const key of Object.keys(input)) {
    if (key === 'shell') {
      throw new VibeShieldCommandPolicyError('The "shell" option is not supported: safeExec never runs a shell.');
    }
    if (!OPTION_KEYS.includes(key)) {
      throw new VibeShieldCommandPolicyError(
        `Unsupported safeExec option "${key}". Output is always captured; supported options: ${OPTION_KEYS.join(', ')}.`
      );
    }
  }
  if (!isUnset(input.timeoutMs) && !isIntegerInRange(input.timeoutMs, 1, MAX_COMMAND_TIMEOUT_MS)) {
    throw new VibeShieldCommandPolicyError(`timeoutMs must be an integer between 1 and ${MAX_COMMAND_TIMEOUT_MS}.`);
  }
  if (!isUnset(input.maxOutputBytes) && !isIntegerInRange(input.maxOutputBytes, 1, MAX_OUTPUT_BYTES_LIMIT)) {
    throw new VibeShieldCommandPolicyError(`maxOutputBytes must be an integer between 1 and ${MAX_OUTPUT_BYTES_LIMIT}.`);
  }
  if (!isUnset(input.cwd) && (typeof input.cwd !== 'string' || input.cwd === '' || input.cwd.includes('\0'))) {
    throw new VibeShieldCommandPolicyError('cwd must be a non-empty string.');
  }
  let env: Record<string, string>;
  if (isUnset(input.env)) {
    env = minimalEnv();
  } else {
    if (typeof input.env !== 'object' || Array.isArray(input.env)) {
      throw new VibeShieldCommandPolicyError('env must be an object of string values.');
    }
    env = {};
    for (const [key, value] of Object.entries(input.env as Record<string, unknown>)) {
      if (typeof value !== 'string' || key === '' || key.includes('=') || key.includes('\0') || value.includes('\0')) {
        throw new VibeShieldCommandPolicyError('env must be an object of string values.');
      }
      env[key] = value;
    }
  }
  return {
    timeoutMs: isUnset(input.timeoutMs) ? undefined : (input.timeoutMs as number),
    maxOutputBytes: isUnset(input.maxOutputBytes) ? DEFAULT_MAX_OUTPUT_BYTES : (input.maxOutputBytes as number),
    cwd: isUnset(input.cwd) ? undefined : (input.cwd as string),
    env
  };
}

/** Maps an operating-system spawn error to the short public code; nothing else of the error is kept. */
function toStartError(error: unknown): VibeShieldExecStartError {
  const errno = typeof error === 'object' && error !== null ? (error as { code?: unknown }).code : undefined;
  const code = typeof errno === 'string' && Object.prototype.hasOwnProperty.call(START_ERROR_CODES, errno) ? START_ERROR_CODES[errno] : 'spawn-failed';
  return new VibeShieldExecStartError(code);
}

// POSIX'te çocuk kendi oturumunda (süreç grubunda) başlatılır; böylece torunlarıyla birlikte öldürülebilir.
// Windows'ta süreç grubu yoktur: yalnızca doğrudan çocuk öldürülür.
const USE_PROCESS_GROUP = process.platform !== 'win32';

/** Kills the program and, where process groups exist, everything it started. Never throws. */
function killTree(child: ChildProcess): void {
  if (USE_PROCESS_GROUP && typeof child.pid === 'number' && child.pid > 1) {
    try {
      process.kill(-child.pid, 'SIGKILL');
    } catch {
      // Grup çoktan bitmiş (ESRCH) ya da öldürülemiyor (EPERM) olabilir; çağıran yine de beklemez.
    }
  }
  try {
    child.kill('SIGKILL');
  } catch {
    // Yukarıdaki ile aynı.
  }
  // Boruyu elinde tutan bir süreç event loop'u açık bırakmasın. Başlatılamayan çocukta akış yoktur.
  child.stdout?.destroy();
  child.stderr?.destroy();
}

/**
 * `safeExec` with the spawn function as a parameter. Internal seam for tests (fault injection);
 * applications call `safeExec`.
 */
export function safeExecWith(
  spawnProcess: typeof spawn,
  command: string,
  args: string[],
  options?: SafeExecOptions | null,
  allowedCommands?: CommandPolicyMap | null
): Promise<ExecResult> {
  return new Promise((resolve, reject) => {
    const opts = normalizeOptions(options);
    const resolved = resolveSafeCommand(command, args, allowedCommands);
    const timeoutMs = opts.timeoutMs ?? resolved.timeoutMs ?? DEFAULT_EXEC_TIMEOUT_MS;

    let child: ChildProcess;
    try {
      child = spawnProcess(resolved.command, resolved.args, {
        shell: false,
        stdio: ['ignore', 'pipe', 'pipe'],
        env: opts.env,
        cwd: opts.cwd,
        windowsHide: true,
        detached: USE_PROCESS_GROUP
      });
    } catch (error) {
      reject(toStartError(error));
      return;
    }

    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    let total = 0;
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    // Sözü tam bir kez sonuçlandırır; sonraki her olay (geç gelen 'error', 'close', zamanlayıcı) yok sayılır.
    const settle = (action: () => void, kill: boolean): void => {
      if (settled) return;
      settled = true;
      if (timer !== undefined) clearTimeout(timer);
      if (kill) killTree(child);
      action();
    };

    // 'error' dinleyicisi akışlara dokunmadan önce bağlanır: başlatma başarısız olduğunda (ENOENT,
    // EMFILE) Node akışsız bir nesne döndürür ve dinleyicisiz 'error' olayı süreci düşürür.
    child.on('error', (error) => settle(() => reject(toStartError(error)), true));

    timer = setTimeout(() => {
      settle(() => reject(new VibeShieldExecLimitError('timeout', `Command timed out after ${timeoutMs} ms.`)), true);
    }, timeoutMs);

    const collect = (chunks: Buffer[]) => (chunk: Buffer) => {
      if (settled) return;
      total += chunk.length;
      if (total > opts.maxOutputBytes) {
        settle(
          () => reject(new VibeShieldExecLimitError('output', `Command output exceeded ${opts.maxOutputBytes} bytes.`)),
          true
        );
        return;
      }
      chunks.push(chunk);
    };

    child.stdout?.on('data', collect(stdout));
    child.stderr?.on('data', collect(stderr));
    // Öldürme sırasında kapanan bir borudaki akış hatası yakalanmamış istisnaya dönüşmesin.
    child.stdout?.on('error', () => undefined);
    child.stderr?.on('error', () => undefined);
    child.on('close', (code) => {
      settle(
        () => resolve({ stdout: Buffer.concat(stdout).toString('utf8'), stderr: Buffer.concat(stderr).toString('utf8'), code }),
        false
      );
    });
  });
}

/**
 * Runs an allow-listed external program with validated arguments, without a shell.
 *
 * It is not a way to evaluate code: only programs that have a policy can run, and only with the
 * options and arguments their policy allows. The program gets no stdin, a minimal environment,
 * a timeout and an output cap. When a limit is hit the program is killed together with the
 * processes it started (its process group; on Windows only the program itself) and the promise
 * rejects with `VibeShieldExecLimitError`. A program that cannot be started rejects with
 * `VibeShieldExecStartError`.
 *
 * @param command - Program to run; a key of the policy map (default: ping, nslookup, dig, host, whois).
 * @param args - Arguments for the program.
 * @param options - `timeoutMs`, `maxOutputBytes`, `cwd`, `env`.
 * @param allowedCommands - Optional policy map replacing the built-in one.
 * @returns A promise resolving to the captured output and exit code.
 */
export function safeExec(
  command: string,
  args: string[],
  options?: SafeExecOptions | null,
  allowedCommands?: CommandPolicyMap | null
): Promise<ExecResult> {
  return safeExecWith(spawn, command, args, options, allowedCommands);
}
