import { spawn } from 'child_process';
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

/** Options of `safeExec`. Anything else (`shell`, `stdio`, ...) is rejected. */
export interface SafeExecOptions {
  /** Kill the program and reject after this many milliseconds (default: the policy's value, else 10 000). */
  timeoutMs?: number;
  /** Cap for stdout + stderr together, in bytes (default 1 MiB). */
  maxOutputBytes?: number;
  /** Working directory of the program. */
  cwd?: string;
  /** Environment of the program. Default: a minimal copy (PATH and locale) of the current one. */
  env?: Record<string, string>;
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

export const DEFAULT_EXEC_TIMEOUT_MS = 10_000;
export const DEFAULT_MAX_OUTPUT_BYTES = 1024 * 1024;
export const MAX_OUTPUT_BYTES_LIMIT = 64 * 1024 * 1024;

const OPTION_KEYS = ['timeoutMs', 'maxOutputBytes', 'cwd', 'env'];
const POSIX_ENV_KEYS = ['PATH', 'LANG', 'LC_ALL', 'LC_CTYPE'];
const WINDOWS_ENV_KEYS = ['PATH', 'PATHEXT', 'SYSTEMROOT', 'WINDIR', 'TEMP', 'TMP'];

interface NormalizedOptions {
  timeoutMs?: number;
  maxOutputBytes: number;
  cwd?: string;
  env: Record<string, string>;
}

function isIntegerInRange(value: unknown, min: number, max: number): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= min && value <= max;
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
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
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
  if (input.timeoutMs !== undefined && !isIntegerInRange(input.timeoutMs, 1, MAX_COMMAND_TIMEOUT_MS)) {
    throw new VibeShieldCommandPolicyError(`timeoutMs must be an integer between 1 and ${MAX_COMMAND_TIMEOUT_MS}.`);
  }
  if (input.maxOutputBytes !== undefined && !isIntegerInRange(input.maxOutputBytes, 1, MAX_OUTPUT_BYTES_LIMIT)) {
    throw new VibeShieldCommandPolicyError(`maxOutputBytes must be an integer between 1 and ${MAX_OUTPUT_BYTES_LIMIT}.`);
  }
  if (input.cwd !== undefined && (typeof input.cwd !== 'string' || input.cwd === '' || input.cwd.includes('\0'))) {
    throw new VibeShieldCommandPolicyError('cwd must be a non-empty string.');
  }
  let env: Record<string, string>;
  if (input.env === undefined) {
    env = minimalEnv();
  } else {
    if (input.env === null || typeof input.env !== 'object' || Array.isArray(input.env)) {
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
    timeoutMs: input.timeoutMs as number | undefined,
    maxOutputBytes: (input.maxOutputBytes as number | undefined) ?? DEFAULT_MAX_OUTPUT_BYTES,
    cwd: input.cwd as string | undefined,
    env
  };
}

/**
 * Runs an allow-listed external program with validated arguments, without a shell.
 *
 * It is not a way to evaluate code: only programs that have a policy can run, and only with the
 * options and arguments their policy allows. The program gets no stdin, a minimal environment,
 * a timeout and an output cap; when a limit is hit the program is killed and the promise rejects
 * with `VibeShieldExecLimitError`.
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
  options: SafeExecOptions = {},
  allowedCommands?: CommandPolicyMap
): Promise<ExecResult> {
  return new Promise((resolve, reject) => {
    const opts = normalizeOptions(options);
    const resolved = resolveSafeCommand(command, args, allowedCommands);
    const timeoutMs = opts.timeoutMs ?? resolved.timeoutMs ?? DEFAULT_EXEC_TIMEOUT_MS;

    const child = spawn(resolved.command, resolved.args, {
      shell: false,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: opts.env,
      cwd: opts.cwd,
      windowsHide: true
    });

    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    let total = 0;
    let settled = false;

    const finish = (action: () => void, kill: boolean): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (kill) {
        child.kill('SIGKILL');
        // Boruyu elinde tutan bir torun süreç event loop'u açık bırakmasın.
        child.stdout.destroy();
        child.stderr.destroy();
      }
      action();
    };

    const timer = setTimeout(() => {
      finish(() => reject(new VibeShieldExecLimitError('timeout', `Command timed out after ${timeoutMs} ms.`)), true);
    }, timeoutMs);

    const collect = (chunks: Buffer[]) => (chunk: Buffer) => {
      if (settled) return;
      total += chunk.length;
      if (total > opts.maxOutputBytes) {
        finish(
          () => reject(new VibeShieldExecLimitError('output', `Command output exceeded ${opts.maxOutputBytes} bytes.`)),
          true
        );
        return;
      }
      chunks.push(chunk);
    };

    child.stdout.on('data', collect(stdout));
    child.stderr.on('data', collect(stderr));
    child.on('error', (err) => finish(() => reject(err), false));
    child.on('close', (code) => {
      finish(
        () => resolve({ stdout: Buffer.concat(stdout).toString('utf8'), stderr: Buffer.concat(stderr).toString('utf8'), code }),
        false
      );
    });
  });
}
