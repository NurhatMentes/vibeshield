/**
 * Run by command-sanitizer.test.ts under `ulimit -n 80`: many concurrent safeExec calls exhaust the
 * file descriptors, so spawn fails without stdio streams. Every call must still settle with a typed
 * error and nothing may reach `uncaughtException`. Prints one JSON line.
 */
import { safeExec, VibeShieldExecLimitError, VibeShieldExecStartError } from '../../src/core/exec/safe-exec.js';

const summary = { settled: 0, ok: 0, startErrors: 0, limitErrors: 0, untyped: 0, uncaught: 0 };
process.on('uncaughtException', () => {
  summary.uncaught++;
});
process.on('unhandledRejection', () => {
  summary.uncaught++;
});

const policy = { sleep: { argument: { pattern: '[0-9]' } } };
const calls: Array<Promise<void>> = [];
for (let i = 0; i < 200; i++) {
  calls.push(
    safeExec('sleep', ['1'], { timeoutMs: 5000 }, policy).then(
      () => {
        summary.ok++;
      },
      (error: unknown) => {
        if (error instanceof VibeShieldExecStartError) summary.startErrors++;
        else if (error instanceof VibeShieldExecLimitError) summary.limitErrors++;
        else summary.untyped++;
      }
    )
  );
}
await Promise.all(calls);
summary.settled = summary.ok + summary.startErrors + summary.limitErrors + summary.untyped;
// Geç ateşlenen bir zamanlayıcı ya da 'error' olayı da yakalansın.
await new Promise((resolve) => setTimeout(resolve, 500));
console.log(JSON.stringify(summary));
process.exit(0);
