/**
 * VibeShield Command Injection Protection — Usage Example
 *
 * 1. validateSafeCommand(): an allow-list of programs, each with its own argument policy.
 * 2. A custom policy map for a program that is not on the default list.
 * 4. safeExec(): run an allow-listed program without a shell, with a timeout and an output cap.
 * 3. sanitizeShellInput(): character check for one positional token.
 *
 * safeExec is not a replacement for eval()/exec(): it starts an external program that has a policy,
 * with arguments the policy allows. It never evaluates code.
 *
 * Run with: npx tsx examples/command-usage.ts
 */

import {
  sanitizeShellInput,
  validateSafeCommand,
  safeExec,
  VibeShieldCommandInjectionError,
  VibeShieldCommandPolicyError,
  VibeShieldExecLimitError,
  VibeShieldExecStartError,
  type CommandPolicyMap
} from '../src/index.js';

const show = (value: string) => JSON.stringify(value);

function report(label: string, run: () => string[]): void {
  try {
    console.log(`✅ Allowed:  ${label} -> argv ${JSON.stringify(run())}`);
  } catch (error) {
    if (error instanceof VibeShieldCommandInjectionError || error instanceof VibeShieldCommandPolicyError) {
      console.log(`❌ Rejected: ${label} -> ${error.message}`);
    } else {
      throw error;
    }
  }
}

console.log('=============================================================');
console.log('🛡️ VIBESHIELD COMMAND INJECTION PROTECTION DEMO');
console.log('=============================================================\n');

// 1. Default allow-list: ping, nslookup, dig, host, whois — each with a built-in policy
console.log('--- 1. validateSafeCommand() with the built-in policies ---');
const scenarios: Array<[string, string[]]> = [
  ['ping', ['8.8.8.8']], // a bounded count is added automatically
  ['ping', ['-c', '2', 'example.com']],
  ['dig', ['+short', 'example.com']],
  ['host', ['-t', 'MX', 'example.com']],
  ['host', ['example.com', 'attacker-ns.example']], // a second positional would choose the resolver
  ['dig', ['example.com', 'any']], // bare type keyword instead of the allow-listed -t
  ['ping', ['-f', '8.8.8.8']], // option that is not in ping's policy
  ['ping', ['--help']],
  ['dig', ['-f', '.env']], // would read a local file
  ['ping', ['8.8.8.8; rm -rf /']],
  ['ping', ['../../etc/passwd']],
  ['ping', ['example.com\n']],
  ['/usr/bin/ping', ['8.8.8.8']],
  ['rm', ['-rf', '/']],
  ['curl', ['-o', 'index.js', 'example.com']], // curl, wget and git are not on the default list
  ['git', ['config', 'core.fsmonitor', 'touch']]
];
for (const [command, args] of scenarios) {
  report(`${command} ${args.map(show).join(' ')}`, () => validateSafeCommand(command, args));
}
console.log();

// 2. A program outside the default list needs an explicit policy
console.log('--- 2. Custom policy map ---');
const policies: CommandPolicyMap = {
  curl: {
    allowedFlags: ['--silent', '--fail', { flag: '--max-time', value: { pattern: '[0-9]{1,2}' } }],
    defaultFlags: [{ flag: '--max-time', value: '5' }],
    argument: 'url',
    minPositionals: 1,
    maxArgs: 5
  }
};
report('curl "https://example.com/status"', () => validateSafeCommand('curl', ['https://example.com/status'], policies));
report('curl "--silent" "https://example.com/"', () => validateSafeCommand('curl', ['--silent', 'https://example.com/'], policies));
report('curl "-o" "index.js" "https://example.com/"', () => validateSafeCommand('curl', ['-o', 'index.js', 'https://example.com/'], policies));
report('curl "file:///etc/passwd"', () => validateSafeCommand('curl', ['file:///etc/passwd'], policies));
report('curl "-Kcfg"', () => validateSafeCommand('curl', ['-Kcfg'], policies));
report('old form: allowedCommands = ["curl"]', () => validateSafeCommand('curl', [], ['curl'] as never));
console.log();

// 3. One token, character check only
console.log('--- 3. sanitizeShellInput() for a single positional token ---');
console.log('(characters only: "--help" and "-v" pass because they contain no shell character; which options a program accepts is decided by its policy in validateSafeCommand)');
for (const input of ['safe-arg123', 'user@domain.com', '--help', '-v', 'google.com; rm -rf /', '$(whoami)', 'arg\0inject']) {
  try {
    console.log(`✅ Accepted: ${show(input)} -> ${show(sanitizeShellInput(input))}`);
  } catch (error) {
    console.log(`❌ Rejected: ${show(input)} -> ${(error as Error).message}`);
  }
}
console.log();

async function runDemo(): Promise<void> {
  console.log('--- 4. safeExec(): no shell, timeout, output cap ---');

  // A bounded ping: one packet, and safeExec's own timeout on top.
  const countFlag = process.platform === 'win32' ? '-n' : '-c';
  console.log(`Running: ping ${countFlag} 1 127.0.0.1`);
  try {
    const result = await safeExec('ping', [countFlag, '1', '127.0.0.1'], { timeoutMs: 5000 });
    console.log(`✅ Finished (exit code: ${result.code})`);
    console.log(result.stdout.split('\n').slice(0, 3).join('\n'));
  } catch (error) {
    if (error instanceof VibeShieldExecStartError && error.code === 'not-found') {
      console.log('ℹ️ ping is not installed on this machine; nothing was run.');
    } else {
      console.log(`❌ ${(error as Error).message}`);
    }
  }

  console.log('\nTrying a command that has no policy: rm -rf /');
  try {
    await safeExec('rm', ['-rf', '/']);
    console.log('💥 Executed (should not happen)');
  } catch (error) {
    console.log(`❌ Blocked: ${(error as Error).message}`);
  }

  // Limits, shown with this Node binary registered by absolute path (fixed demo scripts only).
  const node: CommandPolicyMap = { [process.execPath]: { allowedFlags: [{ flag: '-e', value: { pattern: '.+' } }], maxArgs: 2 } };

  console.log('\nA program that never exits, with timeoutMs: 500');
  try {
    await safeExec(process.execPath, ['-e', 'setInterval(()=>{},1000)'], { timeoutMs: 500 }, node);
    console.log('💥 Finished (should not happen)');
  } catch (error) {
    console.log(error instanceof VibeShieldExecLimitError ? `❌ Killed (${error.limit}): ${error.message}` : `💥 ${(error as Error).message}`);
  }

  console.log('\nA program that prints without end (default cap: 1 MiB)');
  try {
    await safeExec(process.execPath, ['-e', 'const w=()=>{while(process.stdout.write("y".repeat(65536)));process.stdout.once("drain",w)};w()'], {}, node);
    console.log('💥 Finished (should not happen)');
  } catch (error) {
    console.log(error instanceof VibeShieldExecLimitError ? `❌ Killed (${error.limit}): ${error.message}` : `💥 ${(error as Error).message}`);
  }

  console.log('\n=============================================================');
  console.log('💡 safeExec() runs an allow-listed program with validated arguments.');
  console.log('   It is not a way to evaluate code; never build a policy for a shell or an interpreter');
  console.log('   that receives user input.');
  console.log('=============================================================');
}

runDemo();
