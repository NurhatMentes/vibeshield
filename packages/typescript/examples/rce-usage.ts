/**
 * VibeShield RCE Pattern Detector — Usage Example
 *
 * `detectRcePatterns` is an experimental heuristic over source text. It points at places worth a
 * look; it is not a replacement for a SAST tool or code review, and "no findings" does not mean
 * the code is safe.
 *
 * Every case below states the rule ids it expects. The script exits with an error when the
 * detector reports something else, so the labels cannot drift from what really happens.
 *
 * Run with: npx vite-node examples/rce-usage.ts
 */

import { detectRcePatterns, STATIC_DETECTOR_RULES } from '../src/index.js';

console.log('=============================================================');
console.log('🛡️ VIBESHIELD RCE PATTERN DETECTOR DEMO (heuristic)');
console.log('=============================================================\n');

function runAnalysis(caseName: string, code: string, expectedRules: string[], language: 'javascript' | 'python' = 'javascript') {
  console.log(`--- ${caseName} ---`);
  console.log(code.trim().split('\n').map((line) => `  | ${line}`).join('\n'));

  const result = detectRcePatterns(code.trim(), { language });

  console.log(`Findings: ${result.findings.length} (expected: ${expectedRules.length === 0 ? 'none' : expectedRules.join(', ')})`);
  if (!result.complete) console.log('  complete: false (part of the source could not be classified)');
  for (const finding of result.findings) {
    console.log(`  Line ${finding.line} [${finding.severity.toUpperCase()}] ${finding.rule}: ${finding.pattern}`);
    console.log(`      Excerpt:    ${finding.excerpt}`);
    console.log(`      Suggestion: ${finding.suggestion}`);
  }
  const actualRules = result.findings.map((finding) => finding.rule);
  if (JSON.stringify(actualRules) !== JSON.stringify(expectedRules)) {
    throw new Error(`${caseName}: expected [${expectedRules.join(', ')}] but the detector reported [${actualRules.join(', ')}]`);
  }
  console.log('');
}

runAnalysis(
  'CASE 1: Ordinary code, no findings',
  `
const fs = require("fs");
setTimeout(() => {
  console.log("timer fired");
}, 1000);
const match = /(\\d+)/.exec(line);
  `,
  []
);

runAnalysis(
  'CASE 2: eval of a constant is high, eval of assembled text is critical',
  `
eval("const a = 1;");
eval("run(" + userInput + ")");
  `,
  ['js-eval-literal', 'js-eval']
);

runAnalysis(
  'CASE 3: child_process',
  `
const { exec, spawn } = require("child_process");
spawn("ls", ["-la"]);
exec("rm -rf " + targetDirectory);
spawn("git", ["clone", repo], { shell: true });
spawn("sh", ["-c", command]);
  `,
  ['js-child-process-literal', 'js-child-process-exec', 'js-child-process-shell-option', 'js-child-process-shell-binary']
);

runAnalysis(
  'CASE 4: Comments and strings are ignored, process internals are reported',
  `
// eval(dangerousInput);
/*
  child_process.exec(userInput);
*/
const help = "never call eval(userInput)";
const binding = process.binding("fs");
  `,
  ['js-process-internals']
);

runAnalysis(
  'CASE 5: Python source',
  `
import subprocess
from os import system

subprocess.run(["git", "status"], check=True)
subprocess.run("grep " + pattern + " app.log", shell=True)
system(f"convert {upload} out.png")
  `,
  ['py-subprocess-shell', 'py-shell-command'],
  'python'
);

runAnalysis(
  'CASE 6: Known blind spots (the first is not reported at all, the second only as a constant command)',
  `
const run = getRunner();            // returns child_process.exec
run(userInput);                     // data flow is not followed
const opts = { shell: true };
function list(dir) {
  require("child_process").spawn("ls", [dir], opts);   // a constant is not followed into a function
}
  `,
  ['js-child-process-literal']
);

runAnalysis(
  'CASE 7: Constants assigned once in the same scope are followed',
  `
const cp = require("child_process");
const opts = { shell: true };
cp.spawn("ls", [dir], opts);        // like { shell: true } written in the call
const method = "exec";
cp[method](userInput);              // like cp.exec(userInput)
  `,
  ['js-child-process-shell-option', 'js-child-process-exec']
);

runAnalysis(
  'CASE 7: A template literal that is never closed: the result says it is incomplete',
  `
const banner = \`unterminated
eval(userInput);
  `,
  ['scan-incomplete', 'js-eval']
);

console.log(`The detector knows ${STATIC_DETECTOR_RULES.filter((rule) => rule.detectors.includes('rce')).length} RCE rules; see STATIC_DETECTOR_RULES.`);
console.log('=============================================================');
console.log('💡 Use the findings as review hints. Do not use "no findings" as a gate.');
console.log('=============================================================');
