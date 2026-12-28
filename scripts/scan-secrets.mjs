#!/usr/bin/env node
// Fails if a tracked file contains something that looks like a real credential. Synthetic test secrets must contain
// the word "synthetic" or "example" on the same line so they are obviously not real.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

const PATTERNS = [
  ['AWS access key', /\bAKIA[0-9A-Z]{16}\b/],
  ['private key block', /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/],
  ['webhook secret', /\bwhsec_[A-Za-z0-9_-]{20,}\b/],
  ['GitHub token', /\bgh[pousr]_[A-Za-z0-9]{30,}\b/],
  ['bearer credential', /\bBearer\s+[A-Za-z0-9._~+/-]{32,}=*/],
  ['Slack/Stripe-style live key', /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/],
];
const files = execFileSync('git', ['ls-files', '-z'], { encoding: 'utf8' }).split('\0').filter(Boolean);
const findings = [];
for (const file of files) {
  let text;
  try { text = readFileSync(file, 'utf8'); } catch { continue; }
  text.split('\n').forEach((line, index) => {
    if (/synthetic|example/i.test(line)) return;
    for (const [name, pattern] of PATTERNS) if (pattern.test(line)) findings.push(`${file}:${index + 1}: ${name}`);
  });
}
if (findings.length) {
  for (const f of findings) console.error(`POSSIBLE SECRET ${f}`);
  process.exit(1);
}
console.log(`secret scan OK (${files.length} files)`);
