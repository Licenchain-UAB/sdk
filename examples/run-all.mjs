// Runs the TypeScript, Python Verify and Python commerce examples against local synthetic stubs.
// The Python FastMCP example has its own CI step after the MCP package is installed.
// Used by CI after the build; locally: npm run build && node examples/run-all.mjs [--python python3]
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { createStub, STUB_API_KEY, STUB_WEBHOOK_SECRET } from './stub/licenchain-stub.mjs';

const run = promisify(execFile);
const root = fileURLToPath(new URL('..', import.meta.url));
const python = process.argv.includes('--python') ? process.argv[process.argv.indexOf('--python') + 1] : (process.env.PYTHON ?? 'python3');

const examples = [
  { cmd: process.execPath, args: ['examples/typescript/verify.ts'], expect: ['allowed: valid until', 'allowed: no end date', 'denied: revoked', 'unavailable: verification_unavailable'] },
  { cmd: process.execPath, args: ['examples/typescript/mcp-tools.ts'], expect: ['pre-denial skips Verify', 'changed trusted IAM binding blocks execution', 'different policy and isolated cache', 'older active revision cannot restore', 'generic refusal; no protected work'] },
  { cmd: process.execPath, args: ['examples/typescript/commerce.ts'], expect: ['created: lreq_', 'retry: replayed', 'changed body under the same key: conflict', 'status: issued', 'first delivery: 200 duplicate=false', 'redelivery: 200 duplicate=true'] },
  { cmd: python, args: ['examples/python/verify.py'], expect: ['allowed: valid until', 'allowed: no end date', 'denied: revoked', 'unavailable: verification_unavailable'] },
  { cmd: python, args: ['examples/python/commerce.py'], expect: ['created: lreq_', 'retry: replayed', 'changed body under the same key: conflict', 'status: issued', 'first delivery: 200 duplicate=False', 'redelivery: 200 duplicate=True'] },
];

const stub = createStub();
await new Promise((resolve) => stub.listen(0, '127.0.0.1', resolve));
const env = {
  ...process.env, LICENCHAIN_BASE_URL: `http://127.0.0.1:${stub.address().port}`, LICENCHAIN_API_KEY: STUB_API_KEY, LICENCHAIN_WEBHOOK_SECRET: STUB_WEBHOOK_SECRET,
  PYTHONPATH: [fileURLToPath(new URL('../sdk/python/src', import.meta.url)), process.env.PYTHONPATH].filter(Boolean).join(process.platform === 'win32' ? ';' : ':'),
};
let failed = 0;
try {
  for (const example of examples) {
    const name = example.args.at(-1);
    try {
      const { stdout } = await run(example.cmd, example.args, { cwd: root, env, timeout: 60_000 });
      const missing = example.expect.filter((line) => !stdout.includes(line));
      if (missing.length) throw new Error(`missing output: ${missing.join(' | ')}\n${stdout}`);
      console.log(`ok   ${name}`);
    } catch (error) {
      failed += 1;
      console.log(`FAIL ${name}\n${error.stderr ?? ''}${error.message}`);
    }
  }
} finally {
  stub.close();
}
process.exitCode = failed ? 1 : 0;
