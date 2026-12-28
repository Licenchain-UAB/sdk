// Release-candidate gate (run in CI; publishes nothing). Checks that every package carries the same release version,
// that SDK user-agent constants match, that changelogs describe that version, that package publication flags match the requested mode, that npm
// tarballs contain only shippable files, and that npm packs and Python wheels are byte-for-byte reproducible.
//   node scripts/release-check.mjs [--require-python]   (after `npm run build`; wheels need `pip install build setuptools wheel`)
// Use --public only when preparing the stable, explicitly approved release; private checks remain the default.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
// npm without a shell on every platform: run its CLI with this Node (no argument re-quoting issues on Windows).
const npmCli = [process.env.npm_execpath, join(dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js'),
  join(dirname(process.execPath), '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js')] // Windows | Linux/macOS layouts
  .find((candidate) => candidate && candidate.endsWith('.js') && existsSync(candidate));
if (!npmCli) throw new Error('npm CLI not found next to this Node.js');
const npm = (args, options) => execFileSync(process.execPath, [npmCli, ...args], { cwd: root, ...options });
const failures = [];
const check = (ok, message) => { if (!ok) failures.push(message); else console.log(`ok   ${message}`); };
const read = (path) => readFileSync(join(root, path), 'utf8');
const sha = (path) => createHash('sha256').update(readFileSync(path)).digest('hex');

const rcPublicMode = process.argv.includes('--public-rc');
const stablePublicMode = process.argv.includes('--public');
const publicMode = rcPublicMode || stablePublicMode;
if (rcPublicMode && stablePublicMode) throw new Error('conflicting public modes');
const rootPackage = JSON.parse(read('package.json'));
const NPM_VERSION = JSON.parse(read('sdk/typescript/package.json')).version;
const PY_VERSION = read('sdk/python/pyproject.toml').match(/^version = "([^"]+)"$/m)?.[1];
const stable = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
check(rootPackage.private === true && rootPackage.license === 'MIT', 'monorepo stays private; MIT metadata');
check(stablePublicMode ? stable.test(NPM_VERSION) && PY_VERSION === NPM_VERSION : /-rc\.\d+$/.test(NPM_VERSION) && PY_VERSION === NPM_VERSION.replace('-rc.', 'rc'),
  'release version matches selected mode in npm and Python');
const licence = read('LICENSE');
check(licence.startsWith('MIT License\n') && licence.includes('Copyright (c) 2026 LicenChain UAB'), 'root MIT licence');
const workspaces = rootPackage.workspaces;
for (const dir of workspaces) {
  const pkg = JSON.parse(read(`${dir}/package.json`));
  check(pkg.version === NPM_VERSION, `${pkg.name} version ${pkg.version} == ${NPM_VERSION}`);
  check((publicMode ? pkg.private !== true : pkg.private === true) && pkg.license === 'MIT', `${pkg.name} MIT and expected publication flag`);
  check(read(`${dir}/LICENSE`) === licence, `${pkg.name} ships exact root licence`);
  check(read(`${dir}/CHANGELOG.md`).includes(`## ${NPM_VERSION}`), `${pkg.name} CHANGELOG has ${NPM_VERSION}`);
  const runtimeDeps = Object.keys(pkg.dependencies ?? {}).filter((name) => name !== '@licenchain/sdk');
  check(runtimeDeps.length === 0, `${pkg.name} has no third-party runtime dependencies`);
  if (pkg.dependencies?.['@licenchain/sdk']) check(pkg.dependencies['@licenchain/sdk'] === NPM_VERSION, `${pkg.name} pins @licenchain/sdk ${NPM_VERSION}`);
  const [pack] = JSON.parse(npm(['pack', '--dry-run', '--json', '--workspace', dir], { encoding: 'utf8' }));
  const shippable = (p) => /^(dist\/.+\.(js|d\.ts)|README\.md|CHANGELOG\.md|LICENSE|package\.json)$/.test(p) && !/(^|\/)(test|tests|__tests__)\/|\.test\./.test(p);
  check(pack.files.some(f => f.path === 'LICENSE'), `${pkg.name} tarball includes LICENSE`);
  const stray = pack.files.map((f) => f.path).filter((p) => !shippable(p));
  check(stray.length === 0, `${pkg.name} tarball has only dist, README, CHANGELOG, LICENSE, package.json${stray.length ? ` (stray: ${stray.join(', ')})` : ''}`);
}
check(read('sdk/typescript/src/config.ts').includes(`SDK_VERSION = '${NPM_VERSION}'`), 'TypeScript SDK_VERSION matches');
check(read('sdk/python/src/licenchain/_http.py').includes(`SDK_VERSION = "${PY_VERSION}"`), 'Python SDK_VERSION matches');

for (const dir of ['sdk/python', 'adapters/aws-lambda/python', 'adapters/mcp/python']) {
  const project = read(`${dir}/pyproject.toml`);
  check(project.includes(`version = "${PY_VERSION}"`), `${dir} version ${PY_VERSION}`);
  check(project.includes('Private :: Do Not Upload') === !publicMode, `${dir} expected publication classifier`);
  check(project.includes('license = { file = "LICENSE" }') && read(`${dir}/LICENSE`) === licence, `${dir} ships exact root MIT licence`);
  check(read(`${dir}/CHANGELOG.md`).includes(`## ${PY_VERSION}`), `${dir} CHANGELOG has ${PY_VERSION}`);
  if (dir !== 'sdk/python') check(project.includes(`"licenchain-sdk==${PY_VERSION}"`), `${dir} pins licenchain-sdk==${PY_VERSION}`);
}

// Determinism: pack each artefact twice from the same build and compare hashes (the TypeScript build itself runs from a
// clean checkout in CI).
const npmHashes = [0, 1].map(() => {
  const out = mkdtempSync(join(tmpdir(), 'lc-pack-'));
  npm(['pack', '--workspaces', '--pack-destination', out], { stdio: 'ignore' });
  const hashes = Object.fromEntries(readdirSync(out).sort().map((f) => [f, sha(join(out, f))]));
  rmSync(out, { recursive: true, force: true });
  return hashes;
});
check(Object.keys(npmHashes[0]).length === workspaces.length && JSON.stringify(npmHashes[0]) === JSON.stringify(npmHashes[1]),
  `npm tarballs are deterministic (${Object.entries(npmHashes[0]).map(([f, h]) => `${f} ${h.slice(0, 12)}`).join('; ')})`);

const python = process.env.PYTHON ?? (process.platform === 'win32' ? 'python' : 'python3');
let buildAvailable = true;
try { execFileSync(python, ['-c', 'import build'], { stdio: 'ignore' }); } catch { buildAvailable = false; }
if (buildAvailable) {
  for (const dir of ['sdk/python', 'adapters/aws-lambda/python', 'adapters/mcp/python']) {
    const wheels = [0, 1].map(() => {
      const out = mkdtempSync(join(tmpdir(), 'lc-wheel-'));
      try {
        execFileSync(python, ['-m', 'build', '--wheel', '--no-isolation', '--outdir', out, dir], {
          cwd: root, stdio: 'ignore', env: { ...process.env, SOURCE_DATE_EPOCH: '1798329600' },
        });
        const [wheel] = readdirSync(out);
        execFileSync(python, ['-c', `import sys, zipfile, pathlib\nwith zipfile.ZipFile(sys.argv[1]) as z:\n    names = [n for n in z.namelist() if n.endswith('/LICENSE') and '.dist-info/' in n]\n    assert len(names) == 1 and z.read(names[0]).replace(b'\\r\\n', b'\\n') == pathlib.Path(sys.argv[2]).read_bytes().replace(b'\\r\\n', b'\\n')`, join(out, wheel), join(root, 'LICENSE')], {stdio: 'inherit'});
        return `${wheel} ${sha(join(out, wheel))}`;
      } catch {
        return `build failed ${Math.random()}`; // never equal: reported as a failed check
      } finally {
        rmSync(out, { recursive: true, force: true });
      }
    });
    check(wheels[0] === wheels[1], `${dir} wheel is reproducible (${wheels[0].slice(0, 60)})`);
  }
} else if (process.argv.includes('--require-python')) {
  check(false, 'Python wheel reproducibility: the `build` module is not installed');
} else {
  console.log('skip Python wheel reproducibility: the `build` module is not installed (NOT TESTED here)');
}

if (failures.length) {
  console.error(`\n${failures.length} release check(s) failed:\n- ${failures.join('\n- ')}`);
  process.exitCode = 1;
} else {
  console.log('\nrelease candidate checks passed (nothing was published)');
}
