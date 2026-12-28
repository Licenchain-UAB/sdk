// Check immutable versions; only exact bytes may be skipped. Use fresh registry requests
// because a cached pre-publication 404 can persist after a successful upload.
// PyPI's official Simple JSON Index is the same distribution listing used by installers.
import { readFileSync } from 'node:fs';
import { createHash, randomUUID } from 'node:crypto';
import { basename } from 'node:path';
import { pathToFileURL } from 'node:url';
import { setTimeout as sleep } from 'node:timers/promises';

export async function checkImmutableRegistry(
  { kind, name, version, path, wait = false },
  { request = fetch, read = readFileSync, pause = sleep, nonce = randomUUID } = {},
) {
  if (!['npm','pypi'].includes(kind) || !name || !version || !path) throw new Error('registry-check arguments');
  const endpoint = kind === 'npm'
    ? `https://registry.npmjs.org/${encodeURIComponent(name)}/${encodeURIComponent(version)}`
    : `https://pypi.org/simple/${encodeURIComponent(name)}/`;
  const attempts = wait ? 12 : 1;
  for (let attempt = 0; attempt < attempts; attempt++) {
    const url = new URL(endpoint);
    url.searchParams.set('licenchain_verify', nonce());
    const res = await request(url, {
      redirect: 'error', signal: AbortSignal.timeout(20000), cache: 'no-store',
      headers: { 'Cache-Control': 'no-cache', Pragma: 'no-cache', ...(kind === 'pypi' ? {Accept:'application/vnd.pypi.simple.v1+json'} : {}) },
    });
    let remote;
    if (res.status !== 404) {
      if (!res.ok) throw new Error('registry check HTTP '+res.status);
      remote = await res.json();
      if (kind === 'pypi' && (!Array.isArray(remote.files) || !Array.isArray(remote.versions))) {
        throw new Error('PyPI Simple JSON index missing files or versions');
      }
    }
    const exactFile = kind === 'pypi' && remote?.files.find(f=>f.filename === basename(path));
    const missing = res.status === 404 || (kind === 'pypi' && !exactFile && !remote.versions.includes(version));
    if (missing) {
      if (attempt + 1 < attempts) { await pause(10000); continue; }
      return 'missing';
    }
    const bytes = read(path);
    const same = kind === 'npm'
      ? remote.dist?.integrity === 'sha512-'+createHash('sha512').update(bytes).digest('base64')
      : remote.versions.includes(version) && exactFile?.yanked === false && exactFile?.hashes?.sha256 === createHash('sha256').update(bytes).digest('hex');
    if (!same) throw new Error('existing immutable release differs; never overwrite');
    return 'same';
  }
  throw new Error('unreachable registry check');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [kind, name, version, path, mode, ...extra] = process.argv.slice(2);
  if (extra.length || (mode !== undefined && mode !== '--wait')) throw new Error('registry-check arguments');
  console.log(await checkImmutableRegistry({kind, name, version, path, wait: mode === '--wait'}));
}
