// Check immutable versions; only exact bytes may be skipped. Use fresh registry requests
// because a cached pre-publication 404 can persist after a successful upload.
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
    : `https://pypi.org/pypi/${encodeURIComponent(name)}/${encodeURIComponent(version)}/json`;
  const attempts = wait ? 8 : 1;
  for (let attempt = 0; attempt < attempts; attempt++) {
    const url = new URL(endpoint);
    url.searchParams.set('licenchain_verify', nonce());
    const res = await request(url, {
      redirect: 'error', signal: AbortSignal.timeout(20000), cache: 'no-store',
      headers: { 'Cache-Control': 'no-cache', Pragma: 'no-cache' },
    });
    if (res.status === 404) {
      if (attempt + 1 < attempts) { await pause(5000); continue; }
      return 'missing';
    }
    if (!res.ok) throw new Error('registry check HTTP '+res.status);
    const remote = await res.json();
    const bytes = read(path);
    const same = kind === 'npm'
      ? remote.dist?.integrity === 'sha512-'+createHash('sha512').update(bytes).digest('base64')
      : remote.urls?.some(u=>u.filename === basename(path) && u.digests?.sha256 === createHash('sha256').update(bytes).digest('hex'));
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
