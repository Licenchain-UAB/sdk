// Check immutable version before any retry; only exact bytes may be skipped.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { basename } from 'node:path';
const [kind, name, version, path] = process.argv.slice(2);
if (!['npm','pypi'].includes(kind) || !name || !version || !path) throw new Error('registry-check arguments');
const url = kind === 'npm' ? `https://registry.npmjs.org/${encodeURIComponent(name)}/${encodeURIComponent(version)}` : `https://pypi.org/pypi/${encodeURIComponent(name)}/${encodeURIComponent(version)}/json`;
const res = await fetch(url, {redirect:'error', signal:AbortSignal.timeout(20000)});
if (res.status === 404) console.log('missing');
else {
  if (!res.ok) throw new Error('registry check HTTP '+res.status);
  const remote = await res.json();
  const bytes = readFileSync(path);
  const same = kind === 'npm'
    ? remote.dist?.integrity === 'sha512-'+createHash('sha512').update(bytes).digest('base64')
    : remote.urls?.some(u=>u.filename === basename(path) && u.digests?.sha256 === createHash('sha256').update(bytes).digest('hex'));
  if (!same) throw new Error('existing immutable release differs; never overwrite');
  console.log('same');
}
