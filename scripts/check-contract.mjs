#!/usr/bin/env node
// Checks the pinned Seller API contract, including the serving format-2 export once repinned.
// Checks the public source snapshot; backend-source verification is maintained privately.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const root = new URL('../contract/', import.meta.url);
const source = { repository: 'LicenChain Seller API', path: 'openapi.json' };
const environments = ['production', 'sandbox'];
const operations = {
  verifyLicence: ['post', '/api/integrations/v1/licenses/verify', 'unauthorized'],
  createLicensingRequest: ['post', '/api/integrations/v1/licensing-requests', 'unauthenticated'],
  getLicensingRequest: ['get', '/api/integrations/v1/licensing-requests/{requestId}', 'unauthenticated'],
};
const methods = ['get', 'put', 'post', 'patch', 'delete'];
const digest = value => createHash('sha256').update(value).digest('hex');
const hex = value => typeof value === 'string' && value.length === 64 && /^[a-f0-9]{64}$/.test(value);
const buildId = value => typeof value === 'string' && value.length === 40 && /^[a-f0-9]{40}$/.test(value);
const assert = (ok, reason) => { if (!ok) throw new Error(reason); };
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const sameKeys = (value, keys) => object(value) && JSON.stringify(Object.keys(value).sort()) === JSON.stringify([...keys].sort());

// Identical key-sorted serialization to the format-2 exporter.
export function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (object(value)) return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
  return JSON.stringify(value);
}

const same = (left, right) => canonicalJson(left) === canonicalJson(right);
// The serving endpoint can report an RFC3339 offset; preserve its exact raw string for identity checks.
const instant = value => {
  const match = typeof value === 'string' && /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,3})?(?:Z|[+-](\d{2}):(\d{2}))$/.exec(value);
  if (!match) return false;
  const [year, month, day, hour, minute, second] = match.slice(1,7).map(Number);
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return month >= 1 && month <= 12 && day >= 1 && day <= days[month-1] &&
    hour <= 23 && minute <= 59 && second <= 59 &&
    (match[7] === undefined || (Number(match[7]) <= 23 && Number(match[8]) <= 59)) &&
    Number.isFinite(Date.parse(value));
};
const receipt = value => typeof value === 'string' && value.length >= 8 && value.length <= 240 &&
  /^[A-Za-z0-9._:/-]+$/.test(value) && !/pending|blocked|not.tested|simulated|placeholder|todo/i.test(value);

export function validatePin(raw, provenance, { requireFormat2 = false } = {}) {
  const spec = JSON.parse(raw.toString('utf8'));
  const fileSha256 = digest(raw);
  assert(provenance.source?.repository === source.repository && provenance.source.path === source.path, 'unexpected contract source');
  assert(sameKeys(provenance.operations, Object.keys(operations)), 'operation manifest incomplete or unknown');
  const found = Object.entries(spec.paths ?? {}).flatMap(([path, item]) =>
    Object.keys(item).filter(method => methods.includes(method)).map(method => [method, path]));
  assert(found.length === Object.keys(operations).length, 'unexpected inbound operations; review SDK support');
  for (const [id, [method, path]] of Object.entries(operations)) {
    const expected = provenance.operations[id];
    assert(expected.method === method.toUpperCase() && expected.path === path && spec.paths?.[path]?.[method]?.operationId === id, `${id}: operation drift`);
  }

  if (provenance.contractFormat === undefined) {
    assert(!requireFormat2, 'verified format-2 public pin required for release');
    assert(fileSha256 === provenance.source.sha256, 'legacy pin hash mismatch');
    for (const [id, [method, path]] of Object.entries(operations)) {
      const op = spec.paths[path][method];
      assert(!('x-licenchain-availability' in op) && !spec.webhooks && !Object.hasOwn(spec.info ?? {}, 'x-licenchain-contract'), 'format-2 pin cannot use legacy provenance');
      assert(same(op['x-licenchain-deployment'] ?? null, provenance.operations[id].deployment), `${id}: legacy deployment changed`);
    }
    return { contractFormat: 1, fileSha256, remoteHash: () => fileSha256 };
  }

  assert(provenance.contractFormat === 2, 'unsupported pin format');
  assert(sameKeys(provenance.source, ['repository','path']), 'format-2 source hash belongs to each build, not public pin');
  assert(sameKeys(provenance.pin, ['fileSha256','publicContractSha256']), 'format-2 pin hashes required');
  assert(provenance.pin?.fileSha256 === fileSha256, 'public pin byte hash mismatch');
  const semanticSha256 = digest(canonicalJson(spec));
  assert(provenance.pin.publicContractSha256 === semanticSha256, 'public pin semantic hash mismatch');
  assert(/^3\.1\.\d+$/.test(spec.openapi) && object(spec.info) && !Object.hasOwn(spec.info, 'x-licenchain-contract'), 'public OpenAPI 3.1 export required, not internal source');
  const availability = {};
  for (const [id, [method, path]] of Object.entries(operations)) {
    const op = spec.paths[path][method];
    const a = op['x-licenchain-availability'];
    assert(sameKeys(a, environments) && environments.every(env => typeof a[env] === 'boolean'), `${id}: public availability is not a boolean map`);
    assert(!('x-licenchain-deployment' in op) && !('deployment' in provenance.operations[id]) && same(a, provenance.operations[id].availability), `${id}: availability manifest mismatch`);
    if (requireFormat2) assert(environments.every(env => a[env]), `${id}: not available in both release environments`);
    availability[id] = a;
  }
  const webhook = spec.webhooks?.licenceIssued?.post;
  assert(sameKeys(spec.webhooks, ['licenceIssued']) && webhook?.operationId === 'licenceIssued' &&
    object(webhook['x-licenchain-delivery']) && !('x-licenchain-availability' in webhook) &&
    !('x-licenchain-availability' in spec.webhooks.licenceIssued), 'canonical outbound webhook missing or availability improperly claimed');
  const unverified = { licenceIssued: 'not externally verifiable: enabled per marketplace during onboarding' };
  const builds = provenance.builds;
  assert(Array.isArray(builds) && builds.length === 2 && environments.every(env => builds.filter(b => b.environment === env).length === 1), 'exactly one verified build per environment required');
  assert(builds[0].buildId !== builds[1].buildId || builds[0].sourceContractSha256 === builds[1].sourceContractSha256,
    'same build ID has contradictory private source hashes');
  for (const b of builds) {
    assert(b.contractFormat === 2 && buildId(b.buildId) && hex(b.sourceContractSha256) &&
      b.publicContractSha256 === semanticSha256, `${b.environment}: source/build/semantic provenance mismatch`);
    assert(typeof b.version === 'string' && b.version.length > 0 && instant(b.servedTimestamp) &&
      instant(b.verifiedAt) && Date.parse(b.verifiedAt) >= Date.parse(b.servedTimestamp) && Date.parse(b.verifiedAt) <= Date.now() && receipt(b.sourceRun), `${b.environment}: invalid serving evidence`);
    assert(same(b.availability, availability) && same(b.unverified, unverified) && sameKeys(b.probes, Object.keys(operations)), `${b.environment}: incomplete or inconsistent evidence`);
    for (const [id, [, , enabledCode]] of Object.entries(operations)) {
      const enabled = availability[id][b.environment];
      assert(same(b.probes[id], enabled ? {status: 401, code: enabledCode} : {status: 404, code: 'not_found'}), `${b.environment}: ${id} probe mismatch`);
    }
  }
  return { contractFormat: 2, fileSha256, semanticSha256, builds, remoteHash: ref => builds.find(b => b.buildId === ref)?.sourceContractSha256 };
}

export function assertServingBuild(live, expected) {
  assert(live?.environment === expected.environment && live.buildId === expected.buildId &&
    live.version === expected.version && live.timestamp === expected.servedTimestamp, 'serving build changed; re-validate before release');
}

// Re-probe the existing public routes at release time, because the Verify kill switch can
// change without a new build. Only our fixed paths/origins are used, never a payload URL.
export async function assertServingEvidence(expected, fetcher = globalThis.fetch, { sandboxRuntimeTimestamp = false } = {}) {
  assert(!sandboxRuntimeTimestamp || expected.environment === 'sandbox', 'runtime timestamp policy is Sandbox-only');
  const base = {production:'https://platform.licenchain.io',sandbox:'https://sandbox.licenchain.io'}[expected.environment];
  assert(environments.includes(expected.environment) && base, 'invalid serving environment');
  const request = async (path, method = 'GET') => {
    const response = await fetcher(base+path, {method,redirect:'error',signal:AbortSignal.timeout(20000),
      headers:{accept:'application/json','cache-control':'no-cache',...(method === 'POST' ? {'content-type':'application/json'} : {})},
      ...(method === 'POST' ? {body:'{}'} : {})});
    return {status:response.status,body:await response.json()};
  };
  const verifyVersion = async () => {
    const version = await request('/api/version');
    assert(version.status === 200, 'serving version unavailable');
    if (sandboxRuntimeTimestamp) {
      const stamp = version.body?.timestamp;
      assert(instant(stamp) && Date.parse(stamp) <= Date.now(), 'invalid Sandbox runtime timestamp');
      assertServingBuild(version.body, {...expected, servedTimestamp: stamp});
      console.log('Verified exact Sandbox build; observed runtime timestamp:', stamp);
    } else assertServingBuild(version.body, expected);
  };
  await verifyVersion();
  for (const [id,[method,path]] of Object.entries(operations)) {
    const result = await request(path.replace('{requestId}','lreq_probe0'),method.toUpperCase());
    assert(same({status:result.status,code:result.body?.code ?? result.body?.error},expected.probes[id]), `${expected.environment}: fresh ${id} probe mismatch`);
  }
  await verifyVersion();
}

async function main() {
  const raw = readFileSync(new URL('openapi.json', root));
  const provenance = JSON.parse(readFileSync(new URL('PROVENANCE.json', root), 'utf8'));
  const validated = validatePin(raw, provenance);
  console.log(`contract OK format=${validated.contractFormat} pin bytes sha256=${validated.fileSha256}`);
  if (validated.contractFormat === 1) console.log('Legacy RC pin only: no deployed format-2 or business acceptance claim.');
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(error => { console.error('CONTRACT DRIFT: '+error.message); process.exitCode = 1; });
}
