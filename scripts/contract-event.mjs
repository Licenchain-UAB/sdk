import { readFileSync as read, writeFileSync as write } from 'node:fs';
import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import { canonicalJson, assertServingEvidence, validatePin } from './check-contract.mjs';

const json = file => JSON.parse(read(file));
export const hash = value => createHash('sha256').update(canonicalJson(value)).digest('hex');
const create = '/api/integrations/v1/licensing-requests';
const prefix = 'paths/' + create + '/post/requestBody/content/application/json/schema/properties/';
function changes(a,b,path='',out=[]) {
  if (Object.is(a,b)) return out;
  const obj = x => x && typeof x === 'object' && !Array.isArray(x);
  if (obj(a) && obj(b)) {
    for (const k of new Set([...Object.keys(a),...Object.keys(b)]))
      changes(a[k],b[k],path ? path+'/'+k : k,out);
  } else if (JSON.stringify(a)!==JSON.stringify(b)) out.push({path,from:a,to:b});
  return out;
}
export function plan(old, next, p, live, version) {
  assert.equal(p.environment,'production');
  assert.match(p.buildId,/^[a-f0-9]{40}$/);
  assert.equal(p.buildId,live);
  assert.equal(p.contractFormat,2);
  assert.equal(p.publicContractSha256,hash(next));
  assert.match(p.sourceContractSha256,/^[a-f0-9]{64}$/);
  assert.match(next.openapi,/^3\.1\.\d+$/);
  assert(next.info?.title && next.paths?.[create]?.post?.operationId==='createLicensingRequest');
  assert(!next.info['x-licenchain-contract'] && next.webhooks?.licenceIssued);
  assert.match(p.version,/^[0-9A-Za-z._+-]+$/);
  assert(Number.isFinite(Date.parse(p.servedTimestamp)) && Date.parse(p.verifiedAt)>=Date.parse(p.servedTimestamp) && Date.parse(p.verifiedAt)<=Date.now());
  assert.match(p.sourceRun,/^[a-zA-Z0-9._:/-]{8,240}$/);
  for (const [route,method] of [[create,'post'],[create+'/{requestId}','get'],['/api/integrations/v1/licenses/verify','post']]) {
    const op=next.paths[route][method], id=op.operationId;
    assert.deepEqual(op['x-licenchain-availability'],p.availability[id]);
    assert.equal(typeof p.availability[id].production,'boolean');
    assert.deepEqual(p.probes[id],p.availability[id].production?
      {status:401,code:id==='verifyLicence'?'unauthorized':'unauthenticated'}:{status:404,code:'not_found'});
  }
  const before=hash(old), after=hash(next);
  if (before===after) return null;
  const delta=changes(JSON.parse(canonicalJson(old)),JSON.parse(canonicalJson(next)));
  const api=delta.filter(x=>!['info/version','info/description'].includes(x.path));
  const optional=api.length===1 && api[0].path===prefix+'referenceCode' &&
    Object.hasOwn(next.paths[create].post.requestBody.content['application/json'].schema.properties,'referenceCode') &&
    !next.paths[create].post.requestBody.content['application/json'].schema.required?.includes('referenceCode') &&
    api[0].from===undefined && api[0].to?.type==='string' &&
    Object.keys(api[0].to).every(k=>['type','description'].includes(k));
  const kind=!api.length?'patch':optional?'minor':'major';
  const [a,b,c]=version.split('.').map(Number);
  const proposed=kind==='patch'?[a,b,c+1]:optional?[a,b+1,0]:[a+1,0,0];
  return {before,after,build:p.buildId,kind,version:proposed.join('.'),
    action:kind==='major'?'migration or explicit compatibility review required':'review and test both clients',
    fields:delta.map(x=>x.path)};
}
function edit(file, substitutions) {
  let source=read(file,'utf8');
  for (const [key,replacement] of substitutions) {
    assert.equal(source.split(key).length,2,'mapping drift: '+file);
    source=source.replace(key,()=>replacement);
  }
  write(file,source);
}
export function mapOptional() {
  edit('sdk/typescript/src/requests.ts',[
    ['  licenceCount?: 1;', '  referenceCode?: string;\n  licenceCount?: 1;'],
    ["['licenceCount', 'return']", "['licenceCount', 'return', 'referenceCode']"],
    ['  const count = input.licenceCount;', "  if (input.referenceCode !== undefined && typeof input.referenceCode !== 'string') errors.push({field:'referenceCode',code:'invalid_type'});\n  const count = input.licenceCount;"],
    ['    ...(input.return ===', '    ...(input.referenceCode === undefined ? {} : { referenceCode: input.referenceCode }),\n    ...(input.return ===']
  ]);
  edit('sdk/python/src/licenchain/requests.py',[
    ['("licenceCount", "return")','("licenceCount", "return", "referenceCode")'],
    ['    count = objs.get', '    check("", "referenceCode", lambda v: True)\n    count = objs.get'],
    ['            **({"return":','            **({"referenceCode": data["referenceCode"]} if "referenceCode" in data else {}),\n            **({"return":']
  ]);
  const file='tests/vectors/licensing-request-create.json', vectors=json(file);
  vectors.cases.push({...vectors.cases[0],name:'optional reference code',inputPatch:{referenceCode:'LC-42'}});
  write(file,JSON.stringify(vectors,null,1)+'\n');
  edit('sdk/typescript/test/requests.test.ts',[['    assert.equal(sent.licenceCount,','    assert.equal(sent.referenceCode, input.referenceCode);\n    assert.equal(sent.licenceCount,']]);
  edit('sdk/python/tests/test_licensing_requests.py',[['    assert sent.get("licenceCount")','    assert sent.get("referenceCode") == data.get("referenceCode")\n    assert sent.get("licenceCount")']]);
}
export async function anchored(pin,p,sandbox,verify) {
  const builds=[p];
  if (sandbox?.environment==='sandbox' && sandbox.publicContractSha256===p.publicContractSha256) {
    try {
      assert.deepEqual(Object.keys(sandbox).sort(),Object.keys(p).sort());
      assert.deepEqual(sandbox.availability,p.availability);
      assert.deepEqual(sandbox.unverified,p.unverified);
      await verify(sandbox);
      builds.push(sandbox);
    } catch { console.warn('Sandbox parity still pending'); }
  }
  return {...pin,builds};
}
export function repin(current,candidate,branchContract) {
  assert.equal(hash(branchContract),candidate.pin.publicContractSha256,'branch contract differs from verified candidate');
  assert.deepEqual(current.pin,candidate.pin);
  const ids=x=>x.builds.map(b=>[b.environment,b.buildId,b.sourceContractSha256,b.version,b.servedTimestamp,b.probes]);
  if (canonicalJson(ids(current))===canonicalJson(ids(candidate))) return null;
  return {...current,builds:candidate.builds};
}
export async function prepare({contract,provenance:p,sandbox}, verify=assertServingEvidence) {
  assert.deepEqual(Object.keys(p).sort(),Object.keys(json('contract/PROVENANCE.json').builds[0]).sort());
  const pin=json('contract/PROVENANCE.json'), old=json('contract/openapi.json');
  validatePin(read('contract/openapi.json'),pin);
  const result=plan(old,contract,p,process.env.BUILD_ID,json('sdk/typescript/package.json').version);
  assert.equal(p.publicContractSha256,process.env.CONTRACT_SHA);
  await verify(p);
  if (!result) return;
  // Never claim the old Sandbox observed the new production contract.
  pin.builds=(await anchored(pin,p,sandbox,verify)).builds;
  pin.pin={fileSha256:result.after,publicContractSha256:result.after};
  write('contract/openapi.json',canonicalJson(contract));
  write('contract/PROVENANCE.json',JSON.stringify(pin,null,2)+'\n');
  if (result.kind==='minor') mapOptional();
  write(process.env.RUNNER_TEMP+'/impact.md',[
    'Contract impact: '+result.kind+' → '+result.version,
    'Before '+result.before,'After '+result.after,'Production '+result.build,
    result.action,pin.builds.length===2?'Sandbox parity verified.':'Blocked until independently verified Sandbox evidence is added. Do not copy Production evidence.',
    'Acceptance: reconcile operation manifest, update both clients and shared vectors, review adapter examples, run exact CI, obtain acceptance and explicit version approval.',
    'Changed paths (JSON): '+JSON.stringify(result.fields).replace(/[<>@\x60]/g,'_').slice(0,16000)
  ].join('\n\n'));
  return result;
}
if (process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href)
  await prepare(JSON.parse(process.env.CONTRACT_EVENT));
