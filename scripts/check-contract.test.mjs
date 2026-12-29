import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { canonicalJson, validatePin, assertServingBuild, assertServingEvidence } from './check-contract.mjs';

const hash = input => createHash('sha256').update(input).digest('hex');
const ENV = ['production', 'sandbox'];
const OPS = {
  verifyLicence: ['POST','/api/integrations/v1/licenses/verify','unauthorized'],
  createLicensingRequest: ['POST','/api/integrations/v1/licensing-requests','unauthenticated'],
  getLicensingRequest: ['GET','/api/integrations/v1/licensing-requests/{requestId}','unauthenticated'],
};
const legacyRaw = readFileSync(new URL('../contract/openapi.json', import.meta.url));
const legacyProvenance = JSON.parse(readFileSync(new URL('../contract/PROVENANCE.json', import.meta.url)));

// Fully synthetic receipts/build IDs, never a deployment or business claim.
function fixture() {
  const spec = {openapi:'3.1.0',info:{title:'Synthetic fixture'},paths:{},webhooks:{licenceIssued:{post:{operationId:'licenceIssued','x-licenchain-delivery':{timeoutSeconds:10}}}}};
  const availability = {};
  const operations = {};
  const probes = {};
  for (const [id,[method,path,code]] of Object.entries(OPS)) {
    const a = {production:true,sandbox:true};
    spec.paths[path] = {[method.toLowerCase()]:{operationId:id,'x-licenchain-availability':a}};
    operations[id] = {method,path,availability:a};
    availability[id] = a;
    probes[id] = {status:401,code};
  }
  const bytes = () => Buffer.from(JSON.stringify(spec,null,2)+'\n');
  const pin = {fileSha256:hash(bytes()),publicContractSha256:hash(canonicalJson(spec))};
  const provenance = {contractFormat:2,source:{repository:'LicenChain Seller API',path:'openapi.json'},pin,operations,
    builds:ENV.map((environment,i) => ({environment,buildId:String(i+1).repeat(40),contractFormat:2,sourceContractSha256:String(i+3).repeat(64),
      publicContractSha256:pin.publicContractSha256,availability:structuredClone(availability),probes:structuredClone(probes),
      unverified:{licenceIssued:'not externally verifiable: enabled per marketplace during onboarding'},
      version:'1.0.0',servedTimestamp:'2026-01-01T10:00:00Z',verifiedAt:'2026-01-01T10:05:00Z',sourceRun:'receipt-fixture-123'}))};
  return {spec,provenance,bytes,rehash() {pin.fileSha256=hash(bytes());pin.publicContractSha256=hash(canonicalJson(spec));
    for (const b of provenance.builds) b.publicContractSha256=pin.publicContractSha256;}};
}
const validate = f => validatePin(f.bytes(), f.provenance, {requireFormat2:true});

test('current pin passes; legacy RC cannot pass public release', () => {
  // Remain useful after a genuine re-pin; do not freeze the old release candidate forever.
  const current = validatePin(legacyRaw, legacyProvenance);
  if (current.contractFormat === 1) assert.throws(() => validatePin(legacyRaw, legacyProvenance,{requireFormat2:true}), /format-2/);
  else assert.equal(validatePin(legacyRaw, legacyProvenance,{requireFormat2:true}).contractFormat,2);
});
test('format 2 separates byte, semantic and private source hashes', () => {
  const f=fixture(), checked=validate(f);
  assert.notEqual(checked.fileSha256, checked.semanticSha256);
  assert.equal(checked.remoteHash(f.provenance.builds[0].buildId),'3'.repeat(64));
  assert.equal(checked.remoteHash('main'),undefined);
  assert.notEqual(checked.remoteHash(f.provenance.builds[1].buildId),checked.semanticSha256);
  assert.equal(canonicalJson({a:1,b:[2,3]}),canonicalJson({b:[2,3],a:1}));
  assert.throws(() => validatePin(Buffer.from(JSON.stringify(f.spec)),f.provenance),/byte hash/);
});
for (const [name,mutate] of [
  ['wrong semantic hash', f=>f.provenance.pin.publicContractSha256='0'.repeat(64)],
  ['source hash newline',f=>f.provenance.builds[0].sourceContractSha256+='\n'],
  ['build hash newline',f=>f.provenance.builds[0].buildId+='\n'],
  ['same exact build conflicting source',f=>f.provenance.builds[1].buildId=f.provenance.builds[0].buildId],
  ['wrong source hash shape',f=>f.provenance.builds[0].sourceContractSha256='invalid'],
  ['wrong contract format',f=>f.provenance.builds[0].contractFormat=1],
  ['missing sandbox receipt',f=>f.provenance.builds.pop()],
  ['duplicate environment',f=>f.provenance.builds[1].environment='production'],
  ['wrong environment',f=>f.provenance.builds[0].environment='develop'],
  ['wrong build hash',f=>f.provenance.builds[0].buildId='main'],
  ['future verification timestamp',f=>f.provenance.builds[0].verifiedAt='2999-01-01T00:00:00Z'],
  ['legacy deployment manifest',f=>f.provenance.operations.verifyLicence.deployment=null],
  ['old verification timestamp',f=>f.provenance.builds[0].verifiedAt='2025-01-01T00:00:00Z'],
  ['missing receipt',f=>delete f.provenance.builds[0].sourceRun],
  ['unverified receipt',f=>f.provenance.builds[0].sourceRun='pending-test-123'],
  ['mismatched semantic receipt',f=>f.provenance.builds[0].publicContractSha256='0'.repeat(64)],
  ['missing probe',f=>delete f.provenance.builds[0].probes.verifyLicence],
  ['wrong error code',f=>f.provenance.builds[0].probes.verifyLicence.code='unauthenticated'],
  ['wrong probe status',f=>f.provenance.builds[0].probes.verifyLicence.status=404],
  ['claimed webhook delivery',f=>f.provenance.builds[0].unverified.licenceIssued='available'],
  ['webhook path-item availability claim',f=>{f.spec.webhooks.licenceIssued['x-licenchain-availability']={production:true};f.rehash();}],
  ['public webhook availability claim',f=>{f.spec.webhooks.licenceIssued.post['x-licenchain-availability']={production:true};f.rehash();}],
  ['legacy internal marker',f=>{f.spec.info['x-licenchain-contract']={format:2};f.rehash();}],
  ['internal availability rules',f=>{f.spec.paths[OPS.verifyLicence[1]].post['x-licenchain-availability']={environments:ENV,probe:{}};f.rehash();}],
  ['operation removed',f=>{delete f.spec.paths[OPS.verifyLicence[1]];f.rehash();}],
  ['operation manifest removed',f=>delete f.provenance.operations.verifyLicence],
]) test('rejects '+name,()=>{const f=fixture();mutate(f);assert.throws(()=>validate(f));});
test('declared disabled Verify can be pinned for internal review but not published',()=>{
  const f=fixture();
  const a={production:false,sandbox:true};
  f.spec.paths[OPS.verifyLicence[1]].post['x-licenchain-availability']=a;
  f.provenance.operations.verifyLicence.availability=a;
  for (const b of f.provenance.builds) b.availability.verifyLicence=a;
  f.provenance.builds[0].probes.verifyLicence={status:404,code:'not_found'};
  f.rehash();
  validatePin(f.bytes(),f.provenance);
  assert.throws(()=>validate(f),/not available/);
});
test('release rejects stale or wrong serving deployment identity',()=>{
  const f=fixture(), b=validate(f).builds[0];
  const live={environment:b.environment, buildId:b.buildId,version:b.version,timestamp:b.servedTimestamp};
  assertServingBuild(live,b);
  for(const [key,value] of [['environment','sandbox'],['buildId','9'.repeat(40)],['version','0.9'],['timestamp','2025-01-01T00:00:00Z']]) {
    assert.throws(()=>assertServingBuild({...live,[key]:value},b),/serving build changed/);
  }
});

test('same exact build ID may serve both environments only with same source hash',()=>{
  const f=fixture(), [a,b]=f.provenance.builds;
  b.buildId=a.buildId; b.sourceContractSha256=a.sourceContractSha256;
  assert.equal(validate(f).remoteHash(a.buildId),a.sourceContractSha256);
});
test('release re-probes fixed endpoints without credentials and rejects changed runtime or version',async()=>{
  for (const environment of ENV) {
    const b=validate(fixture()).builds.find(x=>x.environment===environment);
    const origin=environment==='production'?'https://platform.licenchain.io':'https://sandbox.licenchain.io';
    for (const scenario of ['ok','kill-switch','wrong-code','version-changed','network']) {
      const calls=[];
      const fetcher=async (url,options)=>{
        const path=new URL(url).pathname;
        assert.equal(new URL(url).origin,origin);
        assert.equal(options.redirect,'error');
        assert.equal(options.headers.authorization,undefined);
        assert.equal(options.headers.cookie,undefined);
        calls.push(path);
        if(path==='/api/version') return {status:200,json:async()=>({environment,buildId:scenario==='version-changed'&&calls.length===5?'9'.repeat(40):b.buildId,version:b.version,timestamp:b.servedTimestamp})};
        const entry=Object.entries(OPS).find(([,v])=>v[1].replace('{requestId}','lreq_probe0')===path);
        assert(entry);
        const [id,[method]]=entry;
        assert.equal(options.method,method);
        assert.equal(options.body,method==='POST'?'{}':undefined);
        if(scenario==='network') throw new Error('test network outage');
        const result=b.probes[id];
        const changed=scenario==='kill-switch'&&id==='verifyLicence';
        return {status:changed?404:result.status,json:async()=>({error:changed?'not_found':scenario==='wrong-code'?'bad_code':result.code})};
      };
      if(scenario==='ok') {
        await assertServingEvidence(b,fetcher);
        assert.equal(calls.length,5);
      } else await assert.rejects(()=>assertServingEvidence(b,fetcher));
    }
  }
});

test('serving RFC3339 offset is compared as an instant but its exact raw string remains the build identity',()=>{
  const f=fixture(), b=f.provenance.builds[0];
  b.servedTimestamp='2026-01-01T10:00:00+01:00'; b.verifiedAt='2026-01-01T09:05:00Z';
  validate(f);
  const live={environment:b.environment,buildId:b.buildId,version:b.version,timestamp:b.servedTimestamp};
  assertServingBuild(live,b);
  assert.throws(()=>assertServingBuild({...live,timestamp:'2026-01-01T09:00:00Z'},b),/serving build changed/);
  b.verifiedAt='2026-01-01T08:59:59Z'; assert.throws(()=>validate(f),/serving evidence/);
  b.verifiedAt='2026-01-01T09:05:00Z';
  for(const invalid of ['2026-02-30T10:00:00+01:00','2025-02-29T10:00:00Z','2026-13-01T10:00:00Z',
      '2026-01-01T24:00:00Z','2026-01-01T10:00:00+24:00','2026-01-01T10:00:00+01:60','2026-01-01T10:00:00+0100']) {
    b.servedTimestamp=invalid; assert.throws(()=>validate(f),/serving evidence/);
  }
  b.servedTimestamp='2024-02-29T10:00:00-03:30'; validate(f);
});

test('Sandbox runtime timestamp mode preserves exact build, probes and valid timestamps',async()=>{
  const f=fixture(), b=validate(f).builds.find(x=>x.environment==='sandbox');
  for(const scenario of ['ok','changed-build','changed-version','changed-env','wrong-code','wrong-status','invalid','future']) {
    let versionCalls=0;
    const fetcher=async (url,options)=>{
      const path=new URL(url).pathname;
      assert.equal(new URL(url).origin,'https://sandbox.licenchain.io');
      assert.equal(options.redirect,'error');
      if(path==='/api/version') {
        versionCalls++;
        let stamp=versionCalls===1?'2026-01-01T10:01:00Z':'2026-01-01T10:02:00Z';
        if(versionCalls===2 && scenario==='invalid') stamp='2026-02-30T00:00:00Z';
        if(versionCalls===2 && scenario==='future') stamp='2999-01-01T00:00:00Z';
        return {status:200,json:async()=>({environment:versionCalls===2&&scenario==='changed-env'?'production':b.environment,
          buildId:versionCalls===2&&scenario==='changed-build'?'9'.repeat(40):b.buildId,
          version:versionCalls===2&&scenario==='changed-version'?'0.9':b.version,timestamp:stamp})};
      }
      const [id]=Object.entries(OPS).find(([,v])=>v[1].replace('{requestId}','lreq_probe0')===path);
      return {status:scenario==='wrong-status'?404:b.probes[id].status,json:async()=>({code:scenario==='wrong-code'?'bad_code':b.probes[id].code})};
    };
    if(scenario==='ok') {
      await assertServingEvidence(b,fetcher,{sandboxRuntimeTimestamp:true});
      assert.equal(versionCalls,2);
    } else await assert.rejects(()=>assertServingEvidence(b,fetcher,{sandboxRuntimeTimestamp:true}));
  }
  await assert.rejects(()=>assertServingEvidence(validate(f).builds[0],()=>{throw new Error('must not fetch')},{sandboxRuntimeTimestamp:true}),/Sandbox-only/);
});
