import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync as read} from 'node:fs';
import {plan,hash,anchored,repin} from './contract-event.mjs';
import {verify,names,coordinates} from './registry-receipt.mjs';
const spec=JSON.parse(read('contract/openapi.json'));
const evidence=JSON.parse(read('contract/PROVENANCE.json')).builds.find(b=>b.environment==='production');
function check(next,p={}) {
  return plan(spec,next,{...evidence,publicContractSha256:hash(next),...p},evidence.buildId,'1.0.1');
}
test('reject stale, malformed, wrong environment and wrong hash, ignore replay',()=>{
  assert.equal(check(spec),null);
  for (const p of [{environment:'sandbox'},{buildId:'0'.repeat(40)},{publicContractSha256:'0'.repeat(64)}])
    assert.throws(()=>check(spec,p));
  assert.throws(()=>check({}));
});
test('minor optional string, major required change, patch description',()=>{
  const old=structuredClone(spec);
  delete old.paths['/api/integrations/v1/licensing-requests'].post.requestBody.content['application/json'].schema.properties.referenceCode;
  const next=structuredClone(old);
  const classify=()=>plan(old,next,{...evidence,publicContractSha256:hash(next)},evidence.buildId,'1.0.1');
  const op=next.paths['/api/integrations/v1/licensing-requests'].post;
  const schema=op.requestBody.content['application/json'].schema;
  schema.properties.referenceCode={type:'string'};
  assert.equal(classify().version,'1.1.0');
  schema.required.push('referenceCode');
  assert.equal(classify().version,'2.0.0');
  assert.equal(check({...spec,info:{...spec.info,description:'Updated'}}).version,'1.0.2');
});
test('all eight packages or no receipt',async()=>{
  const version='1.1.0',sha256='a'.repeat(64);
  const m={version,commit:'a'.repeat(40),contract:sha256,run:'42',packages:{}};
  for (const name of names) m.packages[name]={link:coordinates(name,version).link,sha256};
  await verify(m,async()=>sha256);
  await assert.rejects(verify(m,async()=> 'b'.repeat(64)));
  delete m.packages[names[0]];
  await assert.rejects(verify(m,async()=>sha256));
});

test('redelivery executes actual workflow PR guard once',async()=>{
  const {spawnSync}=await import('node:child_process');
  const {mkdtempSync,writeFileSync}=await import('node:fs');
  const {tmpdir}=await import('node:os');
  const dir=mkdtempSync(tmpdir()+'/sdk-review-');
  const script=read('.github/workflows/sdk-contract.yml','utf8').split('run: |\n').at(-1).replace(/^          /gm,'');
  writeFileSync(dir+'/impact.md','synthetic');
  const {mkdirSync,copyFileSync}=await import('node:fs');
  for(const d of ['scripts','contract']) mkdirSync(dir+'/'+d);
  for(const f of ['scripts/check-contract.mjs','scripts/contract-event.mjs','contract/PROVENANCE.json']) copyFileSync(f,dir+'/'+f);
  const mock=`
    git() { if [ "$1" = ls-remote ]; then return 2; fi; return 0; }
    curl() { echo '{"buildId":"build"}'; }
    gh() {
      case "$1 $2" in
        "api "*contents*) echo "$BLOB" ;;
        "api "*) echo main ;;
        "pr list") if test -f opened; then cat opened; fi ;;
        "pr create") echo review | tee -a opened ;;
        "auth setup-git") return 0 ;;
        *) return 42 ;;
      esac
    }
  `;
  for(let i=0;i<2;i++){
    const p=spawnSync('bash',['-eo','pipefail','-c',mock+script],{cwd:dir,encoding:'utf8',
      env:{BLOB:JSON.stringify({content:read('contract/PROVENANCE.json').toString('base64')}),PATH:process.env.PATH,RUNNER_TEMP:dir,GITHUB_SHA:'main',BUILD:'build',HASH:'a'.repeat(64),GITHUB_STEP_SUMMARY:dir+'/summary'}});
    assert.equal(p.status,0,p.stderr);
  }
  assert.equal(read(dir+'/opened','utf8'),'review\n');
});

test('same contract, new serving build updates only evidence; matching Sandbox is re-probed',async()=>{
  const pin=JSON.parse(read('contract/PROVENANCE.json'));
  const p={...evidence,buildId:'1'.repeat(40)};
  const sandbox=pin.builds.find(x=>x.environment==='sandbox');
  let checks=0;
  const next=await anchored(pin,p,sandbox,async()=>{checks++});
  assert.equal(checks,1);
  assert.equal(next.builds.length,2);
  const changed=repin({...pin,manual:'retain'},next);
  assert.equal(changed.manual,'retain');
  assert.equal(changed.builds[0].buildId,p.buildId);
  assert.equal(repin(changed,next),null);
  assert.equal((await anchored(pin,p,sandbox,async()=>{throw Error('stale')})).builds.length,1);
  assert.equal((await anchored(pin,p,{...sandbox,publicContractSha256:'0'.repeat(64)},async()=>{})).builds.length,1);
});
