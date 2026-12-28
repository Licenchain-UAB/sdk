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
  const workflow=read('.github/workflows/sdk-contract.yml','utf8');
  const [review,dispatch]=workflow.split('\n  dispatch-ci:').map(part=>part.split('run: |\n').at(-1).replace(/^          /gm,''));
  assert(!workflow.includes('SDK_REVIEW_TOKEN'));
  const ci=read('.github/workflows/ci.yml','utf8');
  for(const job of ['contract','typescript','python','release-check']) {
    const section=ci.split('\n  '+job+':')[1].split('actions/checkout')[0];
    assert.match(section,/inputs.expected_head != github.sha/);
  }
  writeFileSync(dir+'/impact.md','synthetic');
  const {mkdirSync,copyFileSync}=await import('node:fs');
  for(const d of ['scripts','contract']) mkdirSync(dir+'/'+d);
  for(const f of ['scripts/check-contract.mjs','scripts/contract-event.mjs','contract/PROVENANCE.json','contract/openapi.json']) copyFileSync(f,dir+'/'+f);
  const mock=`
    curl() { echo '{"buildId":"build"}'; }
    gh() {
      case "$1 $2" in
        "api "*git/ref*) git rev-parse "refs/heads/contract/$HASH" ;;
        "api "*) echo main ;;
        "pr list") if test -f opened; then cat opened; fi ;;
        "pr create") echo review | tee -a opened ;;
        "auth setup-git") return 0 ;;
        "workflow run") echo "$*" >> dispatched ;;
        *) return 42 ;;
      esac
    }
  `;
  const run=(script,extra={})=>spawnSync('bash',['-eo','pipefail','-c',mock+script],{cwd:dir,encoding:'utf8',
    env:{PATH:process.env.PATH,HOME:dir,RUNNER_TEMP:dir,GITHUB_SHA:'main',BUILD:'build',HASH:hash(spec),GITHUB_STEP_SUMMARY:dir+'/summary',GITHUB_OUTPUT:dir+'/output',GITHUB_REPOSITORY:'org/sdk',...extra}});
  function pass(script,extra){
    const result=run(script,extra);
    assert.equal(result.status,0,result.stderr);
    return result.stdout.trim();
  }
  pass('git init -q -b main; git remote add origin .; git add contract scripts; git -c user.name=test -c user.email=test@example.org commit -qm base; mkdir -p sdk tests/vectors; touch sdk/a tests/vectors/a; git add sdk tests/vectors; git -c user.name=test -c user.email=test@example.org commit -qm paths; echo >>contract/PROVENANCE.json');
  pass(review);
  pass(review);
  assert.equal(read(dir+'/opened','utf8'),'review\n');
  const HEAD_SHA=pass('git rev-parse "contract/$HASH"');
  pass(dispatch,{HEAD_SHA});
  assert.match(read(dir+'/dispatched','utf8'),new RegExp('expected_head='+HEAD_SHA));
  assert.notEqual(run(dispatch,{HEAD_SHA:'0'.repeat(40)}).status,0);
  // Give the branch a manual edit. Refresh only evidence, retaining the edit.
  pass('git switch -q "contract/$HASH"; echo manual > manual; git add manual; git commit -qm manual; git switch -q main');
  const candidate=JSON.parse(read(dir+'/contract/PROVENANCE.json'));
  candidate.builds[0].buildId='c'.repeat(40);
  writeFileSync(dir+'/contract/PROVENANCE.json',JSON.stringify(candidate));
  pass(review);
  assert.equal(pass('git show "contract/$HASH:manual"'),'manual');
  assert.equal(JSON.parse(pass('git show "contract/$HASH:contract/PROVENANCE.json"')).builds[0].buildId,'c'.repeat(40));
  pass('git restore contract; git switch -q "contract/$HASH"; echo "{}" >contract/openapi.json; git commit -qam drift; git switch -q main');
  const drift=run(review);
  assert.notEqual(drift.status,0);
  assert.match(drift.stderr,/branch contract differs/);
});

test('same contract, new serving build updates only evidence; matching Sandbox is re-probed',async()=>{
  const pin=JSON.parse(read('contract/PROVENANCE.json'));
  const p={...evidence,buildId:'1'.repeat(40)};
  const sandbox=pin.builds.find(x=>x.environment==='sandbox');
  let checks=0;
  const next=await anchored(pin,p,sandbox,async()=>{checks++});
  assert.equal(checks,1);
  assert.equal(next.builds.length,2);
  const changed=repin({...pin,manual:'retain'},next,spec);
  assert.throws(()=>repin(pin,next,{...spec,paths:{}}),/branch contract differs/);
  assert.equal(changed.manual,'retain');
  assert.equal(changed.builds[0].buildId,p.buildId);
  assert.equal(repin(changed,next,spec),null);
  assert.equal((await anchored(pin,p,sandbox,async()=>{throw Error('stale')})).builds.length,1);
  assert.equal((await anchored(pin,p,{...sandbox,publicContractSha256:'0'.repeat(64)},async()=>{})).builds.length,1);
});

test('only changed contracts mint a repository-scoped Docs Dispatch App token for PR writes',()=>{
  const [review,dispatch]=read('.github/workflows/sdk-contract.yml','utf8').split('\n  dispatch-ci:');
  assert.match(review,/environment: sdk-contract-review/);
  assert.match(review,/permissions: \{ contents: read \}/);
  assert.equal(review.match(/if: steps.candidate.outputs.changed == 'true'/g)?.length,2);
  assert.match(review,/actions\/create-github-app-token@[a-f0-9]{40}\n/);
  assert(review.includes('vars.DOCS_DISPATCH_APP_ID'));
  assert(review.includes('secrets.DOCS_DISPATCH_APP_PRIVATE_KEY'));
  assert.match(review,/owner: Licenchain-UAB\n +repositories: sdk\n/);
  assert.deepEqual(review.match(/permission-[\w-]+: \w+/g),['permission-contents: write','permission-pull-requests: write']);
  assert(review.includes('GH_TOKEN: ${{ steps.contract.outputs.token }}'));
  assert.doesNotMatch(review,/SDK_CONTRACT_APP|github\.token|skip-token-revoke/);
  assert.doesNotMatch(dispatch,/DOCS_DISPATCH_APP|steps\.contract/);
  assert(dispatch.includes('GH_TOKEN: ${{ github.token }}'));
});

test('portal dispatch only requests website Actions write',()=>{
  const receipt=read('.github/workflows/sdk-release.yml','utf8').split('\n  portal-receipt:')[1];
  assert.match(receipt,/^    environment: sdk-contract-review$/m);
  assert(receipt.includes('vars.DOCS_DISPATCH_APP_ID'));
  assert(receipt.includes('secrets.DOCS_DISPATCH_APP_PRIVATE_KEY'));
  assert.match(receipt,/owner: Licenchain-UAB\n +repositories: licenchain-website\n/);
  assert.deepEqual(receipt.match(/permission-[\w-]+: \w+/g),['permission-actions: write']);
});
