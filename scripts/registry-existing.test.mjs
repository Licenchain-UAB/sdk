import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { checkImmutableRegistry } from './registry-existing.mjs';

const bytes = Buffer.from('synthetic wheel');
const args = {kind:'pypi',name:'licenchain-sdk',version:'0.1.0rc1',path:'licenchain_sdk-0.1.0rc1-py3-none-any.whl'};
const same = {versions:[args.version],files:[{filename:args.path,yanked:false,hashes:{sha256:createHash('sha256').update(bytes).digest('hex')}}]};
const response = (status, data = {}) => ({status,ok:status===200,json:async()=>data});
function mock(responses) {
  let index=0, waits=0;
  const seen=[];
  return {
    seen, get waits(){return waits;},
    deps:{
      request: async (url, opts) => {
        assert.equal(opts.cache,'no-store');
        assert.equal(opts.headers['Cache-Control'],'no-cache');
        assert.equal(opts.redirect,'error');
        seen.push(String(url));
        return responses[index++];
      },
      read:()=>bytes, pause:async ms=>{assert.equal(ms,10000);waits++;}, nonce:()=>String(index)
    }
  };
}
test('fresh preflight 404 returns missing without a retry', async()=>{
  const m=mock([response(404)]);
  assert.equal(await checkImmutableRegistry(args,m.deps),'missing');
  assert.equal(m.seen.length,1); assert.equal(m.waits,0);
});
test('post-upload verification retries 404 with fresh URL until exact digest', async()=>{
  const m=mock([response(404),response(404),response(200,same)]);
  assert.equal(await checkImmutableRegistry({...args,wait:true},m.deps),'same');
  assert.equal(m.waits,2); assert.equal(new Set(m.seen).size,3);
  assert(m.seen.every(url=>url.startsWith('https://pypi.org/simple/licenchain-sdk/?licenchain_verify=')));
});
test('matching version is skipped on preflight', async()=>{
  const m=mock([response(200,same)]);
  assert.equal(await checkImmutableRegistry(args,m.deps),'same');
  assert.equal(m.waits,0);
});
test('persistent missing stops at twelve attempts', async()=>{
  const m=mock(Array.from({length:12},()=>response(404)));
  assert.equal(await checkImmutableRegistry({...args,wait:true},m.deps),'missing');
  assert.equal(m.waits,11);
});
test('different immutable artifact and server error fail immediately', async()=>{
  for (const [res,pattern] of [[response(200,{files:[],versions:[args.version]}),/immutable release differs/],[response(500),/HTTP 500/]]) {
    const m=mock([res]);
    await assert.rejects(checkImmutableRegistry({...args,wait:true},m.deps),pattern);
    assert.equal(m.seen.length,1); assert.equal(m.waits,0);
  }
});
test('npm SHA512 uses exact version and verifies bytes', async()=>{
  const m=mock([response(200,{dist:{integrity:'sha512-'+createHash('sha512').update(bytes).digest('base64')}})]);
  assert.equal(await checkImmutableRegistry({...args,kind:'npm',name:'@licenchain/sdk',version:'0.1.0-rc.1'},m.deps),'same');
  assert(m.seen[0].includes('%40licenchain%2Fsdk/0.1.0-rc.1?'));
});
test('Simple Index contains existing project but not requested version', async()=>{
  const m=mock([response(200,{files:[],versions:['0.0.1']})]);
  assert.equal(await checkImmutableRegistry(args,m.deps),'missing');
});
test('incomplete Simple Index, mismatched digest and yanked wheel are never treated as missing',async()=>{
  for(const [data,pattern] of [
    [{files:[]},/missing files or versions/],
    [{...same,files:[{...same.files[0],hashes:{sha256:'bad'}}]},/immutable release differs/],
    [{...same,files:[{...same.files[0],yanked:true}]},/immutable release differs/],
  ]){
    const m=mock([response(200,data)]);
    await assert.rejects(checkImmutableRegistry({...args,wait:true},m.deps),pattern);
    assert.equal(m.seen.length,1);
  }
});
