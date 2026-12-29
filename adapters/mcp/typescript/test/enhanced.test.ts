import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createCachedVerifier, type LicenceVerifier, type VerifyResult } from '@licenchain/sdk';
import { protectTool, type LicenceSubject } from '../src/index.ts';
import { client, KEY, MARKETPLACE, verified } from './fixtures.ts';

const subject = (): LicenceSubject => ({ licenceKey: KEY(36), tenant: 'a', credentialVersion:'v1',
  expect: { marketplaceId: MARKETPLACE, productRef: 'example-architecture-tools' } });

test('enhanced protected tool authenticates before Verify and after Verify even on cache hit', async () => {
  const events: string[] = [];
  let allowPre = true, allowPost = true, tenant = 'a';
  const base: LicenceVerifier = { async verify(request) { events.push('verify'); return client.verifyLicence(request); }};
  const cache = createCachedVerifier(base,{environment:'sandbox'});
  const tool = protectTool({ verifier: cache, toolName: 'read', resolve:() => {events.push('resolve'); return {...subject(),tenant};},
    preAuthorize:()=> {events.push('pre'); return allowPre;},
    postAuthorize:()=> {events.push('post'); return allowPost;},
  }, (_extra:unknown) => {events.push('body'); return 'done';});
  allowPre = false;
  assert.deepEqual(await tool({}), { content:[{type:'text',text:'not_authorized'}],isError:true });
  assert.deepEqual(events,['resolve','pre']);
  allowPre = true; events.length = 0;
  assert.equal(await tool({}),'done');
  assert.deepEqual(events,['resolve','pre','verify','resolve','post','resolve','body']);
  allowPost = false; events.length = 0;
  assert.deepEqual(await tool({}), { content:[{type:'text',text:'not_authorized'}],isError:true });
  assert.deepEqual(events,['resolve','pre','resolve','post']); // cached, IAM still both before and after
  allowPost = true; events.length = 0; tenant = 'b';
  assert.equal(await tool({}),'done');
  assert.deepEqual(events,['resolve','pre','verify','resolve','post','resolve','body']);
});

test('rejects binding change, invalidation inside post hook, custom denial reason and callback details', async () => {
  let binding = 'initial';
  const cache = createCachedVerifier(client,{environment:'sandbox'});
  const refuse = {content:[{type:'text',text:'access_denied'}],isError:true};
  let calls = 0;
  const change = protectTool({verifier:cache,toolName:'read',resolve:()=>({...subject(),binding}),
    preAuthorize:()=>true, postAuthorize:()=>{binding='changed';return true;}, errorPolicy:'generic'},
    (_extra:unknown)=>{calls++;return 'ran';});
  assert.deepEqual(await change({}),refuse);
  const rotate = protectTool({verifier:cache,toolName:'read',resolve:subject,preAuthorize:()=>true,
    postAuthorize:()=>{cache.invalidate();return true;},errorPolicy:'generic'},
    (_extra:unknown)=>{calls++;return 'ran';});
  assert.deepEqual(await rotate({}),refuse);
  const malicious = protectTool({verifier:{verify:async()=>({outcome:'denied',reason:'secret-key' as never})},toolName:'read',resolve:subject},
    (_extra:unknown)=>{calls++;return 'ran';});
  assert.deepEqual(await malicious({}),{content:[{type:'text',text:'licence_denied: not_valid'}],isError:true});
  const broken = protectTool({verifier:cache,toolName:'read',resolve:subject, preAuthorize:()=>{throw Error('SECRET');}},
    (_extra:unknown)=>{calls++;return 'ran';});
  assert.deepEqual(await broken({}),{content:[{type:'text',text:'licence_check_unavailable'}],isError:true});
  assert.equal(calls,0);
});

test('malicious custom evidence cannot bypass commercial check with checkCurrent true; IAM never sees it',async()=>{
  const base=await client.verifyLicence({licenceKey:KEY(36),expect:subject().expect});
  assert.equal(base.outcome,'allowed');
  if(base.outcome!=='allowed') return;
  let post=0, executed=0;
  for(const forged of [{...base.licence,licenceKey:KEY(37)},{...base.licence,marketplaceId:'wrong'},{...base.licence,revision:0}]) {
    const tool=protectTool({verifier:{verify:async():Promise<VerifyResult>=>({...base,licence:forged}),checkCurrent:()=>true},toolName:'read',resolve:subject,
      postAuthorize:()=>{post++;return true;}},(_extra:unknown)=>{executed++;return 'ran';});
    assert.deepEqual(await tool({}),{content:[{type:'text',text:'licence_check_unavailable'}],isError:true});
  }
  assert.deepEqual({post,executed},{post:0,executed:0});
});

test('only canonical evidence reaches IAM; changing accepted evidence during post IAM blocks execution',async()=>{
  const base=await client.verifyLicence({licenceKey:KEY(36),expect:subject().expect});
  assert.equal(base.outcome,'allowed');
  if(base.outcome!=='allowed') return;
  const custom={...base,licence:{...base.licence,extra:'synthetic-secret'},extra:'synthetic-secret'};
  let ran=0;
  const tool=protectTool({verifier:{verify:async()=>custom,checkCurrent:()=>true},toolName:'read',resolve:subject,
    postAuthorize:(_s,e)=>{assert.equal('extra' in e,false);return true;}},(_extra:unknown)=>{ran++;return 'ran';});
  assert.equal(await tool({}),'ran');
  const mutation=protectTool({verifier:{verify:async()=>custom,checkCurrent:()=>true},toolName:'read',resolve:subject,
    postAuthorize:(_s,e)=>{assert.equal('extra' in e,false);custom.licence.revision++;return true;}},(_extra:unknown)=>{ran++;return 'ran';});
  assert.deepEqual(await mutation({}),{content:[{type:'text',text:'licence_check_unavailable'}],isError:true});
  assert.equal(ran,1);
});

test('new resolver binding fields turn on enhanced checking even with legacy client argument',async()=>{
  let binding='initial',ran=0;
  const tool=protectTool({client,toolName:'read',resolve:()=>({...subject(),binding}),
    authorize:()=>{binding='changed';return true;}},(_extra:unknown)=>{ran++;return 'ran';});
  assert.deepEqual(await tool({}),{content:[{type:'text',text:'not_authorized'}],isError:true});
  let calls=0;
  const compatibility={verifyLicence:async (request:Parameters<typeof client.verifyLicence>[0])=>{calls++;assert.deepEqual(Object.keys(request).sort(),['expect','licenceKey']);return client.verifyLicence(request);}};
  const legacy=protectTool({client:compatibility,toolName:'read',resolve:()=>({licenceKey:KEY(36),expect:subject().expect})},(_extra:unknown)=>'ran');
  assert.equal(await legacy({}),'ran');
  const enhanced=protectTool({client:compatibility,toolName:'read',resolve:subject},(_extra:unknown)=>{ran++;return 'ran';});
  assert.deepEqual(await enhanced({}),{content:[{type:'text',text:'licence_check_unavailable'}],isError:true});
  assert.deepEqual({ran,calls},{ran:0,calls:1});
});

test('malformed runtime binding metadata cannot be mutated across snapshots and skips Verify',async()=>{
  let calls=0,ran=0;
  const binding={version:'first'};
  const tool=protectTool({verifier:{verify:async(request)=>{calls++;return client.verifyLicence(request);},checkCurrent:()=>true},
    toolName:'read',resolve:()=>({...subject(),binding:binding as never}),
    postAuthorize:()=>{binding.version='second';return true;}},
    (_extra:unknown)=>{ran++;return 'ran';});
  assert.deepEqual(await tool({}),{content:[{type:'text',text:'licence_check_unavailable'}],isError:true});
  assert.deepEqual({calls,ran,binding},{calls:0,ran:0,binding:{version:'first'}});
});
