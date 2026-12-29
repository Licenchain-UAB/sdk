import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createCachedVerifier, createLicenChainClient, InMemoryRevisionStore,
  STRICT_VERIFICATION_POLICY } from '../src/index.ts';
import { loadVectors } from './vectors.ts';

const v = loadVectors('verify-policy-1043.json');
const now = () => new Date(v.defaults.now);
const input = { ...v.defaults.input, tenant: 'seller-a' };
const secret = 'synthetic-example-reference-key-32bytes';
const base = { baseUrl: 'https://sandbox.licenchain.example', apiKey: 'synthetic-seller-api-key-0123456789', now };

test('untrusted malformed structural verifier response cannot poison durable state', async () => {
  const store = new InMemoryRevisionStore();
  const good = createLicenChainClient({...base,fetch: (async()=>Response.json(v.defaults.okBody)) as typeof fetch});
  let bad = true;
  const verifier = {verify: async (req: Parameters<typeof good.verify>[0]) => {
    const result = await good.verify(req);
    if (bad && result.outcome === 'allowed') return {...result,licence:{...result.licence,revision:99,marketplaceId:'foreign'}};
    return result;
  }};
  const cache = createCachedVerifier(verifier,{environment:'sandbox',now,revisionProtection:{environment:'sandbox',referenceSecret:secret,store}});
  assert.equal((await cache.verify(input)).outcome,'unavailable');
  bad=false;
  assert.equal((await cache.verify(input)).outcome,'allowed');
});

test('legacy cache invalidates warm approvals and in-flight reads after a scoped trustworthy withdrawal', async () => {
  let patch = {}, calls=0;
  const fetch = (async()=>{calls++;return Response.json({...v.defaults.okBody,...patch});}) as typeof globalThis.fetch;
  const cache = createCachedVerifier(createLicenChainClient({...base,fetch}),{environment:'sandbox',now});
  assert.equal((await cache.verifyLicence(input)).outcome,'allowed');
  patch={status:'revoked',valid:false,revision:4};
  assert.equal((await cache.verifyLicence({...input,expect:{...input.expect,assetId:v.defaults.okBody.assetId}})).reason,'revoked');
  assert.equal((await cache.verifyLicence(input)).reason,'revoked');
  assert.equal(calls,3);
});

test('cached receipt fails after expiry or version rotation during async post-IAM step', async () => {
  let clock=now().getTime();
  const dynamicNow=()=>new Date(clock);
  const client=createLicenChainClient({...base,now:dynamicNow,fetch:(async()=>Response.json(v.defaults.okBody)) as typeof fetch});
  const cache=createCachedVerifier(client,{environment:'sandbox',now:dynamicNow,positiveTtlSeconds:3});
  const request={...input,credentialVersion:'1'};
  assert.equal((await cache.verifyLicence(request)).outcome,'allowed');
  const warm=await cache.verify(request);
  assert.equal(await cache.checkCurrent!(warm,request),true);
  clock+=4000;
  assert.equal(await cache.checkCurrent!(warm,request),false);
  clock-=4000;
  const earlier=await cache.verify(request);
  await cache.verify({...request,credentialVersion:'2'});
  assert.equal(await cache.checkCurrent!(earlier,request),false);
});

test('strict negative cache freshness bound uses authoritative checkedAt', async () => {
  let clock=now().getTime(),calls=0;
  const dynamicNow=()=>new Date(clock);
  const c=createLicenChainClient({...base,now:dynamicNow,fetch:(async()=>{calls++;return Response.json({...v.defaults.okBody,status:'revoked',valid:false,checkedAt:dynamicNow().toISOString()});}) as typeof fetch});
  const cache=createCachedVerifier(c,{environment:'sandbox',now:dynamicNow,negativeTtlSeconds:5});
  const request={...input,policy:{maxResponseAgeSeconds:2}};
  assert.equal((await cache.verifyLicence(request)).reason,'revoked');
  clock+=1000;
  assert.equal((await cache.verifyLicence(request)).fromCache,true);
  clock+=1500;
  assert.equal((await cache.verifyLicence(request)).fromCache,false);
  assert.equal(calls,2);
});

test('fresh timed denial advances the durable revision but does not stick at same revision', async () => {
  const store=new InMemoryRevisionStore(); let patch={};
  const fetch=(async()=>Response.json({...v.defaults.okBody,...patch})) as typeof globalThis.fetch;
  const c=createLicenChainClient({...base,fetch,revisionProtection:{environment:'sandbox',referenceSecret:secret,store}});
  const cache=createCachedVerifier(c,{environment:'sandbox',now});
  assert.equal((await cache.verify(input)).outcome,'allowed');
  patch={revision:4,status:'not_yet_valid',valid:false,validFrom:'2027-03-02T00:00:00Z'};
  assert.equal((await c.verify(input)).reason,'not_yet_valid');
  assert.equal((await cache.verify(input)).reason,'revision_rejected');
  patch={revision:4};
  assert.equal((await c.verify(input)).outcome,'allowed');
  patch={revision:99,status:'revoked',valid:false,validFrom:'2028-01-02T00:00:00Z',validUntil:'2028-01-01T00:00:00Z'};
  assert.equal((await c.verify(input)).outcome,'denied');
  patch={revision:4};
  assert.equal((await c.verify(input)).outcome,'allowed');
});

test('legacy verifyLicence-only custom verifier cannot claim strict policy or non-default minimum', async () => {
  const good=createLicenChainClient({...base,fetch:(async()=>Response.json(v.defaults.okBody)) as typeof fetch});
  let calls=0;
  const cache=createCachedVerifier({verifyLicence:async request=>{calls++;return good.verify(request);}}, {environment:'sandbox',now});
  assert.equal((await cache.verify({...input,policy:STRICT_VERIFICATION_POLICY})).outcome,'unavailable');
  assert.equal((await cache.verify({...input,minimumRevision:2})).outcome,'unavailable');
  assert.equal(calls,0);
  assert.equal((await cache.verify(input)).outcome,'allowed');
  assert.equal(calls,1);
});

test('malformed custom outcomes do not materialize approvals, including unknown outcome and null', async () => {
  const good=createLicenChainClient({...base,fetch:(async()=>Response.json(v.defaults.okBody)) as typeof fetch});
  let outcome:unknown=null;
  const cache=createCachedVerifier({verify:async()=>outcome as never},{environment:'sandbox',now});
  const valid=await good.verify(input);
  assert.equal(valid.outcome,'allowed');
  if(valid.outcome==='allowed') {
    outcome={...valid,outcome:'possibly-approved',licence:{...valid.licence,licenceKey:'wrong',marketplaceId:'wrong'}};
    assert.equal((await cache.verifyLicence(input)).outcome,'unavailable');
  }
  outcome=null;
  assert.deepEqual(await cache.verifyLicence(input),{outcome:'unavailable',reason:'malformed_response',fromCache:false});
  outcome=valid;
  assert.equal((await cache.verifyLicence(input)).outcome,'allowed'); // bad response was never cached
});

test('cached checkCurrent rejects changed or copied receipts including unknown fields and fromCache flag', async () => {
  const good=createLicenChainClient({...base,fetch:(async()=>Response.json(v.defaults.okBody)) as typeof fetch});
  const cache=createCachedVerifier(good,{environment:'sandbox',now});
  const first=await cache.verify(input), warm=await cache.verifyLicence(input);
  assert.equal(await cache.checkCurrent!(first,input),true);
  assert.equal(await cache.checkCurrent!(warm,input),true);
  assert.equal(await cache.checkCurrent!(structuredClone(first),input),false);
  assert.equal(await cache.checkCurrent!(first,{...input,tenant:'other'}),false);
  if (first.outcome!=='allowed'||warm.outcome!=='allowed') return;
  first.licence.revision=999;
  assert.equal(await cache.checkCurrent!(first,input),false);
  warm.licence.marketplaceId='wrong';
  assert.equal(await cache.checkCurrent!(warm,input),false);
  warm.licence.marketplaceId=v.defaults.okBody.marketplaceId;
  warm.fromCache=false;
  assert.equal(await cache.checkCurrent!(warm,input),false);
  warm.fromCache=true;
  Object.assign(warm.licence,{extra:'secret'});
  assert.equal(await cache.checkCurrent!(warm,input),false);
  const later=await cache.verify(input);
  assert.equal(await cache.checkCurrent!(later,input),true);
});

test('mutating a genuine observed result cannot poison high-water revision or change authenticated key',async()=>{
  const store=new InMemoryRevisionStore();
  const good=createLicenChainClient({...base,fetch:(async()=>Response.json(v.defaults.okBody)) as typeof fetch});
  let poison=true;
  const custom={verify:async(request:Parameters<typeof good.verify>[0])=>{
    const result=await good.verify(request);
    if(poison&&result.outcome==='allowed')result.licence.revision=99999;
    return result;
  }};
  const cache=createCachedVerifier(custom,{environment:'sandbox',now,revisionProtection:{environment:'sandbox',referenceSecret:secret,store}});
  assert.equal((await cache.verify(input)).outcome,'unavailable');
  poison=false;
  assert.equal((await cache.verify(input)).outcome,'allowed');
  // A true result issued for licence 36, then rewritten in place to look like licence 37, must not establish revision state for 37.
  const forged=createCachedVerifier({verify:async request=>{
    const result=await good.verify(input);
    if(result.outcome==='allowed')result.licence.licenceKey=request.licenceKey;
    return result;
  }},{environment:'sandbox',now,revisionProtection:{environment:'sandbox',referenceSecret:secret,store}});
  assert.equal((await forged.verify({...input,licenceKey:input.licenceKey.replace(/:36$/,':37')})).outcome,'unavailable');
});

test('throwing custom result getters fail normalized without exposing details or caching a refusal',async()=>{
  const good=createLicenChainClient({...base,fetch:(async()=>Response.json(v.defaults.okBody)) as typeof fetch});
  let calls=0,broken=true;
  const cache=createCachedVerifier({verify:async request=>{
    calls++;
    if(broken)return Object.defineProperty({},'outcome',{get(){throw Error('synthetic-secret');}}) as never;
    return good.verify(request);
  }},{environment:'sandbox',now});
  assert.deepEqual(await cache.verifyLicence(input),{outcome:'unavailable',reason:'malformed_response',fromCache:false});
  assert.equal(calls,1);
  broken=false;
  assert.equal((await cache.verifyLicence(input)).outcome,'allowed');
  assert.equal(calls,2);
});

test('throwing cache clock before or during verifier fails closed without implicit retries',async()=>{
  const good=createLicenChainClient({...base,fetch:(async()=>Response.json(v.defaults.okBody)) as typeof fetch});
  let broken=true,breakOnCall=true,calls=0;
  const cache=createCachedVerifier({verify:async request=>{calls++;const result=await good.verify(request);if(breakOnCall)broken=true;return result;}},
    {environment:'sandbox',now:()=>{if(broken)throw Error('synthetic-secret');return now();}});
  assert.deepEqual(await cache.verifyLicence(input),{outcome:'unavailable',reason:'clock_invalid',fromCache:false});
  assert.equal(calls,0);
  broken=false;
  assert.deepEqual(await cache.verifyLicence(input),{outcome:'unavailable',reason:'clock_invalid',fromCache:false});
  assert.equal(calls,1);
  broken=false;breakOnCall=false;
  assert.equal((await cache.verifyLicence(input)).outcome,'allowed');
  assert.equal(calls,2);
});
