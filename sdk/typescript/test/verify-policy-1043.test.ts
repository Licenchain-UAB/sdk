import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createLicenChainClient, licenceReference, InMemoryRevisionStore, SQLiteRevisionStore,
  FixedWindowRateLimiter, LicenChainConfigError, STRICT_VERIFICATION_POLICY } from '../src/index.ts';
import { loadVectors, stubFetch } from './vectors.ts';

const v = loadVectors('verify-policy-1043.json');
const now = () => new Date(v.defaults.now);
const input = { ...v.defaults.input, tenant: 'seller-a' };
const secret = 'synthetic-example-reference-key-32bytes';
const base = { baseUrl: 'https://sandbox.licenchain.example', apiKey: 'synthetic-seller-api-key-0123456789', now };

for (const vector of v.cases) test(`shared policy: ${vector.name}`, async () => {
  const { fetch, calls } = stubFetch(vector.response, { okBody: v.defaults.okBody });
  const client = createLicenChainClient({ ...base, fetch });
  const result = await client.verify({ ...v.defaults.input, ...vector.input, policy: vector.policy });
  assert.equal(result.outcome, vector.expected.outcome);
  assert.equal(calls.length, 1);
  assert.deepEqual(JSON.parse(calls[0]!.body!), { licenceKey: input.licenceKey });
});
for (const c of v.referenceCases) test(`shared keyed reference: ${c.environment}/${c.tenant}`, async () => {
  assert.equal(await licenceReference(c.secretUtf8, c.environment, c.tenant, c.licenceKey), c.expected);
});
test('policy cannot weaken configured or mandatory caps, requires supplied identities when configured', async () => {
  assert.throws(() => createLicenChainClient({ ...base, verificationPolicy: { maxResponseAgeSeconds: 121 } }), LicenChainConfigError);
  const { fetch } = stubFetch({ bodyPatch: { validFrom: null } }, { okBody: v.defaults.okBody });
  const client = createLicenChainClient({ ...base, fetch, verificationPolicy: STRICT_VERIFICATION_POLICY });
  assert.equal((await client.verify({ ...input, policy: { requireValidityDates: false } })).outcome, 'denied');
  const required = stubFetch({}, { okBody: v.defaults.okBody });
  let attempts = 0;
  const complete = createLicenChainClient({ ...base, fetch: required.fetch, rateLimiter: {reserve:()=>{attempts++;return true;}} });
  assert.deepEqual(await complete.verify({ ...input, policy: { requireExpectedIdentityFields: true } }),
    {outcome:'denied',reason:'evidence_missing',field:'assetId'});
  assert.equal(required.calls.length,0);
  assert.equal(attempts,0);
  await assert.rejects(licenceReference('too-short', 'sandbox', 'a', input.licenceKey), LicenChainConfigError);
  await assert.rejects(licenceReference(secret, 'sandbox', 'a', 'invalid'), LicenChainConfigError);
  await assert.rejects(licenceReference(secret, 'sandbox', '\ud800', input.licenceKey), LicenChainConfigError);
});

test('shared revision sequence; trusted minimum persisted even on rollback', async () => {
  const reference = await licenceReference(secret, 'sandbox', input.tenant, input.licenceKey);
  const store = new InMemoryRevisionStore();
  for (const c of v.revisionCases) assert.equal(store.observe(reference, c.revision, c.withdrawn, c.minimumRevision), c.accepted, c.name);
  assert.equal(store.check(reference, 11), false);
  assert.equal(store.observe(reference, 12, false, 20), false);
  assert.equal(store.check(reference, 12), false);
  assert.equal(store.observe(reference, 20, false), true);
  assert.throws(() => store.observe(input.licenceKey, 20, false), LicenChainConfigError);
});

test('SQLite real durable restart (Node SQLite), rollback and isolation', async (t) => {
  // Node 20 has no built-in sqlite; Node 22/24 CI tests actual persistence, not a mocked store.
  let sqlite;
  try { const path = 'node:sqlite'; sqlite = await import(path); } catch { t.skip('Node runtime does not provide node:sqlite'); return; }
  const temp = mkdtempSync(join(tmpdir(), 'lc-revisions-'));
  const path = join(temp, 'state.sqlite');
  const a = await licenceReference(secret, 'sandbox', 'a', input.licenceKey);
  const b = await licenceReference(secret, 'sandbox', 'b', input.licenceKey);
  try {
    let db = new sqlite.DatabaseSync(path), store = new SQLiteRevisionStore(db);
    assert.equal(store.observe(a, 10, false), true);
    assert.equal(store.observe(a, 11, true), false);
    db.close();
    db = new sqlite.DatabaseSync(path);
    store = new SQLiteRevisionStore(db);
    assert.equal(store.check(a, 10), false);
    assert.equal(store.observe(a, 11, false), false);
    assert.equal(store.observe(b, 10, false), true);
    assert.equal(store.observe(a, 12, false), true);
    assert.equal(db.prepare('SELECT scope FROM lc_verify_revisions').all().some((row: {scope:string}) => row.scope.includes(input.licenceKey)), false);
    db.close();
  } finally { rmSync(temp, { recursive: true, force: true }); }
});


test('outbound fixed-window limiter rejects backward clock steps and revision store rejects non-string references', () => {
  let clock=0; const limiter=new FixedWindowRateLimiter(10,60,()=>clock);
  assert.equal(limiter.reserve(),true);clock=4;assert.equal(limiter.reserve(),true);
  clock=3;assert.equal(limiter.reserve(),false);
  assert.throws(()=>new InMemoryRevisionStore().check({toString:()=> 'a'.repeat(64)} as never,1),LicenChainConfigError);
});

test('late valid Verify response from a custom transport ignoring its AbortSignal does not authorize', async () => {
  let complete!: (response:Response)=>void, reserved=0;
  const late=new Promise<Response>(resolve=>{complete=resolve;});
  const c=createLicenChainClient({...base,timeoutMs:20,fetch:(()=>late) as typeof fetch,rateLimiter:{reserve:()=>{reserved++;return true;}}});
  const result=await c.verify(input);
  assert.deepEqual(result,{outcome:'unavailable',reason:'timeout'});
  assert.equal(reserved,1);
  complete(Response.json(v.defaults.okBody));
});

test('direct checkCurrent rejects changed or copied evidence, mismatched key, tenant and credential epoch', async () => {
  const c=createLicenChainClient({...base,fetch:stubFetch({}, {okBody:v.defaults.okBody}).fetch});
  const request={...input,credentialVersion:'v1'};
  const result=await c.verify(request);
  assert.equal(result.outcome,'allowed');
  assert.equal(await c.checkCurrent!(result,request),true);
  assert.equal(await c.checkCurrent!(structuredClone(result),request),false);
  assert.equal(await c.checkCurrent!(result,{...request,tenant:'other'}),false);
  assert.equal(await c.checkCurrent!(result,{...request,credentialVersion:'v2'}),false);
  if(result.outcome!=='allowed') return;
  const licence=result.licence;
  licence.marketplaceId='wrong';
  assert.equal(await c.checkCurrent!(result,request),false);
  licence.marketplaceId=v.defaults.okBody.marketplaceId;
  licence.revision=999;
  assert.equal(await c.checkCurrent!(result,request),false);
  licence.revision=v.defaults.okBody.revision;
  Object.assign(licence,{secret:'synthetic-secret'});
  assert.equal(await c.checkCurrent!(result,request),false);
  Reflect.deleteProperty(licence,'secret');
  const rewritten=request.licenceKey.replace(/:36$/,':37');
  licence.licenceKey=rewritten;
  assert.equal(await c.checkCurrent!(result,{...request,licenceKey:rewritten}),false);
});
