import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createCachedVerifier, createLicenChainClient, InMemoryRevisionStore,
  FixedWindowRateLimiter, STRICT_VERIFICATION_POLICY } from '../src/index.ts';
import { loadVectors } from './vectors.ts';

const v = loadVectors('verify-policy-1043.json');
const now = () => new Date(v.defaults.now);
const input = { ...v.defaults.input, tenant: 'seller-a' };
const secret = 'synthetic-example-reference-key-32bytes';
const base = { baseUrl: 'https://sandbox.licenchain.example', apiKey: 'synthetic-seller-api-key-0123456789', now };

test('cache: guarded revocation propagates across instances; wrong evidence cannot poison; tenant and credential isolated', async () => {
  const store = new InMemoryRevisionStore();
  let calls = 0, patch = {};
  const fetch = (async (_url, _init) => {
    calls++;
    return Response.json({ ...v.defaults.okBody, ...patch });
  }) as typeof globalThis.fetch;
  const opts = { ...base, fetch, revisionProtection: { environment: 'sandbox', referenceSecret: secret, store } };
  const client = createLicenChainClient(opts), direct = createLicenChainClient(opts);
  const cache = createCachedVerifier(client, { environment: 'sandbox', referenceSecret: secret, now });
  assert.equal((await cache.verifyLicence(input)).outcome, 'allowed');
  assert.equal((await cache.verifyLicence(input)).fromCache, true);
  assert.equal(calls, 1);
  patch = { status: 'revoked', valid: false, revision: 99, marketplaceId: 'other' };
  assert.equal((await direct.verify(input)).outcome, 'denied');
  assert.equal((await cache.verifyLicence(input)).outcome, 'allowed');
  patch = { status: 'revoked', valid: false, revision: 4 };
  assert.equal((await direct.verify(input)).reason, 'revoked');
  assert.equal((await cache.verifyLicence(input)).reason, 'revision_rejected');
  patch = { revision: 4 };
  assert.equal((await cache.verifyLicence({ ...input, credentialVersion: 'new' })).reason, 'revision_rejected');
  patch = { revision: 5 };
  cache.invalidate();
  assert.equal((await cache.verifyLicence({ ...input, credentialVersion: 'new' })).outcome, 'allowed');
  assert.equal((await cache.verifyLicence({ ...input, tenant:'b', credentialVersion: 'new' })).fromCache, false);
  assert.equal((await cache.verifyLicence({ ...input, credentialVersion: 'another' })).fromCache, false);
  assert.equal((await cache.verifyLicence({ ...input, credentialVersion: 'another', policy: STRICT_VERIFICATION_POLICY })).fromCache, false);
});

test('outbound limiter counts failed network attempt, does not count cache hit or unavailable credentials', async () => {
  let ms = 0, calls = 0, fail = true;
  const limiter = new FixedWindowRateLimiter(2, 60, () => ms);
  const fetch = (async () => { calls++; if (fail) throw new Error('network'); return Response.json(v.defaults.okBody); }) as typeof globalThis.fetch;
  const client = createLicenChainClient({ ...base, fetch, rateLimiter: limiter });
  const cache = createCachedVerifier(client, { environment: 'sandbox', now });
  assert.equal((await cache.verifyLicence(input)).outcome, 'unavailable');
  fail = false;
  assert.equal((await cache.verifyLicence(input)).outcome, 'allowed');
  assert.equal((await cache.verifyLicence(input)).fromCache, true);
  assert.equal((await client.verify(input)).reason, 'rate_limited');
  assert.equal(calls, 2);
  ms = 60_000;
  assert.equal((await client.verify(input)).outcome, 'allowed');
  const broken = createLicenChainClient({ ...base, apiKey: () => {throw Error('credential');}, fetch, rateLimiter: limiter });
  assert.equal((await broken.verify(input)).reason, 'credential_unavailable');
  assert.equal((await client.verify(input)).outcome, 'allowed');
  assert.equal(calls, 4);
});

test('invalidate mid-flight fails closed; no stale approval even on same response', async () => {
  let reached!: () => void, release!: () => void;
  const start = new Promise<void>((r) => { reached = r; }), gate = new Promise<void>((r) => {release = r;});
  const fetch = (async () => { reached(); await gate; return Response.json(v.defaults.okBody); }) as typeof globalThis.fetch;
  const cache = createCachedVerifier(createLicenChainClient({ ...base, fetch }), { environment: 'sandbox', now });
  const pending = cache.verify(input);
  await start;
  cache.invalidate();
  release();
  assert.equal((await pending).reason, 'invalidated');
});

