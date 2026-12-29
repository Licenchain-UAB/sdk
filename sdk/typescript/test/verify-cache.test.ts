import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createCachedVerifier, createLicenChainClient, LicenChainConfigError } from '../src/index.ts';
import { loadVectors, stubFetch } from './vectors.ts';

const vectors = loadVectors('verify-cache.json');
const KEY = 'synthetic-seller-api-key-0123456789';

for (const scenario of vectors.scenarios) {
  test(`cache scenario: ${scenario.name}`, async () => {
    let clock = new Date(vectors.defaults.now).getTime();
    let pending: { response: unknown } | undefined;
    let calls = 0;
    const fetchImpl = (async (input: string, init: RequestInit) => {
      calls += 1;
      assert.ok(pending, 'LicenChain must not be called for a cached step');
      return stubFetch(pending.response as never, { okBody: vectors.defaults.okBody }).fetch(input, init);
    }) as unknown as typeof fetch;
    const now = () => new Date(clock);
    const client = createLicenChainClient({ baseUrl: 'https://sandbox.licenchain.example', apiKey: KEY, fetch: fetchImpl, now });
    const cache = createCachedVerifier(client, { ...vectors.defaults.options, now });
    for (const step of scenario.steps) {
      clock = new Date(vectors.defaults.now).getTime() + step.at * 1000;
      pending = step.response ? { response: step.response } : undefined;
      const before = calls;
      const result = await cache.verifyLicence(step.call);
      assert.deepEqual({ outcome: result.outcome, reason: result.reason, fromCache: result.fromCache }, step.expected, `step at +${step.at}s`);
      assert.equal(calls - before, step.response ? 1 : 0);
    }
  });
}

test('cache configuration fails closed', () => {
  const client = createLicenChainClient({ baseUrl: 'https://sandbox.licenchain.example', apiKey: KEY });
  for (const bad of [{ environment: '' }, { environment: 'sandbox', positiveTtlSeconds: 61 }, { environment: 'sandbox', negativeTtlSeconds: 11 },
    { environment: 'sandbox', maxEntries: 0 }, { environment: 'sandbox', maxEntries: 1.5 }]) {
    assert.throws(() => createCachedVerifier(client, bad as never), LicenChainConfigError);
  }
  const cache = createCachedVerifier(client, { environment: 'sandbox' });
  return assert.rejects(cache.verifyLicence({ tenant: '', licenceKey: 'x', expect: { marketplaceId: 'm', productRef: 'p' } }), LicenChainConfigError);
});

test('clear() discards a check that was already in flight (revocation race)', async () => {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  let calls = 0;
  let reached!: () => void;
  const started = new Promise<void>((r) => { reached = r; });
  const fetchImpl = (async (input: string, init: RequestInit) => {
    calls += 1;
    if (calls === 1) { reached(); await gate; }
    return stubFetch({ status: 200 }, { okBody: vectors.defaults.okBody }).fetch(input, init);
  }) as unknown as typeof fetch;
  const now = () => new Date(vectors.defaults.now);
  const client = createLicenChainClient({ baseUrl: 'https://sandbox.licenchain.example', apiKey: KEY, fetch: fetchImpl, now });
  const cache = createCachedVerifier(client, { environment: 'sandbox', now });
  const call = { tenant: 'tenant-a', licenceKey: vectors.defaults.okBody.licenceKey, expect: { marketplaceId: vectors.defaults.okBody.marketplaceId, productRef: 'example-workspace-pro' } };
  const inFlight = cache.verifyLicence(call);
  await started;
  cache.clear(); // e.g. a revocation webhook arrived
  release();
  assert.equal((await inFlight).fromCache, false);
  assert.equal((await cache.verifyLicence(call)).fromCache, false, 'the in-flight result was not cached');
  assert.equal(calls, 2);
});
