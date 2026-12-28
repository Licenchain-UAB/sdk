import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createLicenChainClient, evaluateVerifyResponse, LicenChainConfigError } from '../src/index.ts';
import { loadVectors, stubFetch } from './vectors.ts';

const vectors = loadVectors('verify.json');
const BASE = 'https://sandbox.licenchain.example';
const KEY = 'synthetic-seller-api-key-0123456789';

for (const vector of vectors.cases) {
  test(`verify vector: ${vector.name}`, async () => {
    const input = { ...vectors.defaults.input, ...vector.input };
    const stub = stubFetch(vector.response, { transport: vector.transport, okBody: vectors.defaults.okBody });
    let unauthorized = 0;
    const client = createLicenChainClient({
      baseUrl: BASE,
      apiKey: vector.transport === 'credential_error' ? () => { throw new Error('secret store down'); } : KEY,
      fetch: stub.fetch,
      timeoutMs: vector.transport === 'timeout' ? 20 : 5000,
      onUnauthorized: () => { unauthorized += 1; },
      now: () => new Date(vectors.defaults.now),
    });
    const result = await client.verifyLicence(input);
    const expected = vector.expected;
    assert.equal(result.outcome, expected.outcome);
    assert.equal(result.reason, expected.reason);
    if ('field' in expected) assert.equal((result as { field?: string }).field, expected.field);
    if ('retryAfterSeconds' in expected) assert.equal((result as { retryAfterSeconds?: number }).retryAfterSeconds, expected.retryAfterSeconds);
    if ('httpStatus' in expected) assert.equal((result as { httpStatus?: number }).httpStatus, expected.httpStatus);
    if (expected.onUnauthorizedCalled) assert.equal(unauthorized, 1);
    if (expected.requestSent === false) {
      assert.equal(stub.calls.length, 0, 'no request may be sent');
      return;
    }
    if (vector.transport === 'credential_error') return;
    assert.equal(stub.calls.length, 1, 'exactly one request, never retried implicitly');
    const call = stub.calls[0]!;
    assert.equal(call.url, `${BASE}/api/integrations/v1/licenses/verify`);
    assert.equal(call.method, 'POST');
    assert.equal(call.redirect, 'manual');
    assert.equal(call.headers.Authorization, `Bearer ${KEY}`);
    const sent = JSON.parse(call.body!);
    assert.deepEqual(Object.keys(sent), ['licenceKey']);
    if (expected.sentLicenceKey) assert.equal(sent.licenceKey, expected.sentLicenceKey);
    assert.ok(!JSON.stringify(result).includes(KEY), 'the API key never appears in a result');
  });
}

test('allowed result carries the verified licence evidence', async () => {
  const stub = stubFetch({ status: 200 }, { okBody: vectors.defaults.okBody });
  const client = createLicenChainClient({ baseUrl: BASE, apiKey: KEY, fetch: stub.fetch, now: () => new Date(vectors.defaults.now) });
  const result = await client.verifyLicence(vectors.defaults.input);
  assert.equal(result.outcome, 'allowed');
  if (result.outcome !== 'allowed') return;
  assert.equal(result.licence.revision, 3);
  assert.equal(result.licence.validUntil?.toISOString(), '2028-01-01T00:00:00.000Z');
  assert.equal(result.licence.buyerOrganizationId, 'org_65f1a2b3c4d5e6f708192a3b');
});

test('trusted expectations are required', async () => {
  const client = createLicenChainClient({ baseUrl: BASE, apiKey: KEY, fetch: stubFetch({}).fetch });
  const key = vectors.defaults.input.licenceKey;
  await assert.rejects(client.verifyLicence({ licenceKey: key, expect: undefined as never }), LicenChainConfigError);
  await assert.rejects(client.verifyLicence({ licenceKey: key, expect: { marketplaceId: 'mp' } }), LicenChainConfigError);
});

test('the exported evaluator enforces trusted expectations, a canonical key and a valid clock', () => {
  const { okBody, input, now } = vectors.defaults;
  const key = input.licenceKey;
  assert.throws(() => evaluateVerifyResponse(okBody, key, {} as never, new Date(now)), LicenChainConfigError);
  assert.throws(() => evaluateVerifyResponse(okBody, key, { marketplaceId: okBody.marketplaceId }, new Date(now)), LicenChainConfigError);
  assert.throws(() => evaluateVerifyResponse(okBody, key.toUpperCase(), input.expect, new Date(now)), LicenChainConfigError);
  assert.deepEqual(evaluateVerifyResponse(okBody, key, input.expect, new Date(Number.NaN)), { outcome: 'unavailable', reason: 'clock_invalid' });
  assert.equal(evaluateVerifyResponse(okBody, key, input.expect, new Date(now)).outcome, 'allowed');
});
