import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createLicenChainClient, LicenChainConfigError } from '../src/index.ts';
import { loadVectors, stubFetch } from './vectors.ts';

const vectors = loadVectors('licensing-request-status.json');
const BASE = 'https://sandbox.licenchain.example';
const KEY = 'synthetic-seller-api-key-0123456789';

for (const vector of vectors.cases) {
  test(`status vector: ${vector.name}`, async () => {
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
    const result = await client.getLicensingRequestStatus(input.requestId, { expectedExternalOrderId: input.expectedExternalOrderId ?? undefined });
    const expected = vector.expected;
    assert.equal(result.outcome, expected.outcome);
    const r = result as Record<string, any>;
    for (const field of ['reason', 'httpStatus', 'retryAfterSeconds']) {
      if (field in expected) assert.equal(r[field], expected[field], field);
    }
    if (expected.status) assert.equal(r.request.status, expected.status);
    if (result.outcome === 'found') assert.equal(r.request.licence?.licenceKey, expected.licenceKey);
    if (expected.onUnauthorizedCalled) assert.equal(unauthorized, 1);
    if (expected.requestSent === false || vector.transport === 'credential_error') {
      assert.equal(stub.calls.length, 0);
      return;
    }
    assert.equal(stub.calls.length, 1);
    assert.equal(stub.calls[0]!.url, `${BASE}/api/integrations/v1/licensing-requests/${input.requestId}`);
    assert.equal(stub.calls[0]!.method, 'GET');
    assert.equal(stub.calls[0]!.body, undefined);
  });
}

test('request ids are validated before any request, so paths cannot be injected', async () => {
  const stub = stubFetch({ status: 200 }, { okBody: vectors.defaults.okBody });
  const client = createLicenChainClient({ baseUrl: BASE, apiKey: KEY, fetch: stub.fetch });
  for (const id of ['', 'lreq_', 'lreq_a/../../verify', 'lreq_a?x=1', 'req_abc', undefined]) {
    await assert.rejects(client.getLicensingRequestStatus(id as never), LicenChainConfigError);
  }
  for (const expectedExternalOrderId of ['', null, 'has spaces']) {
    await assert.rejects(client.getLicensingRequestStatus('lreq_7Hc2mPq9', { expectedExternalOrderId } as never), LicenChainConfigError);
  }
  assert.equal(stub.calls.length, 0);
});
