import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createLicenChainClient, idempotencyKeyForOrder, LicenChainConfigError, newIdempotencyKey } from '../src/index.ts';
import { loadVectors, patched, stubFetch } from './vectors.ts';

const vectors = loadVectors('licensing-request-create.json');
const BASE = 'https://sandbox.licenchain.example';
const KEY = 'synthetic-seller-api-key-0123456789';

function client(fetchImpl: typeof fetch, transport?: string, onUnauthorized?: () => void) {
  return createLicenChainClient({
    baseUrl: BASE,
    apiKey: transport === 'credential_error' ? () => { throw new Error('secret store down'); } : KEY,
    fetch: fetchImpl,
    timeoutMs: transport === 'timeout' ? 20 : 5000,
    onUnauthorized,
    now: () => new Date(vectors.defaults.now),
  });
}

for (const vector of vectors.cases) {
  test(`create vector: ${vector.name}`, async () => {
    const input = patched(vectors.defaults.input, vector.inputPatch, vector.inputRemove);
    const stub = stubFetch(vector.response, { transport: vector.transport, okBody: vectors.defaults.createdBody });
    let unauthorized = 0;
    const result = await client(stub.fetch, vector.transport, () => { unauthorized += 1; })
      .createLicensingRequest(input as never, { idempotencyKey: vectors.defaults.idempotencyKey });
    const expected = vector.expected;
    assert.equal(result.outcome, expected.outcome);
    const r = result as Record<string, any>;
    for (const field of ['reason', 'code', 'httpStatus', 'retryAfterSeconds', 'existingRequestId']) {
      if (field in expected) assert.equal(r[field], expected[field], field);
    }
    if (expected.requestId) assert.equal(r.request.requestId, expected.requestId);
    if (expected.errorFields) assert.deepEqual(r.errors.map((e: { field: string }) => e.field), expected.errorFields);
    if (expected.errorCodes) assert.deepEqual(r.errors.map((e: { code: string }) => e.code), expected.errorCodes);
    if (expected.onUnauthorizedCalled) assert.equal(unauthorized, 1);
    if (expected.requestSent === false) {
      assert.equal(stub.calls.length, 0, 'nothing may be sent');
      return;
    }
    if (vector.transport === 'credential_error') return;
    assert.equal(stub.calls.length, 1, 'exactly one attempt; retries are the caller\'s decision');
    const call = stub.calls[0]!;
    assert.equal(call.url, `${BASE}/api/integrations/v1/licensing-requests`);
    assert.equal(call.method, 'POST');
    assert.equal(call.headers['Idempotency-Key'], vectors.defaults.idempotencyKey);
    assert.equal(call.headers.Authorization, `Bearer ${KEY}`);
    const sent = JSON.parse(call.body!);
    assert.deepEqual(Object.keys(sent), Object.keys(input).filter((k) => k !== 'licenceCount' || expected.sentLicenceCount));
    assert.equal(sent.licenceCount, expected.sentLicenceCount);
    assert.deepEqual(sent.return, input.return, 'preserve exact optional URL/state or omit it');
    assert.ok(!JSON.stringify(result).includes(KEY));
  });
}

test('idempotency keys are required and well formed', async () => {
  const stub = stubFetch({ status: 201 }, { okBody: vectors.defaults.createdBody });
  for (const idempotencyKey of [undefined, 'short', 'has spaces in it!!', 'x'.repeat(129)]) {
    await assert.rejects(client(stub.fetch).createLicensingRequest(vectors.defaults.input, { idempotencyKey } as never), LicenChainConfigError);
  }
  assert.equal(stub.calls.length, 0);
  const random = newIdempotencyKey();
  assert.match(random, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(random, newIdempotencyKey());
  const derived = await idempotencyKeyForOrder('order-2027-0001');
  assert.match(derived, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(derived, vectors.defaults.derivedIdempotencyKey);
  assert.equal(derived, await idempotencyKeyForOrder('order-2027-0001'));
  assert.notEqual(derived, await idempotencyKeyForOrder('order-2027-0002'));
});

