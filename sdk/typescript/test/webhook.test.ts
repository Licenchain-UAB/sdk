import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { test } from 'node:test';
import { LicenChainConfigError, verifyLicenceIssuedWebhook, verifyWebhookSignature } from '../src/index.ts';
import { loadVectors } from './vectors.ts';

const vectors = loadVectors('webhook-licence-issued.json');
const defaults = vectors.defaults;
/** Rejections decided by authentication alone; every other vector is correctly signed and fresh. */
const SIGNATURE_ERRORS = new Set(['payload_too_large', 'missing_signature', 'malformed_signature', 'timestamp_out_of_tolerance', 'invalid_signature']);

function eventBody(vector: any): Record<string, unknown> {
  if (vector.body) return vector.body;
  const body: Record<string, any> = { ...defaults.event, ...vector.bodyPatch, data: { ...defaults.event.data, ...vector.dataPatch } };
  for (const key of vector.bodyRemove ?? []) delete body[key];
  for (const key of vector.dataRemove ?? []) delete body.data[key];
  return body;
}

for (const vector of vectors.cases) {
  test(`webhook vector: ${vector.name}`, async () => {
    const raw = vector.rawHex ? Buffer.from(vector.rawHex, 'hex') : Buffer.from(vector.raw ?? JSON.stringify(eventBody(vector)), 'utf8');
    const timestamp = vector.timestamp === undefined ? String(defaults.timestamp) : vector.timestamp === null ? undefined : String(vector.timestamp);
    const valid = createHmac('sha256', vector.signWith ?? defaults.secret).update(`${timestamp}.`).update(raw).digest('hex');
    const signature = vector.signature === undefined ? `v1=${valid}`
      : vector.signature === null ? undefined : vector.signature.replace('{valid}', valid).replace('{VALID}', valid.toUpperCase());
    const delivered = vector.tamper ? Buffer.from(raw.toString('utf8').replace('order-2027-0001', 'order-2027-0002'), 'utf8') : raw;
    const headers: Record<string, string | undefined> = {
      'LC-Timestamp': timestamp, 'LC-Signature': signature,
      'LC-Event-Id': vector.eventIdHeader === null ? undefined : vector.eventIdHeader ?? (eventBody(vector).eventId as string | undefined),
    };
    const sent = vector.lowercaseHeaders ? Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v])) : headers;
    const secrets = (vector.secrets ?? [defaults.secret]).map((s: string) => (s === '{default}' ? defaults.secret : s));
    const signed = await verifyWebhookSignature({ rawBody: new Uint8Array(delivered), headers: sent, secrets, now: new Date(defaults.now) });
    const signatureExpected = !vector.expected.ok && SIGNATURE_ERRORS.has(vector.expected.error)
      ? { ok: false, status: vector.expected.status, error: vector.expected.error } : { ok: true };
    assert.deepEqual(signed, signatureExpected);
    const result = await verifyLicenceIssuedWebhook({
      rawBody: new Uint8Array(delivered), headers: sent, secrets, expect: defaults.expect, now: new Date(defaults.now),
    });
    const expected = vector.expected;
    assert.equal(result.ok, expected.ok, JSON.stringify(result));
    if (!result.ok) {
      assert.deepEqual({ status: result.status, error: result.error }, { status: expected.status, error: expected.error });
      return;
    }
    const event = result.event;
    assert.equal(event.eventId, defaults.event.eventId);
    assert.equal(event.licenceKey, defaults.event.data.licenceKey);
    assert.equal(event.externalOrderId, defaults.event.externalOrderId);
    assert.equal(event.requestId, expected.terms ? defaults.event.requestId : undefined);
    assert.equal(event.terms !== undefined, expected.terms);
    assert.equal(event.payloadDigest, createHash('sha256').update(delivered).digest('hex'));
    assert.equal(JSON.stringify(event).includes(defaults.secret), false);
  });
}

test('webhook configuration fails closed', async () => {
  const base = { rawBody: '{}', headers: {}, secrets: defaults.secret, expect: defaults.expect };
  for (const bad of [{ secrets: 'short' }, { secrets: [] }, { secrets: Array(5).fill(defaults.secret) },
    { expect: { environment: 'staging', marketplaceId: defaults.expect.marketplaceId } }, { expect: { environment: 'sandbox' } },
    { headers: null }, { now: '2027-03-02T09:00:30Z' }]) {
    await assert.rejects(verifyLicenceIssuedWebhook({ ...base, ...bad } as never), LicenChainConfigError);
  }
  for (const bad of [{ secrets: 'short' }, { secrets: [] }, { headers: null }, { now: '2027-03-02T09:00:30Z' }, { rawBody: {} }]) {
    await assert.rejects(verifyWebhookSignature({ rawBody: '{}', headers: {}, secrets: defaults.secret, ...bad } as never), LicenChainConfigError);
  }
});
