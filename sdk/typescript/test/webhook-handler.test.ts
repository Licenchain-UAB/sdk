import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { test } from 'node:test';
import {
  classifyDelivery, createLicenceIssuedHandler, LicenChainConfigError, licenceIssuedAck, MAX_ACK_BYTES,
  type LicenceIssuedDecision, type LicenceIssuedEvent,
} from '../src/index.ts';
import { loadVectors } from './vectors.ts';

const { defaults } = loadVectors('webhook-licence-issued.json');
const URL_ = 'https://seller.example/api/licenchain/events';

function signedRequest(body: unknown = defaults.event, init: { method?: string; secret?: string; extra?: string } = {}): Request {
  const raw = JSON.stringify(body) + (init.extra ?? '');
  const ts = String(defaults.timestamp);
  const sig = createHmac('sha256', init.secret ?? defaults.secret).update(`${ts}.${raw}`).digest('hex');
  return new Request(URL_, {
    method: init.method ?? 'POST', body: init.method === 'GET' ? undefined : raw,
    headers: { 'Content-Type': 'application/json', 'LC-Timestamp': ts, 'LC-Signature': `v1=${sig}`, 'LC-Event-Id': (body as { eventId: string }).eventId },
  });
}

function handler(accept: (event: LicenceIssuedEvent) => Promise<LicenceIssuedDecision>, onError?: (code: string) => void) {
  return createLicenceIssuedHandler({ secrets: defaults.secret, expect: defaults.expect, accept, now: () => new Date(defaults.now), onError });
}

/** A durable store stand-in for the test only: real applications commit to their database before deciding. */
function store() {
  const rows = new Map<string, { eventId: string; payloadDigest: string }>();
  const accept = async (event: LicenceIssuedEvent): Promise<LicenceIssuedDecision> => {
    const kind = classifyDelivery(rows.get(event.eventId) ?? null, event);
    if (kind === 'event_conflict') return { result: 'conflict', code: 'event_conflict' };
    if (kind === 'duplicate') return { result: 'duplicate' };
    rows.set(event.eventId, { eventId: event.eventId, payloadDigest: event.payloadDigest });
    return { result: 'accepted' };
  };
  return { rows, accept };
}

async function ack(response: Response) {
  const text = await response.text();
  assert.ok(new TextEncoder().encode(text).byteLength <= MAX_ACK_BYTES);
  return JSON.parse(text);
}

test('first delivery is stored, then acknowledged with the exact ACK LicenChain checks', async () => {
  const s = store();
  const response = await handler(s.accept)(signedRequest());
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.deepEqual(await ack(response), {
    received: true, duplicate: false, eventId: defaults.event.eventId, orderId: defaults.event.externalOrderId,
    licenceKey: defaults.event.data.licenceKey,
  });
  assert.equal(s.rows.size, 1);
});

test('identical redelivery is acknowledged as a duplicate; a changed payload is a permanent conflict', async () => {
  const s = store();
  const h = handler(s.accept);
  await h(signedRequest());
  assert.equal((await ack(await h(signedRequest()))).duplicate, true);
  const changed = { ...defaults.event, occurredAt: '2027-03-02T08:59:59.000Z' };
  const conflict = await h(signedRequest(changed));
  assert.deepEqual([conflict.status, await conflict.json()], [409, { error: 'event_conflict' }]);
});

test('verification failures answer with their status and never reach accept', async () => {
  let calls = 0;
  const h = handler(async () => { calls += 1; return { result: 'accepted' }; });
  assert.equal((await h(signedRequest(defaults.event, { secret: 'whsec_synthetic_attacker_secret_0001' }))).status, 401);
  assert.equal((await h(signedRequest(defaults.event, { method: 'GET' }))).status, 405);
  const big = await h(signedRequest(defaults.event, { extra: ' '.repeat(17 * 1024) }));
  assert.deepEqual([big.status, await big.json()], [413, { error: 'payload_too_large' }]);
  assert.equal(calls, 0);
});

test('a failing or undecided accept hook is never acknowledged, so LicenChain retries', async () => {
  const codes: string[] = [];
  const failing = await handler(async () => { throw new Error('db down: postgres://user:secret@host'); }, (c) => codes.push(c))(signedRequest());
  assert.equal(failing.status, 503);
  const body = await failing.text();
  assert.deepEqual(JSON.parse(body), { error: 'temporarily_unavailable', retryable: true });
  assert.ok(!body.includes('secret@host'));
  assert.deepEqual(codes, ['accept_failed']);
  const later = await handler(async () => ({ result: 'retry_later', retryAfterSeconds: 120 }))(signedRequest());
  assert.deepEqual([later.status, later.headers.get('retry-after')], [503, '120']);
  const odd = await handler(async () => ({ result: 'maybe' }) as never)(signedRequest());
  assert.equal(odd.status, 503);
  const consumed = signedRequest();
  await consumed.text();
  assert.equal((await handler(async () => ({ result: 'accepted' }))(consumed)).status, 503, 'a consumed body is retried, not lost');
  const licence = await handler(async () => ({ result: 'conflict', code: 'licence_conflict' }))(signedRequest());
  assert.deepEqual([licence.status, await licence.json()], [409, { error: 'licence_conflict' }]);
});

test('handler and helpers fail closed on misuse', () => {
  assert.throws(() => createLicenceIssuedHandler({ secrets: defaults.secret, expect: defaults.expect } as never), LicenChainConfigError);
  assert.throws(() => createLicenceIssuedHandler({ secrets: 'short', expect: defaults.expect, accept: async () => ({ result: 'accepted' }) }), LicenChainConfigError);
  const event = { eventId: 'evt_lc_licence_issued_x', payloadDigest: 'a' } as LicenceIssuedEvent;
  assert.throws(() => classifyDelivery({ eventId: 'other', payloadDigest: 'a' }, event), LicenChainConfigError);
  assert.equal(licenceIssuedAck({ ...event, externalOrderId: 'o', licenceKey: 'k' }, false).status, 200);
});
