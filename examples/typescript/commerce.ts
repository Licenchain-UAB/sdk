// Commerce flow (Website path): create a licensing request once per order, reconcile with Request Status, then receive
// the signed licence.issued webhook and acknowledge only after durable storage. Run against the local stub.
import {
  classifyDelivery, createLicenceIssuedHandler, createLicenChainClient, idempotencyKeyForOrder, type LicenceIssuedDecision,
} from '@licenchain/sdk';

const baseUrl = process.env.LICENCHAIN_BASE_URL!;
const client = createLicenChainClient({ baseUrl, apiKey: process.env.LICENCHAIN_API_KEY!, allowInsecureLoopback: baseUrl.startsWith('http://127.0.0.1') });

// The order as stored in YOUR database at checkout. Everything sent to LicenChain is derived from it, never from the
// current time, so a retry or a restarted worker sends an identical body under the same Idempotency-Key.
const paidAt = new Date(Math.floor(Date.now() / 1000) * 1000);
const order = {
  id: `order-${paidAt.getTime()}`, productRef: 'example-workspace-pro', company: 'Example Buyer Ltd', email: 'buyer@example.com',
  netAmount: '120.00', paidAt: paidAt.toISOString().replace('.000Z', 'Z'),
  // Optional UX return: persist an opaque state at checkout; URL must be registered on the real marketplace.
  returnUrl: 'https://seller.example/checkout/done', returnState: crypto.randomUUID(),
  licenceEnds: new Date(paidAt.getTime() + 365 * 86_400_000).toISOString().replace('.000Z', 'Z'),
};
const requestFor = (o: typeof order) => ({
  externalOrderId: o.id, productRef: o.productRef,
  buyer: { organizationName: o.company, contactEmail: o.email },
  price: { currency: 'EUR' as const, netLicensedAmount: o.netAmount },
  validity: { validFrom: o.paidAt, validUntil: o.licenceEnds },
  return: { url: o.returnUrl, state: o.returnState }, // never from untrusted input; not proof of issuance
});

// 1. Checkout completed: create the request with a key derived from the order.
const idempotencyKey = await idempotencyKeyForOrder(order.id);
const created = await client.createLicensingRequest(requestFor(order), { idempotencyKey });
if (created.outcome !== 'created' && created.outcome !== 'replayed') throw new Error(`create: ${created.outcome}`);
console.log(`created: ${created.request.requestId} (send the buyer to the onboarding link; never log it)`);

// 2. A worker restarted after a timeout rebuilds the SAME body from the stored order with the SAME key: LicenChain
//    replays the existing request instead of creating a second one. (A different body under the key is a `conflict`.)
const retried = await client.createLicensingRequest(requestFor(order), { idempotencyKey: await idempotencyKeyForOrder(order.id) });
console.log(`retry: ${retried.outcome}`);
const changed = await client.createLicensingRequest({ ...requestFor(order), price: { currency: 'EUR', netLicensedAmount: '99.00' } }, { idempotencyKey });
console.log(`changed body under the same key: ${changed.outcome}`);

// 3. Reconcile with Request Status (poll with backoff, or after an `unknown` create).
const status = await client.getLicensingRequestStatus(created.request.requestId, { expectedExternalOrderId: order.id });
console.log(`status: ${status.outcome === 'found' ? status.request.status : status.outcome}`);

// 4. Receive the signed licence.issued webhook. The Map stands in for your database (UNIQUE eventId).
const stored = new Map<string, { eventId: string; payloadDigest: string }>();
const receive = createLicenceIssuedHandler({
  secrets: process.env.LICENCHAIN_WEBHOOK_SECRET!, // from your secret store
  expect: { environment: 'sandbox', marketplaceId: '698ad784db903867111a8a87' },
  accept: async (event): Promise<LicenceIssuedDecision> => {
    const kind = classifyDelivery(stored.get(event.eventId) ?? null, event);
    if (kind === 'event_conflict') return { result: 'conflict', code: 'event_conflict' };
    if (kind === 'duplicate') return { result: 'duplicate' };
    stored.set(event.eventId, { eventId: event.eventId, payloadDigest: event.payloadDigest }); // commit, then activate
    return { result: 'accepted' };
  },
});
const delivery = await (await fetch(`${baseUrl}/_stub/licence-issued/${created.request.requestId}`)).json() as { headers: Record<string, string>; body: string };
for (const attempt of ['first delivery', 'redelivery']) {
  const response = await receive(new Request('https://seller.example/licenchain/events', { method: 'POST', headers: delivery.headers, body: delivery.body }));
  const ack = await response.json() as { duplicate: boolean };
  console.log(`${attempt}: ${response.status} duplicate=${ack.duplicate}`);
}
