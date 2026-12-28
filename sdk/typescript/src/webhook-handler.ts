import { LicenChainConfigError } from './config.ts';
import { checkOptions, MAX_WEBHOOK_BYTES, verifyLicenceIssuedWebhook, type LicenceIssuedEvent, type LicenceIssuedExpectation } from './webhook.ts';

/** LicenChain only treats a 200 with this JSON (at most 4096 bytes) as delivered; anything else is retried. */
export const MAX_ACK_BYTES = 4096;
const NO_STORE = { 'Cache-Control': 'no-store', 'Content-Type': 'application/json' };

/** What your application did with a verified event. Decide only AFTER the event is durably stored. */
export type LicenceIssuedDecision =
  | { result: 'accepted' }
  | { result: 'duplicate' }
  | { result: 'conflict'; code: 'event_conflict' | 'licence_conflict' }
  | { result: 'retry_later'; retryAfterSeconds?: number };

/** What you already stored for an eventId (or null). Used by {@link classifyDelivery}. */
export interface StoredDelivery { eventId: string; payloadDigest: string }

/**
 * Same eventId and digest: an identical redelivery (`duplicate`, acknowledge again). Same eventId with another
 * digest: `event_conflict` (permanent 409). No record: `new`, store it and then accept. Licence-level conflicts
 * (the same licenceKey for another order) are your application's check and answer `licence_conflict`.
 *
 * Concurrent deliveries of one event can both read `null`: store with a UNIQUE constraint on eventId and, when the
 * insert collides, call `classifyDelivery` again with the winning row instead of running side effects twice.
 */
export function classifyDelivery(stored: StoredDelivery | null, event: LicenceIssuedEvent): 'new' | 'duplicate' | 'event_conflict' {
  if (!stored) return 'new';
  if (stored.eventId !== event.eventId) throw new LicenChainConfigError('stored delivery belongs to another eventId');
  return stored.payloadDigest === event.payloadDigest ? 'duplicate' : 'event_conflict';
}

/** The acknowledgement body LicenChain checks: received, duplicate, eventId, orderId (= externalOrderId), licenceKey. */
export function licenceIssuedAck(event: LicenceIssuedEvent, duplicate: boolean): Response {
  const body = { received: true, duplicate, eventId: event.eventId, orderId: event.externalOrderId, licenceKey: event.licenceKey };
  return new Response(JSON.stringify(body), { status: 200, headers: NO_STORE });
}

/** A rejection LicenChain will not retry (400/409/413/422) or will retry (401, 503). Never echoes the payload. */
export function webhookError(status: number, error: string, extra: Record<string, unknown> = {}, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify({ error, ...extra }), { status, headers: { ...NO_STORE, ...headers } });
}

export function webhookConflict(code: 'event_conflict' | 'licence_conflict'): Response {
  return webhookError(409, code);
}

/** Temporary failure in YOUR system (storage down, dependency missing): LicenChain retries with backoff. */
export function webhookRetryLater(retryAfterSeconds?: number): Response {
  const retry: Record<string, string> = Number.isSafeInteger(retryAfterSeconds) && retryAfterSeconds! > 0 ? { 'Retry-After': String(Math.min(retryAfterSeconds!, 3600)) } : {};
  return webhookError(503, 'temporarily_unavailable', { retryable: true }, retry);
}

export interface LicenceIssuedHandlerOptions {
  secrets: string | string[];
  expect: LicenceIssuedExpectation;
  /**
   * Persist the event durably (with its payloadDigest) and decide. Resolve only after your write is committed: the
   * acknowledgement tells LicenChain to stop retrying. Throwing answers 503, so LicenChain retries.
   */
  accept: (event: LicenceIssuedEvent) => Promise<LicenceIssuedDecision>;
  now?: () => Date;
  /** Called with a non-sensitive error code when `accept` throws; never receives the payload or secrets. */
  onError?: (code: 'accept_failed') => void;
}

async function readBounded(request: Request): Promise<Uint8Array | null> {
  const declared = Number(request.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > MAX_WEBHOOK_BYTES) return null;
  const reader = request.body?.getReader();
  if (!reader) return new Uint8Array();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_WEBHOOK_BYTES) { await reader.cancel().catch(() => undefined); return null; }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { out.set(chunk, offset); offset += chunk.byteLength; }
  return out;
}

/** A fetch-style handler (Workers, Pages Functions, Node 22 `Request`): verify, durably accept, acknowledge. */
export function createLicenceIssuedHandler(options: LicenceIssuedHandlerOptions): (request: Request) => Promise<Response> {
  if (typeof options?.accept !== 'function') throw new LicenChainConfigError('accept(event) must durably store the event');
  checkOptions({ rawBody: '', headers: {}, secrets: options.secrets, expect: options.expect }); // fail at startup, not per request
  return async (request) => {
    if (request.method !== 'POST') return webhookError(405, 'method_not_allowed', {}, { Allow: 'POST' });
    // A body already consumed by middleware or a broken stream is our fault, not the sender's: answer 503 (retried).
    const raw = request.bodyUsed ? undefined : await readBounded(request).catch(() => undefined);
    if (raw === null) return webhookError(413, 'payload_too_large');
    if (raw === undefined) return webhookRetryLater();
    const verified = await verifyLicenceIssuedWebhook({
      rawBody: raw, headers: request.headers, secrets: options.secrets, expect: options.expect, now: options.now?.(),
    });
    if (!verified.ok) return webhookError(verified.status, verified.error);
    let decision: LicenceIssuedDecision;
    try {
      decision = await options.accept(verified.event);
    } catch {
      try { options.onError?.('accept_failed'); } catch { /* never changes the response */ }
      return webhookRetryLater();
    }
    switch (decision?.result) {
      case 'accepted': return licenceIssuedAck(verified.event, false);
      case 'duplicate': return licenceIssuedAck(verified.event, true);
      case 'conflict': return webhookConflict(decision.code === 'licence_conflict' ? 'licence_conflict' : 'event_conflict');
      case 'retry_later': return webhookRetryLater(decision.retryAfterSeconds);
      default: return webhookRetryLater(); // an unknown decision is never acknowledged
    }
  };
}
