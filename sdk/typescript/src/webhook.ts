import { LicenChainConfigError } from './config.ts';
import { isObject } from './http.ts';
import { parseLicenceKey } from './licence-key.ts';
import { parseTimestamp } from './time.ts';

export const LICENCE_ISSUED_EVENT_TYPE = 'licence.issued';
export const LICENCE_ISSUED_EVENT_ID_PREFIX = 'evt_lc_licence_issued_';
export const WEBHOOK_TOLERANCE_SECONDS = 300;
export const MAX_WEBHOOK_BYTES = 16 * 1024;
const OBJECT_ID = /^[a-f0-9]{24}$/i;
const ORDER_ID = /^(?:(?:b2b|stripe):[A-Za-z0-9._-]{3,255}|[A-Za-z0-9._:/-]{1,100})$/;
const ASSET_ID = /^[A-Za-z0-9._:-]{1,255}$/;
const REQUEST_ID = /^lreq_[A-Za-z0-9]{1,64}$/;
const CONTRACT = /^0x[0-9a-f]{40}$/;
const TOKEN_ID = /^(0|[1-9][0-9]{0,77})$/;
const TX_HASH = /^0x[0-9a-f]{64}$/;
const ORGANIZATION = /^org_[a-f0-9]{24}$/;
const SIGNATURE = /^[0-9a-f]{64}$/;
const TERMS_KEYS = ['productRef', 'termsVersion', 'validFrom', 'validUntil', 'statusAtIssuance', 'buyerOrganizationId', 'licenceHolderId'] as const;

/** What your own configuration says this endpoint receives. Never derived from the event itself. */
export interface LicenceIssuedExpectation {
  environment: 'sandbox' | 'production';
  marketplaceId: string;
}

export interface IssuedTerms {
  productRef: string | null;
  termsVersion: string | null;
  validFrom: Date | null;
  validUntil: Date | null;
  statusAtIssuance: 'active' | 'not_yet_valid';
  buyerOrganizationId: string | null;
  licenceHolderId: string | null;
}

/** A signed, schema-valid `licence.issued` v1.0 event: LicenChain's assertion of a confirmed on-chain issuance. */
export interface LicenceIssuedEvent {
  eventId: string;
  occurredAt: Date;
  environment: 'sandbox' | 'production';
  marketplaceId: string;
  externalOrderId: string;
  /** Present for licensing-request-backed issuances, together with `terms`. */
  requestId?: string;
  terms?: IssuedTerms;
  transactionId: string;
  assetId: string;
  licenceKey: string;
  chainId: number;
  contractAddress: string;
  tokenId: string;
  mintTransactionHash: string;
  /** SHA-256 (hex) of the raw body. Store it: a redelivery with the same eventId but another digest is a conflict. */
  payloadDigest: string;
}

/**
 * `ok: true` proves LicenChain signed this body recently; it does NOT mean first delivery. LicenChain retries the same
 * eventId, and a captured request can be replayed within the 300 s tolerance. Before any side effect, deduplicate on
 * `eventId` + `payloadDigest` in durable storage, then acknowledge with exactly 200 and
 * `{received: true, duplicate, eventId, orderId: externalOrderId, licenceKey}` (see `licenceIssuedAck`); a different
 * digest for a known eventId is a permanent 409 `event_conflict`. A bare 200 is treated as a failed delivery.
 *
 * Rejections carry the HTTP status to answer with. 401 (signature) is retried by LicenChain, so a rotated or
 * misconfigured secret heals without losing the event; 400/413/422 are permanent, including `environment_mismatch` and
 * `marketplace_mismatch` (check your `expect` configuration before going live: such events are not redelivered).
 */
export type LicenceIssuedVerification =
  | { ok: true; event: LicenceIssuedEvent }
  | { ok: false; status: 400 | 401 | 413 | 422; error: string };

export interface VerifyWebhookSignatureOptions {
  /** The exact bytes received. Never a re-serialised object: the signature covers the raw body. */
  rawBody: Uint8Array | string;
  headers: Headers | Record<string, string | undefined>;
  /** Current webhook signing secret, or several during rotation (at most 4). */
  secrets: string | string[];
  now?: Date;
}

export interface VerifyLicenceIssuedOptions extends VerifyWebhookSignatureOptions {
  expect: LicenceIssuedExpectation;
}

export type WebhookSignatureError = 'payload_too_large' | 'missing_signature' | 'malformed_signature' | 'timestamp_out_of_tolerance' | 'invalid_signature';

/** `ok: true` only authenticates the bytes (LicenChain signed them recently); it asserts nothing about their content. */
export type WebhookSignatureVerification =
  | { ok: true }
  | { ok: false; status: 401 | 413; error: WebhookSignatureError };

const hex = (bytes: ArrayBuffer) => Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, '0')).join('');

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function hmacHex(secret: string, parts: Uint8Array[]): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const total = parts.reduce((n, p) => n + p.byteLength, 0);
  const message = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) { message.set(part, offset); offset += part.byteLength; }
  return hex(await crypto.subtle.sign('HMAC', key, message));
}

function header(headers: VerifyLicenceIssuedOptions['headers'], name: string): string | null {
  if (typeof (headers as Headers).get === 'function') return (headers as Headers).get(name);
  const entry = Object.entries(headers).find(([k, v]) => k.toLowerCase() === name.toLowerCase() && typeof v === 'string');
  return entry?.[1] ?? null;
}

function checkSignatureOptions(options: VerifyWebhookSignatureOptions): string[] {
  const secrets = typeof options?.secrets === 'string' ? [options.secrets] : options?.secrets;
  if (!Array.isArray(secrets) || secrets.length < 1 || secrets.length > 4 || secrets.some((s) => typeof s !== 'string' || s.length < 16)) {
    throw new LicenChainConfigError('secrets must be 1-4 webhook signing secrets of at least 16 characters');
  }
  if (!isObject(options.headers) && !(options.headers instanceof Headers)) throw new LicenChainConfigError('headers must be the received request headers');
  if (options.now !== undefined && !(options.now instanceof Date)) throw new LicenChainConfigError('now must be a Date');
  return secrets;
}

/** @internal Validates secrets, headers, clock and expectations; throws LicenChainConfigError. */
export function checkOptions(options: VerifyLicenceIssuedOptions): string[] {
  const secrets = checkSignatureOptions(options);
  const expect = options.expect;
  if (!isObject(expect) || (expect.environment !== 'sandbox' && expect.environment !== 'production') || typeof expect.marketplaceId !== 'string' || !OBJECT_ID.test(expect.marketplaceId)) {
    throw new LicenChainConfigError('expect needs environment (sandbox|production) and your 24-hex marketplaceId');
  }
  return secrets;
}

const nullableString = (v: unknown) => v === null || (typeof v === 'string' && v.length > 0);
const nullableTime = (v: unknown) => (v === null ? null : parseTimestamp(v) ?? undefined);

function rawBytes(rawBody: unknown): Uint8Array<ArrayBuffer> {
  if (typeof rawBody !== 'string' && !(rawBody instanceof Uint8Array)) throw new LicenChainConfigError('rawBody must be the received bytes or text');
  // A private copy: the caller's buffer cannot change between signature check and parsing.
  return typeof rawBody === 'string' ? new TextEncoder().encode(rawBody) : new Uint8Array(rawBody);
}

async function authenticate(raw: Uint8Array, headers: VerifyWebhookSignatureOptions['headers'], secrets: string[], now: Date): Promise<WebhookSignatureVerification> {
  const bad = (status: 401 | 413, error: WebhookSignatureError): WebhookSignatureVerification => ({ ok: false, status, error });
  if (raw.byteLength > MAX_WEBHOOK_BYTES) return bad(413, 'payload_too_large');
  const timestamp = header(headers, 'LC-Timestamp');
  const signature = header(headers, 'LC-Signature');
  if (!timestamp || !signature) return bad(401, 'missing_signature');
  const candidates = signature.split(',').map((s) => s.trim()).filter((s) => s.startsWith('v1=')).map((s) => s.slice(3));
  if (!/^[0-9]{1,12}$/.test(timestamp) || candidates.length < 1 || candidates.length > 4 || candidates.some((c) => !SIGNATURE.test(c))) {
    return bad(401, 'malformed_signature');
  }
  if (Number.isNaN(now.getTime()) || Math.abs(now.getTime() / 1000 - Number(timestamp)) > WEBHOOK_TOLERANCE_SECONDS) {
    return bad(401, 'timestamp_out_of_tolerance');
  }
  const prefix = new TextEncoder().encode(`${timestamp}.`);
  let matched = false;
  for (const secret of secrets) {
    const expected = await hmacHex(secret, [prefix, raw]);
    for (const candidate of candidates) matched = constantTimeEqual(candidate, expected) || matched;
  }
  return matched ? { ok: true } : bad(401, 'invalid_signature');
}

/**
 * Authenticates a LicenChain-signed delivery (size, `LC-Timestamp` freshness, `LC-Signature` HMAC over the raw body)
 * WITHOUT interpreting it: for other event types LicenChain signs with the same secret and scheme on the same endpoint.
 * It is never licence issuance evidence; for `licence.issued` use {@link verifyLicenceIssuedWebhook}, which applies
 * exactly these checks first. Never throws for bad input.
 */
export async function verifyWebhookSignature(options: VerifyWebhookSignatureOptions): Promise<WebhookSignatureVerification> {
  const secrets = checkSignatureOptions(options);
  return authenticate(rawBytes(options.rawBody), options.headers, secrets, options.now ?? new Date());
}

/** Verifies signature, freshness, schema, licence identity and your expectations. Never throws for bad input. */
export async function verifyLicenceIssuedWebhook(options: VerifyLicenceIssuedOptions): Promise<LicenceIssuedVerification> {
  const secrets = checkOptions(options);
  const bad = (status: 400 | 401 | 413 | 422, error: string): LicenceIssuedVerification => ({ ok: false, status, error });
  const raw = rawBytes(options.rawBody);
  const signed = await authenticate(raw, options.headers, secrets, options.now ?? new Date());
  if (!signed.ok) return signed;

  let body: unknown;
  try {
    body = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw));
  } catch {
    return bad(400, 'invalid_payload');
  }
  if (!isObject(body)) return bad(400, 'invalid_payload');
  const eventIdHeader = header(options.headers, 'LC-Event-Id');
  if (typeof body.eventId === 'string' && body.eventId.startsWith('evt_sw_')) return bad(422, 'incomplete_evidence');
  if (body.schemaVersion !== '1.0') return bad(422, 'unsupported_schema_version');
  if (body.type !== LICENCE_ISSUED_EVENT_TYPE) return bad(422, 'unsupported_event_type');
  const d = body.data;
  if (!isObject(d)) return bad(400, 'invalid_data');
  if (typeof d.transactionId !== 'string' || !OBJECT_ID.test(d.transactionId)) return bad(400, 'invalid_transaction_id');
  if (body.eventId !== LICENCE_ISSUED_EVENT_ID_PREFIX + d.transactionId) return bad(422, 'event_transaction_mismatch');
  if (eventIdHeader === null) return bad(400, 'missing_event_id');
  if (eventIdHeader !== body.eventId) return bad(422, 'event_id_mismatch');
  const occurredAt = parseTimestamp(body.occurredAt);
  if (!occurredAt) return bad(400, 'invalid_occurred_at');
  if (body.environment !== 'sandbox' && body.environment !== 'production') return bad(400, 'invalid_environment');
  if (typeof body.marketplaceId !== 'string' || !OBJECT_ID.test(body.marketplaceId)) return bad(400, 'invalid_marketplace_id');
  if (typeof body.externalOrderId !== 'string' || !ORDER_ID.test(body.externalOrderId)) return bad(400, 'invalid_external_order_id');
  if (body.requestId !== undefined && (typeof body.requestId !== 'string' || !REQUEST_ID.test(body.requestId))) return bad(400, 'invalid_request_id');
  if (typeof d.assetId !== 'string' || !ASSET_ID.test(d.assetId)) return bad(400, 'invalid_asset_id');
  if (!Number.isSafeInteger(d.chainId) || (d.chainId as number) <= 0) return bad(400, 'invalid_chain_id');
  if (typeof d.contractAddress !== 'string' || !CONTRACT.test(d.contractAddress)) return bad(400, 'invalid_contract_address');
  if (typeof d.tokenId !== 'string' || !TOKEN_ID.test(d.tokenId)) return bad(400, 'invalid_token_id');
  if (typeof d.mintTransactionHash !== 'string' || !TX_HASH.test(d.mintTransactionHash)) return bad(422, 'incomplete_evidence');
  const key = parseLicenceKey(d.licenceKey);
  if (!key || key.key !== d.licenceKey || d.licenceKey !== `${d.chainId}:${d.contractAddress}:${d.tokenId}`) return bad(422, 'licence_key_mismatch');

  let terms: IssuedTerms | undefined;
  const presentTerms = TERMS_KEYS.filter((k) => d[k] !== undefined);
  if ((body.requestId === undefined) !== (presentTerms.length === 0) || (presentTerms.length > 0 && presentTerms.length < TERMS_KEYS.length)) {
    return bad(422, 'incomplete_evidence');
  }
  if (presentTerms.length) {
    const validFrom = nullableTime(d.validFrom);
    const validUntil = nullableTime(d.validUntil);
    if (!nullableString(d.productRef) || !nullableString(d.termsVersion) || validFrom === undefined || validUntil === undefined
      || (validFrom && validUntil && validUntil <= validFrom) || (d.productRef !== null && d.productRef !== d.assetId)
      // The sender's rule: not_yet_valid exactly when validFrom is set and issuance happened before it.
      || d.statusAtIssuance !== (validFrom && occurredAt < validFrom ? 'not_yet_valid' : 'active')
      || ![d.buyerOrganizationId, d.licenceHolderId].every((v) => v === null || (typeof v === 'string' && ORGANIZATION.test(v)))) {
      return bad(422, 'invalid_terms');
    }
    terms = { productRef: d.productRef as string | null, termsVersion: d.termsVersion as string | null, validFrom, validUntil,
      statusAtIssuance: d.statusAtIssuance as IssuedTerms['statusAtIssuance'], buyerOrganizationId: d.buyerOrganizationId as string | null, licenceHolderId: d.licenceHolderId as string | null };
  }
  if (body.environment !== options.expect.environment) return bad(422, 'environment_mismatch');
  if (body.marketplaceId.toLowerCase() !== options.expect.marketplaceId.toLowerCase()) return bad(422, 'marketplace_mismatch');

  return {
    ok: true,
    event: {
      eventId: body.eventId, occurredAt, environment: body.environment, marketplaceId: body.marketplaceId,
      externalOrderId: body.externalOrderId, ...(body.requestId === undefined ? {} : { requestId: body.requestId as string, terms }),
      transactionId: d.transactionId, assetId: d.assetId, licenceKey: key.key, chainId: key.chainId,
      contractAddress: key.contractAddress, tokenId: key.tokenId, mintTransactionHash: d.mintTransactionHash,
      payloadDigest: hex(await crypto.subtle.digest('SHA-256', raw)),
    },
  };
}
