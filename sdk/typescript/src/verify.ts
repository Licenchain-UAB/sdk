import type { ResolvedConfig } from './config.ts';
import { LicenChainConfigError } from './config.ts';
import { isObject, parseJson, retryAfterSeconds, send } from './http.ts';
import { parseLicenceKey } from './licence-key.ts';
import { parseTimestamp } from './time.ts';

export const VERIFY_PATH = '/api/integrations/v1/licenses/verify';
/** `checkedAt` is LicenChain's clock: accept bounded skew, never a stale or replayed reply (Workspace policy). */
export const CHECKED_AT_MAX_FUTURE_MS = 60_000;
export const CHECKED_AT_MAX_AGE_MS = 120_000;
const KNOWN_STATUSES = new Set(['suspended', 'revoked', 'expired', 'not_yet_valid', 'unverified']);

/** What the Seller's own trusted records say this licence must be for. Never taken from the end user. */
export interface VerifyExpectation {
  marketplaceId: string;
  productRef?: string;
  assetId?: string;
  buyerOrganizationId?: string;
  licenceHolderId?: string;
}

export interface VerifyRequest {
  licenceKey: string;
  expect: VerifyExpectation;
  signal?: AbortSignal;
}

export type VerifyDenyReason =
  | 'invalid_licence_key' | 'licence_not_found' | 'not_issued' | 'not_valid' | 'status_unknown'
  | 'suspended' | 'revoked' | 'expired' | 'not_yet_valid' | 'unverified'
  | 'marketplace_mismatch' | 'product_mismatch' | 'asset_mismatch' | 'buyer_organization_mismatch'
  | 'licence_holder_mismatch' | 'evidence_missing';

export type VerifyUnavailableReason =
  | 'unauthorized' | 'verification_disabled' | 'invalid_request' | 'payload_too_large' | 'rate_limited'
  | 'verification_unavailable' | 'http_error' | 'redirect' | 'response_too_large' | 'timeout' | 'aborted'
  | 'network_error' | 'credential_unavailable' | 'malformed_response' | 'schema_version_unsupported'
  | 'response_mismatch' | 'stale_response' | 'clock_invalid';

export interface VerifiedLicence {
  licenceKey: string;
  status: 'active';
  marketplaceId: string;
  productRef: string | null;
  assetId: string | null;
  transactionId: string;
  buyerOrganizationId: string | null;
  licenceHolderId: string | null;
  validFrom: Date | null;
  validUntil: Date | null;
  revision: number;
  checkedAt: Date;
}

/** `allowed` only when every check passed. `denied` is LicenChain's business answer; `unavailable` is technical. Both deny. */
export type VerifyResult =
  | { outcome: 'allowed'; reason: 'active'; licence: VerifiedLicence }
  | { outcome: 'denied'; reason: VerifyDenyReason; field?: string }
  | { outcome: 'unavailable'; reason: VerifyUnavailableReason; httpStatus?: number; retryAfterSeconds?: number };

const deny = (reason: VerifyDenyReason, field?: string): VerifyResult => (field ? { outcome: 'denied', reason, field } : { outcome: 'denied', reason });
const unavailable = (reason: VerifyUnavailableReason, extra: { httpStatus?: number; retryAfterSeconds?: number } = {}): VerifyResult =>
  ({ outcome: 'unavailable', reason, ...extra });

function checkExpectation(expect: VerifyExpectation): void {
  const ok = (v: unknown) => v === undefined || (typeof v === 'string' && v.length > 0 && v.length <= 256);
  if (!isObject(expect) || typeof expect.marketplaceId !== 'string' || !expect.marketplaceId) {
    throw new LicenChainConfigError('expect.marketplaceId (from your trusted records) is required');
  }
  if (expect.productRef === undefined && expect.assetId === undefined) {
    throw new LicenChainConfigError('expect.productRef or expect.assetId (from your trusted records) is required');
  }
  for (const key of ['productRef', 'assetId', 'buyerOrganizationId', 'licenceHolderId'] as const) {
    if (!ok(expect[key])) throw new LicenChainConfigError(`expect.${key} must be a non-empty string`);
  }
}

const STRING = (v: unknown) => typeof v === 'string';
const NULLABLE_STRING = (v: unknown) => v === null || typeof v === 'string';
const SHAPE: Record<string, (v: unknown) => boolean> = {
  licenceKey: STRING, issued: (v) => typeof v === 'boolean', valid: (v) => typeof v === 'boolean', status: STRING,
  reason: NULLABLE_STRING, assetId: NULLABLE_STRING, transactionId: STRING, marketplaceId: STRING, checkedAt: STRING,
  validFrom: NULLABLE_STRING, validUntil: NULLABLE_STRING, productRef: NULLABLE_STRING,
  buyerOrganizationId: NULLABLE_STRING, licenceHolderId: NULLABLE_STRING,
  revision: (v) => v === null || (Number.isSafeInteger(v) && (v as number) >= 1),
};

/** Evaluates a 200 verification body against the requested key, trusted expectations and the clock. */
export function evaluateVerifyResponse(body: unknown, licenceKey: string, expect: VerifyExpectation, now: Date): VerifyResult {
  checkExpectation(expect);
  if (parseLicenceKey(licenceKey)?.key !== licenceKey) throw new LicenChainConfigError('licenceKey must be canonical (see parseLicenceKey)');
  if (!(now instanceof Date) || !Number.isFinite(now.getTime())) return unavailable('clock_invalid');
  if (!isObject(body)) return unavailable('malformed_response');
  if (body.schemaVersion !== '1.0') {
    return unavailable(typeof body.schemaVersion === 'string' ? 'schema_version_unsupported' : 'malformed_response');
  }
  for (const [field, valid] of Object.entries(SHAPE)) {
    if (!Object.prototype.hasOwnProperty.call(body, field) || !valid(body[field])) return unavailable('malformed_response');
  }
  const checkedAt = parseTimestamp(body.checkedAt);
  const validFrom = body.validFrom === null ? null : parseTimestamp(body.validFrom);
  const validUntil = body.validUntil === null ? null : parseTimestamp(body.validUntil);
  if (!checkedAt || validFrom === undefined || validUntil === undefined) return unavailable('malformed_response');
  if (body.licenceKey !== licenceKey) return unavailable('response_mismatch');
  const age = now.getTime() - checkedAt.getTime();
  if (age > CHECKED_AT_MAX_AGE_MS || age < -CHECKED_AT_MAX_FUTURE_MS) return unavailable('stale_response');
  if (body.issued !== true) return deny('not_issued');
  const expectations: Array<[keyof VerifyExpectation, VerifyDenyReason]> = [
    ['marketplaceId', 'marketplace_mismatch'], ['productRef', 'product_mismatch'], ['assetId', 'asset_mismatch'],
    ['buyerOrganizationId', 'buyer_organization_mismatch'], ['licenceHolderId', 'licence_holder_mismatch'],
  ];
  for (const [field, reason] of expectations) {
    const expected = expect[field];
    if (expected === undefined) continue;
    if (body[field] === null) return deny('evidence_missing', field);
    if (body[field] !== expected) return deny(reason);
  }
  if (body.status !== 'active') {
    return deny(KNOWN_STATUSES.has(body.status as string) ? (body.status as VerifyDenyReason) : 'status_unknown');
  }
  if (body.valid !== true) return deny('not_valid');
  if (body.revision === null) return deny('evidence_missing', 'revision');
  if (validFrom && now < validFrom) return deny('not_yet_valid');
  if (validUntil && now >= validUntil) return deny('expired');
  return {
    outcome: 'allowed',
    reason: 'active',
    licence: {
      licenceKey, status: 'active', marketplaceId: body.marketplaceId as string,
      productRef: body.productRef as string | null, assetId: body.assetId as string | null,
      transactionId: body.transactionId as string, buyerOrganizationId: body.buyerOrganizationId as string | null,
      licenceHolderId: body.licenceHolderId as string | null, validFrom, validUntil,
      revision: body.revision as number, checkedAt,
    },
  };
}

/** `POST /api/integrations/v1/licenses/verify`, evaluated fail-closed. Never throws for remote outcomes. */
export async function verifyLicence(config: ResolvedConfig, request: VerifyRequest): Promise<VerifyResult> {
  checkExpectation(request?.expect);
  const parsed = parseLicenceKey(request.licenceKey);
  if (!parsed) return deny('invalid_licence_key');
  const result = await send(config, 'POST', VERIFY_PATH, { body: { licenceKey: parsed.key }, signal: request.signal });
  const now = config.now();
  switch (result.kind) {
    case 'credential': return unavailable('credential_unavailable');
    case 'timeout': return unavailable('timeout');
    case 'aborted': return unavailable('aborted');
    case 'network': return unavailable('network_error');
    case 'redirect': return unavailable('redirect', { httpStatus: result.status });
    case 'too_large': return unavailable('response_too_large', { httpStatus: result.status });
    default: break;
  }
  const json = parseJson(result.text);
  if (result.status === 200) return evaluateVerifyResponse(json, parsed.key, request.expect, now);
  const code = isObject(json) && typeof json.error === 'string' ? json.error : null;
  const httpStatus = result.status;
  if (httpStatus === 401) {
    try { config.onUnauthorized?.(); } catch { /* a failing hook never changes the result */ }
    return unavailable('unauthorized', { httpStatus });
  }
  if (httpStatus === 404 && code === 'licence_not_found') return deny('licence_not_found');
  if (httpStatus === 400 && code === 'invalid_licence_key') return deny('invalid_licence_key');
  if (httpStatus === 404 && code === 'not_found') return unavailable('verification_disabled', { httpStatus });
  if (httpStatus === 400 && code === 'invalid_body') return unavailable('invalid_request', { httpStatus });
  if (httpStatus === 413 && code === 'payload_too_large') return unavailable('payload_too_large', { httpStatus });
  if (httpStatus === 429) {
    const retry = retryAfterSeconds(result.headers, now);
    return unavailable('rate_limited', retry === undefined ? { httpStatus } : { httpStatus, retryAfterSeconds: retry });
  }
  if (httpStatus === 503 && code !== null) return unavailable('verification_unavailable', { httpStatus });
  return unavailable('http_error', { httpStatus });
}
