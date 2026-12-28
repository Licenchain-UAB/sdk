import { LicenChainConfigError, type ResolvedConfig } from './config.ts';
import { isObject, parseJson, retryAfterSeconds, send } from './http.ts';
import { parseLicenceKey } from './licence-key.ts';
import { LICENSING_REQUESTS_PATH, ORDER_ID_PATTERN, REQUEST_ID_PATTERN, transportFailure } from './requests.ts';
import { parseTimestamp } from './time.ts';

export type LicensingRequestState = 'pending_onboarding' | 'pending_issuance' | 'issued' | 'failed';
const STATES = new Set<string>(['pending_onboarding', 'pending_issuance', 'issued', 'failed']);

export interface LicensingRequestStatus {
  requestId: string;
  status: LicensingRequestState;
  createdAt: Date;
  updatedAt: Date;
  externalOrderRef?: string;
  /** Present exactly when `status` is `issued`; LicenChain only reports a licence it has proven on-chain. */
  licence?: { licenceKey: string; chainId: number; issuedAt: Date };
}

export type StatusUnavailableReason =
  | 'credential_unavailable' | 'timeout' | 'aborted' | 'network_error' | 'redirect' | 'response_too_large'
  | 'unauthorized' | 'forbidden' | 'invalid_request' | 'rate_limited' | 'service_unavailable'
  | 'malformed_response' | 'response_mismatch' | 'http_error';

/** `found` carries a validated status; `not_found` means LicenChain has no such request for this Seller key. */
export type LicensingRequestStatusResult =
  | { outcome: 'found'; request: LicensingRequestStatus }
  | { outcome: 'not_found' }
  | { outcome: 'unavailable'; reason: StatusUnavailableReason; httpStatus?: number; retryAfterSeconds?: number };

export interface LicensingRequestStatusOptions {
  /** Your own order id for this request; a response for any other order is rejected as `response_mismatch`. */
  expectedExternalOrderId?: string;
  signal?: AbortSignal;
}

const STATUS_KEYS = new Set(['requestId', 'status', 'createdAt', 'updatedAt', 'externalOrderRef', 'licence']);

function parseStatus(json: unknown, requestId: string, expectedOrder: string | undefined): LicensingRequestStatus | 'malformed' | 'mismatch' {
  if (!isObject(json) || Object.keys(json).some((k) => !STATUS_KEYS.has(k))) return 'malformed';
  const createdAt = parseTimestamp(json.createdAt);
  const updatedAt = parseTimestamp(json.updatedAt);
  const { status, externalOrderRef, licence } = json;
  if (typeof status !== 'string' || !STATES.has(status) || !createdAt || !updatedAt) return 'malformed';
  if (externalOrderRef !== undefined && typeof externalOrderRef !== 'string') return 'malformed';
  if (json.requestId !== requestId) return 'mismatch';
  if (expectedOrder !== undefined && externalOrderRef !== expectedOrder) return 'mismatch';
  const out: LicensingRequestStatus = { requestId, status: status as LicensingRequestState, createdAt, updatedAt, ...(externalOrderRef === undefined ? {} : { externalOrderRef }) };
  // Fail closed: a licence is only surfaced for `issued`, and `issued` without a complete licence is not trusted.
  if ((status === 'issued') !== (licence !== undefined)) return 'malformed';
  if (licence !== undefined) {
    if (!isObject(licence) || Object.keys(licence).some((k) => !['licenceKey', 'chainId', 'issuedAt'].includes(k))) return 'malformed';
    const key = parseLicenceKey(licence.licenceKey);
    const issuedAt = parseTimestamp(licence.issuedAt);
    if (!key || key.key !== licence.licenceKey || key.chainId !== licence.chainId || !issuedAt) return 'malformed';
    out.licence = { licenceKey: key.key, chainId: key.chainId, issuedAt };
  }
  return out;
}

/** `GET /licensing-requests/{requestId}`. Never throws for remote outcomes; safe to poll with backoff. */
export async function getLicensingRequestStatus(config: ResolvedConfig, requestId: string, options: LicensingRequestStatusOptions = {}): Promise<LicensingRequestStatusResult> {
  if (typeof requestId !== 'string' || !REQUEST_ID_PATTERN.test(requestId)) throw new LicenChainConfigError('requestId must match ^lreq_[A-Za-z0-9]{1,64}$');
  const order = options.expectedExternalOrderId;
  if (order !== undefined && (typeof order !== 'string' || !ORDER_ID_PATTERN.test(order))) {
    throw new LicenChainConfigError('expectedExternalOrderId must be your order id (omit it to skip order correlation)');
  }
  const result = await send(config, 'GET', `${LICENSING_REQUESTS_PATH}/${requestId}`, { signal: options.signal });
  const failure = transportFailure(result);
  if (failure || result.kind !== 'response') return { outcome: 'unavailable', ...(failure ?? { reason: 'network_error' }) };
  const httpStatus = result.status;
  const json = parseJson(result.text);
  const code = isObject(json) && typeof json.code === 'string' ? json.code : null;
  if (httpStatus === 200) {
    const parsed = parseStatus(json, requestId, options.expectedExternalOrderId);
    if (parsed === 'malformed') return { outcome: 'unavailable', reason: 'malformed_response', httpStatus };
    if (parsed === 'mismatch') return { outcome: 'unavailable', reason: 'response_mismatch', httpStatus };
    return { outcome: 'found', request: parsed };
  }
  if (httpStatus === 404 && code === 'request_not_found') return { outcome: 'not_found' };
  if (httpStatus === 401) {
    try { config.onUnauthorized?.(); } catch { /* a failing hook never changes the result */ }
    return { outcome: 'unavailable', reason: 'unauthorized', httpStatus };
  }
  if (httpStatus === 403 && code === 'forbidden') return { outcome: 'unavailable', reason: 'forbidden', httpStatus };
  if (httpStatus === 400 && code !== null) return { outcome: 'unavailable', reason: 'invalid_request', httpStatus };
  if (httpStatus === 429 || httpStatus === 503) {
    const retry = retryAfterSeconds(result.headers, config.now());
    return { outcome: 'unavailable', reason: httpStatus === 429 ? 'rate_limited' : 'service_unavailable', httpStatus, ...(retry === undefined ? {} : { retryAfterSeconds: retry }) };
  }
  return { outcome: 'unavailable', reason: 'http_error', httpStatus };
}
