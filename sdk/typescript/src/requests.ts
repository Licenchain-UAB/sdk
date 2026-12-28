import { LicenChainConfigError, type ResolvedConfig } from './config.ts';
import { isObject, parseJson, retryAfterSeconds, send, type HttpResult } from './http.ts';
import { parseTimestamp } from './time.ts';

export const LICENSING_REQUESTS_PATH = '/api/integrations/v1/licensing-requests';
export const IDEMPOTENCY_KEY_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;
export const REQUEST_ID_PATTERN = /^lreq_[A-Za-z0-9]{1,64}$/;
export const ORDER_ID_PATTERN = /^[A-Za-z0-9._:/-]{1,100}$/;
const ORDER_ID = ORDER_ID_PATTERN;
const PRODUCT_REF = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const AMOUNT = /^(0|[1-9][0-9]{0,11})\.[0-9]{2}$/;
const UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;
const EMAIL = /^[^\s@]+@[^\s@.]+(\.[^\s@.]+)+$/;
const RETURN_STATE = /^[A-Za-z0-9_-]{16,256}$/;
/** Exact canonical HTTPS destination; the registered marketplace allowlist is still authoritative on the backend. */
function isReturnDestination(value: string): boolean {
  if (value.length > 2048 || /[?#*]/.test(value)) return false;
  try { const u = new URL(value); return u.protocol === 'https:' && !u.username && !u.password && u.href === value; }
  catch { return false; }
}
/** Local clocks may run ahead of LicenChain's; only clearly past validity is rejected locally. */
const CLOCK_SKEW_MS = 120_000;

/** Supported body of `POST /licensing-requests` (format 2). The optional checkout return is UX only. */
export interface LicensingRequestInput {
  externalOrderId: string;
  productRef: string;
  buyer: { organizationName: string; contactEmail: string };
  price: { currency: 'EUR'; netLicensedAmount: string };
  validity: { validFrom: string; validUntil: string };
  licenceCount?: 1;
  /** Seller-registered exact HTTPS origin/path and opaque per-order state, from your trusted records only. */
  return?: { url: string; state: string };
}

export interface FieldError { field: string; code: string }

export interface LicensingRequestCreated {
  requestId: string;
  externalOrderId: string;
  productRef: string;
  termsVersion: string;
  status: string;
  /** Buyer onboarding link. Treat as a secret bearer link: hand it to the buyer only, never log it. */
  onboarding: { url: string; expiresAt: Date };
  createdAt: Date;
}

export type CreateUnknownReason =
  | 'credential_unavailable' | 'timeout' | 'aborted' | 'network_error' | 'redirect' | 'response_too_large'
  | 'rate_limited' | 'service_unavailable' | 'server_error' | 'malformed_response' | 'response_mismatch' | 'http_error';

/**
 * `created`/`replayed`: the request exists. `invalid`: rejected locally, nothing sent. `rejected`: LicenChain gave a
 * definitive answer and nothing was created. `conflict` (409): a request ALREADY exists for this order
 * (`duplicate_external_order`, with `existingRequestId` when known) or for this idempotency key with a different body
 * (`idempotency_key_reused`); never create another one, reconcile via Request Status instead.
 * `unknown`: the request may or may not exist; retry later with the SAME idempotency key and identical input, never a
 * new key, or reconcile via Request Status.
 */
export type CreateLicensingRequestResult =
  | { outcome: 'created' | 'replayed'; request: LicensingRequestCreated }
  | { outcome: 'invalid'; errors: FieldError[] }
  | { outcome: 'rejected'; httpStatus: number; code: string; errors?: FieldError[]; traceId?: string }
  | { outcome: 'conflict'; httpStatus: 409; code: string; existingRequestId?: string; traceId?: string }
  | { outcome: 'unknown'; reason: CreateUnknownReason; httpStatus?: number; retryAfterSeconds?: number; traceId?: string };

export interface CreateLicensingRequestOptions { idempotencyKey: string; signal?: AbortSignal }

const base64url = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

/** A random Idempotency-Key. Store it with the order BEFORE the first attempt and reuse it for every retry. */
export function newIdempotencyKey(): string {
  return base64url(crypto.getRandomValues(new Uint8Array(32)));
}

/** A deterministic Idempotency-Key for one order, so a crashed worker retries with the same key. */
export async function idempotencyKeyForOrder(externalOrderId: string): Promise<string> {
  if (typeof externalOrderId !== 'string' || !ORDER_ID.test(externalOrderId)) throw new LicenChainConfigError('externalOrderId is invalid');
  const data = new TextEncoder().encode(`licenchain-sdk:licensing-request:v1:${externalOrderId}`);
  return base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', data)));
}

function exactKeys(value: unknown, keys: string[], optional: string[], path: string, errors: FieldError[]): value is Record<string, unknown> {
  const at = (k: string) => (path ? `${path}.${k}` : k);
  if (!isObject(value)) { errors.push({ field: path || '$', code: 'invalid_type' }); return false; }
  for (const [k, v] of Object.entries(value)) {
    if (v !== undefined && !keys.includes(k) && !optional.includes(k)) errors.push({ field: at(k), code: k === 'quantity' ? 'field_renamed' : 'unknown_field' });
  }
  for (const k of keys) if (value[k] === undefined) errors.push({ field: at(k), code: 'required' });
  return true;
}

/** Local mirror of the contract rules; LicenChain remains authoritative. Returns field errors, empty when valid. */
export function validateLicensingRequest(input: unknown, now: Date): FieldError[] {
  const errors: FieldError[] = [];
  const check = (obj: Record<string, unknown>, k: string, path: string, ok: (v: string) => boolean) => {
    const v = obj[k];
    if (v === undefined) return;
    if (typeof v !== 'string') errors.push({ field: `${path}${k}`, code: 'invalid_type' });
    else if (!ok(v)) errors.push({ field: `${path}${k}`, code: 'invalid_format' });
  };
  if (!exactKeys(input, ['externalOrderId', 'productRef', 'buyer', 'price', 'validity'], ['licenceCount', 'return'], '', errors)) return errors;
  check(input, 'externalOrderId', '', (v) => ORDER_ID.test(v));
  check(input, 'productRef', '', (v) => PRODUCT_REF.test(v));
  if (input.buyer !== undefined && exactKeys(input.buyer, ['organizationName', 'contactEmail'], [], 'buyer', errors)) {
    check(input.buyer, 'organizationName', 'buyer.', (v) => v.length >= 1 && v.length <= 200);
    check(input.buyer, 'contactEmail', 'buyer.', (v) => v.length <= 254 && EMAIL.test(v));
  }
  if (input.price !== undefined && exactKeys(input.price, ['currency', 'netLicensedAmount'], [], 'price', errors)) {
    const currency = input.price.currency;
    if (currency !== undefined && currency !== 'EUR') errors.push({ field: 'price.currency', code: typeof currency === 'string' ? 'unsupported_currency' : 'invalid_type' });
    check(input.price, 'netLicensedAmount', 'price.', (v) => AMOUNT.test(v));
  }
  if (input.validity !== undefined && exactKeys(input.validity, ['validFrom', 'validUntil'], [], 'validity', errors)) {
    // Same acceptance as the backend: UTC with Z, 1-9 fractional digits, parseable by Date.
    const instant = (v: unknown) => (typeof v === 'string' && UTC.test(v) && Number.isFinite(Date.parse(v)) ? Date.parse(v) : undefined);
    check(input.validity, 'validFrom', 'validity.', (v) => instant(v) !== undefined);
    check(input.validity, 'validUntil', 'validity.', (v) => instant(v) !== undefined);
    const from = instant(input.validity.validFrom);
    const until = instant(input.validity.validUntil);
    if (from !== undefined && until !== undefined && (until <= from || until <= now.getTime() - CLOCK_SKEW_MS)) {
      errors.push({ field: 'validity.validUntil', code: 'invalid_period' });
    }
  }
  if (input.return !== undefined && exactKeys(input.return, ['url', 'state'], [], 'return', errors)) {
    check(input.return, 'url', 'return.', isReturnDestination);
    check(input.return, 'state', 'return.', (v) => RETURN_STATE.exec(v)?.[0] === v);
  }
  const count = input.licenceCount;
  if (count !== undefined && count !== 1) errors.push({ field: 'licenceCount', code: Number.isInteger(count) ? 'licence_count_not_supported' : 'invalid_type' });
  return errors;
}

function problemOf(json: unknown): { code: string | null; traceId?: string; errors?: FieldError[]; existingRequestId?: string } {
  if (!isObject(json)) return { code: null };
  const errors = Array.isArray(json.errors)
    ? json.errors.filter((e): e is Record<string, unknown> => isObject(e) && typeof e.field === 'string' && typeof e.code === 'string')
      .map((e) => ({ field: e.field as string, code: e.code as string }))
    : undefined;
  return {
    code: typeof json.code === 'string' ? json.code : null,
    ...(typeof json.traceId === 'string' ? { traceId: json.traceId } : {}),
    ...(errors ? { errors } : {}),
    ...(typeof json.existingRequestId === 'string' && REQUEST_ID_PATTERN.test(json.existingRequestId) ? { existingRequestId: json.existingRequestId } : {}),
  };
}

/** Maps transport failures shared by create and status; null when there is an HTTP response to interpret. */
export function transportFailure(result: HttpResult): { reason: 'credential_unavailable' | 'timeout' | 'aborted' | 'network_error' | 'redirect' | 'response_too_large'; httpStatus?: number } | null {
  switch (result.kind) {
    case 'credential': return { reason: 'credential_unavailable' };
    case 'timeout': return { reason: 'timeout' };
    case 'aborted': return { reason: 'aborted' };
    case 'network': return { reason: 'network_error' };
    case 'redirect': return { reason: 'redirect', httpStatus: result.status };
    case 'too_large': return { reason: 'response_too_large', httpStatus: result.status };
    default: return null;
  }
}

function parseCreated(json: unknown, input: LicensingRequestInput): LicensingRequestCreated | 'malformed' | 'mismatch' {
  if (!isObject(json) || json.schemaVersion !== '1.0' || !isObject(json.onboarding)) return 'malformed';
  const { requestId, externalOrderId, productRef, termsVersion, status } = json;
  const expiresAt = parseTimestamp(json.onboarding.expiresAt);
  const createdAt = parseTimestamp(json.createdAt);
  const url = json.onboarding.url;
  if (typeof requestId !== 'string' || !REQUEST_ID_PATTERN.test(requestId) || typeof termsVersion !== 'string' || !termsVersion
    || typeof status !== 'string' || !status || typeof url !== 'string' || !url.startsWith('https://') || !expiresAt || !createdAt) return 'malformed';
  if (externalOrderId !== input.externalOrderId || productRef !== input.productRef) return 'mismatch';
  return { requestId, externalOrderId, productRef, termsVersion, status, onboarding: { url, expiresAt }, createdAt };
}

/** `POST /licensing-requests`. Never retries implicitly and never throws for remote outcomes. */
export async function createLicensingRequest(config: ResolvedConfig, input: LicensingRequestInput, options: CreateLicensingRequestOptions): Promise<CreateLicensingRequestResult> {
  if (typeof options?.idempotencyKey !== 'string' || !IDEMPOTENCY_KEY_PATTERN.test(options.idempotencyKey)) {
    throw new LicenChainConfigError('idempotencyKey must match ^[A-Za-z0-9_-]{16,128}$; store it with the order and reuse it on retry');
  }
  const errors = validateLicensingRequest(input, config.now());
  if (errors.length) return { outcome: 'invalid', errors };
  const body: LicensingRequestInput = {
    externalOrderId: input.externalOrderId, productRef: input.productRef,
    buyer: { organizationName: input.buyer.organizationName, contactEmail: input.buyer.contactEmail },
    price: { currency: input.price.currency, netLicensedAmount: input.price.netLicensedAmount },
    validity: { validFrom: input.validity.validFrom, validUntil: input.validity.validUntil },
    ...(input.licenceCount === undefined ? {} : { licenceCount: 1 }),
    ...(input.return === undefined ? {} : { return: { url: input.return.url, state: input.return.state } }),
  };
  const result = await send(config, 'POST', LICENSING_REQUESTS_PATH, { body, headers: { 'Idempotency-Key': options.idempotencyKey }, signal: options.signal });
  const failure = transportFailure(result);
  if (failure || result.kind !== 'response') return { outcome: 'unknown', ...(failure ?? { reason: 'network_error' }) };
  const httpStatus = result.status;
  const json = parseJson(result.text);
  if (httpStatus === 201 || httpStatus === 200) {
    const replay = result.headers.get('idempotent-replayed') === 'true';
    const parsed = httpStatus === 200 && !replay ? 'malformed' : parseCreated(json, body);
    if (parsed === 'malformed') return { outcome: 'unknown', reason: 'malformed_response', httpStatus };
    if (parsed === 'mismatch') return { outcome: 'unknown', reason: 'response_mismatch', httpStatus };
    return { outcome: httpStatus === 201 ? 'created' : 'replayed', request: parsed };
  }
  const problem = problemOf(json);
  const trace = problem.traceId ? { traceId: problem.traceId } : {};
  if (httpStatus === 429 || httpStatus === 503 || httpStatus >= 500) {
    const retry = retryAfterSeconds(result.headers, config.now());
    const reason = httpStatus === 429 ? 'rate_limited' : httpStatus === 503 ? 'service_unavailable' : 'server_error';
    return { outcome: 'unknown', reason, httpStatus, ...(retry === undefined ? {} : { retryAfterSeconds: retry }), ...trace };
  }
  if (httpStatus === 401) {
    try { config.onUnauthorized?.(); } catch { /* a failing hook never changes the result */ }
  }
  if (httpStatus === 409 && problem.code) {
    return { outcome: 'conflict', httpStatus, code: problem.code, ...(problem.existingRequestId ? { existingRequestId: problem.existingRequestId } : {}), ...trace };
  }
  if ([400, 401, 403, 404].includes(httpStatus) && problem.code) {
    return { outcome: 'rejected', httpStatus, code: problem.code, ...(problem.errors ? { errors: problem.errors } : {}), ...trace };
  }
  return { outcome: 'unknown', reason: 'http_error', httpStatus, ...trace };
}
