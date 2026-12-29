import type { ResolvedConfig } from './config.ts';
import { LicenChainConfigError } from './config.ts';
import { isObject, parseJson, retryAfterSeconds, send } from './http.ts';
import { parseLicenceKey } from './licence-key.ts';
import { parseTimestamp } from './time.ts';
import { parseStrictJson, resolveVerificationPolicy, type VerificationPolicy } from './verification-policy.ts';
import { licenceReference } from './verification-controls.ts';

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
  tenant?: string;
  minimumRevision?: number;
  credentialVersion?: string;
  policy?: VerificationPolicy;
}

export type VerifyDenyReason =
  | 'invalid_licence_key' | 'licence_not_found' | 'not_issued' | 'not_valid' | 'status_unknown'
  | 'suspended' | 'revoked' | 'expired' | 'not_yet_valid' | 'unverified'
  | 'marketplace_mismatch' | 'product_mismatch' | 'asset_mismatch' | 'buyer_organization_mismatch'
  | 'licence_holder_mismatch' | 'evidence_missing' | 'revision_rejected';

export type VerifyUnavailableReason =
  | 'unauthorized' | 'verification_disabled' | 'invalid_request' | 'payload_too_large' | 'rate_limited'
  | 'verification_unavailable' | 'http_error' | 'redirect' | 'response_too_large' | 'timeout' | 'aborted'
  | 'network_error' | 'credential_unavailable' | 'malformed_response' | 'schema_version_unsupported'
  | 'response_mismatch' | 'stale_response' | 'clock_invalid' | 'revision_store_unavailable' | 'invalidated' | 'rate_limiter_unavailable';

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

export function checkExpectation(expect: VerifyExpectation): void {
  const ok = (v: unknown) => v === undefined || (typeof v === 'string' && v.length > 0 && v.length <= 256);
  if (!isObject(expect) || typeof expect.marketplaceId !== 'string' || !expect.marketplaceId || expect.marketplaceId.length > 256) {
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

/** Normalized portable verifier protocol. The seller's implementation must enforce the same commercial checks. */
export interface LicenceVerifier {
  verify(request: VerifyRequest): Promise<VerifyResult>;
  /** Optional non-transport final check after your asynchronous IAM revalidation. */
  checkCurrent?(result: VerifyResult, request: VerifyRequest): boolean | Promise<boolean>;
}

export function checkedMinimumRevision(value: number | undefined): number {
  if (value !== undefined && (!Number.isSafeInteger(value) || value < 1)) throw new LicenChainConfigError('invalid minimumRevision');
  return value ?? 1;
}

// This metadata is retained only internally for the matching fresh response, never in the public denial or MCP error.
interface Observation {revision:number;withdrawn:boolean}
const observations = new WeakMap<VerifyResult, Observation>();
const sealedObservations = new WeakMap<VerifyResult, {observation:Observation;reference:string;evidence?:Omit<VerifiedLicence,'licenceKey'>;denial?:VerifyResult}>();
let observationSecret:Uint8Array;
const observationReference = (licenceKey:string) => licenceReference(observationSecret ??= crypto.getRandomValues(new Uint8Array(32)),'sdk-local','observation',licenceKey);
export function revisionObservation(result: VerifyResult) { return sealedObservations.get(result)?.observation; }
async function sealObservation(result:VerifyResult,licenceKey:string):Promise<void> {
  const observation=observations.get(result);
  if(!observation)return;
  const reference=await observationReference(licenceKey);
  if(result.outcome==='allowed') {
    const {licenceKey:_key,...evidence}=result.licence;
    sealedObservations.set(result,{observation,reference,evidence:structuredClone(evidence)});
  } else if(result.outcome==='denied') sealedObservations.set(result,{observation,reference,denial:structuredClone(result)});
}
/** Internal authenticated-response metadata must still match the original delivered result and captured evidence. */
export async function authenticatedObservationMatches(result:VerifyResult, licenceKey:string, captured:VerifyResult):Promise<boolean> {
  const sealed=sealedObservations.get(result);
  if(!sealed)return false;
  try {
    if(sealed.reference!==await observationReference(licenceKey))return false;
    if(sealed.evidence) {
      return sealed.observation.withdrawn===false && sealed.evidence.revision===sealed.observation.revision &&
        matchesLicenceReceipt(result,sealed.evidence,licenceKey) && matchesLicenceReceipt(captured,sealed.evidence,licenceKey);
    }
    const denial=sealed.denial;
    if(!denial||denial.outcome!=='denied')return false;
    const matches=(value:VerifyResult)=>value.outcome==='denied'&&value.reason===denial.reason&&value.field===denial.field&&
      Reflect.ownKeys(value).length===Reflect.ownKeys(denial).length&&Reflect.ownKeys(denial).every(k=>Object.hasOwn(value,k));
    return matches(result)&&matches(captured);
  } catch{return false;}
}
const evidenceTiming = new WeakMap<VerifyResult, { checkedAt: Date; validFrom: Date | null }>();
export function verificationTiming(result: VerifyResult) { return evidenceTiming.get(result); }

/** Evaluates a 200 verification body against the requested key, trusted expectations and the clock. */
export function evaluateVerifyResponse(body: unknown, licenceKey: string, expect: VerifyExpectation, now: Date, options?: VerificationPolicy): VerifyResult {
  checkExpectation(expect);
  const policy = resolveVerificationPolicy(options);
  if (parseLicenceKey(licenceKey)?.key !== licenceKey) throw new LicenChainConfigError('licenceKey must be canonical (see parseLicenceKey)');
  if (!(now instanceof Date) || !Number.isFinite(now.getTime())) return unavailable('clock_invalid');
  if (!isObject(body)) return unavailable('malformed_response');
  if (body.schemaVersion !== '1.0') {
    return unavailable(typeof body.schemaVersion === 'string' ? 'schema_version_unsupported' : 'malformed_response');
  }
  for (const [field, valid] of Object.entries(SHAPE)) {
    if (!Object.prototype.hasOwnProperty.call(body, field) || !valid(body[field])) return unavailable('malformed_response');
  }
  if (policy.strictJson && Object.keys(body).some((key) => key !== 'schemaVersion' && !Object.hasOwn(SHAPE, key))) return unavailable('malformed_response');
  const checkedAt = parseTimestamp(body.checkedAt);
  const validFrom = body.validFrom === null ? null : parseTimestamp(body.validFrom);
  const validUntil = body.validUntil === null ? null : parseTimestamp(body.validUntil);
  if (!checkedAt || validFrom === undefined || validUntil === undefined) return unavailable('malformed_response');
  if (body.licenceKey !== licenceKey) return unavailable('response_mismatch');
  const age = now.getTime() - checkedAt.getTime();
  if (age > policy.maxResponseAgeSeconds * 1000 || age < -policy.maxFutureSkewSeconds * 1000) return unavailable('stale_response');
  if (body.issued !== true) return deny('not_issued');
  const expectations: Array<[keyof VerifyExpectation, VerifyDenyReason]> = [
    ['marketplaceId', 'marketplace_mismatch'], ['productRef', 'product_mismatch'], ['assetId', 'asset_mismatch'],
    ['buyerOrganizationId', 'buyer_organization_mismatch'], ['licenceHolderId', 'licence_holder_mismatch'],
  ];
  for (const [field, reason] of expectations) {
    const expected = expect[field];
    if (expected === undefined) {
      if (policy.requireExpectedIdentityFields) return deny('evidence_missing', field);
      continue;
    }
    if (body[field] === null) return deny('evidence_missing', field);
    if (body[field] !== expected) return deny(reason);
  }
  const withTiming = (result: VerifyResult): VerifyResult => {
    evidenceTiming.set(result, { checkedAt, validFrom });
    return result;
  };
  if (body.status !== 'active') {
    const result = deny(KNOWN_STATUSES.has(body.status as string) ? (body.status as VerifyDenyReason) : 'status_unknown');
    if (['revoked','suspended','expired','not_yet_valid'].includes(body.status as string) && body.valid === false && body.revision !== null &&
      (!validFrom || !validUntil || validFrom < validUntil)) {
      observations.set(result, { revision: body.revision as number, withdrawn: body.status === 'revoked' || body.status === 'suspended' });
    }
    return withTiming(result);
  }
  if (policy.requireValidityDates && (!validFrom || !validUntil)) return withTiming(deny('evidence_missing', !validFrom ? 'validFrom' : 'validUntil'));
  if (body.valid !== true) return withTiming(deny('not_valid'));
  if (body.revision === null) return withTiming(deny('evidence_missing', 'revision'));
  if (validFrom && now < validFrom) return withTiming(deny('not_yet_valid'));
  if (validUntil && now >= validUntil) return withTiming(deny('expired'));
  const allowed: VerifyResult = {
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
  observations.set(allowed, { revision: allowed.licence.revision, withdrawn: false });
  return withTiming(allowed);
}

/** `POST /api/integrations/v1/licenses/verify`, evaluated fail-closed. Never throws for remote outcomes. */
export async function verifyLicence(config: ResolvedConfig, request: VerifyRequest): Promise<VerifyResult> {
  checkExpectation(request?.expect);
  const expect: VerifyExpectation = { marketplaceId: request.expect.marketplaceId, productRef: request.expect.productRef, assetId: request.expect.assetId, buyerOrganizationId: request.expect.buyerOrganizationId, licenceHolderId: request.expect.licenceHolderId };
  const tenant = request.tenant, signal = request.signal;
  const policy = resolveVerificationPolicy(config.verificationPolicy, request.policy);
  const minimumRevision = checkedMinimumRevision(request.minimumRevision);
  const guard = config.revisionProtection;
  if (guard && (typeof tenant !== 'string' || !tenant)) throw new LicenChainConfigError('tenant required for revision protection');
  const parsed = parseLicenceKey(request.licenceKey);
  if (!parsed) return deny('invalid_licence_key');
  if (policy.requireExpectedIdentityFields) {
    for (const field of ['marketplaceId', 'productRef', 'assetId', 'buyerOrganizationId', 'licenceHolderId'] as const) {
      if (expect[field] === undefined) return deny('evidence_missing', field);
    }
  }
  let reference: string | undefined;
  try {
    if (guard) reference = await licenceReference(guard.referenceSecret, guard.environment, tenant!, parsed.key);
  } catch { return unavailable('revision_store_unavailable'); }
  const result = await send(config, 'POST', VERIFY_PATH, { body: { licenceKey: parsed.key }, signal,
    reserveAttempt: config.rateLimiter ? () => config.rateLimiter!.reserve() : undefined, strictUtf8: policy.strictJson });
  let now: Date;
  try { now = config.now(); } catch { return unavailable('clock_invalid'); }
  switch (result.kind) {
    case 'rate_limiter_unavailable': return unavailable('rate_limiter_unavailable');
    case 'rate_limited': return unavailable('rate_limited');
    case 'credential': return unavailable('credential_unavailable');
    case 'timeout': return unavailable('timeout');
    case 'aborted': return unavailable('aborted');
    case 'network': return unavailable('network_error');
    case 'redirect': return unavailable('redirect', { httpStatus: result.status });
    case 'too_large': return unavailable('response_too_large', { httpStatus: result.status });
    default: break;
  }
  const json = policy.strictJson ? parseStrictJson(result.text) : parseJson(result.text);
  if (result.status === 200) {
    const evaluated = evaluateVerifyResponse(json, parsed.key, expect, now, policy);
    const observation = observations.get(evaluated);
    if (observation && guard && reference) {
      try {
        const accepted = await guard.store.observe(reference, observation.revision, observation.withdrawn, minimumRevision);
        if (evaluated.outcome === 'allowed' && (accepted !== true || await guard.store.check(reference, observation.revision, minimumRevision) !== true)) return deny('revision_rejected');
      } catch { return unavailable('revision_store_unavailable'); }
    }
    if (evaluated.outcome === 'allowed' && evaluated.licence.revision < minimumRevision) return deny('revision_rejected');
    if (evaluated.outcome === 'allowed') {
      if (signal?.aborted) return unavailable('aborted');
      let at: Date;
      try { at = config.now(); } catch { return unavailable('clock_invalid'); }
      const refreshed = evaluateVerifyResponse(json, parsed.key, expect, at, policy);
      if (refreshed.outcome !== 'allowed') return refreshed;
    }
    try { await sealObservation(evaluated,parsed.key); } catch { return unavailable('revision_store_unavailable'); }
    return evaluated;
  }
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

/** Verify evidence remains bound to the request and current clock, without another network call. */
export function currentLicenceEvidence(result: VerifyResult, request: VerifyRequest, now: Date, options?: VerificationPolicy): boolean {
  if (result.outcome !== 'allowed' || result.reason !== 'active' || !result.licence || !(now instanceof Date) || !Number.isFinite(now.getTime()) || request.signal?.aborted) return false;
  checkExpectation(request.expect);
  const policy = resolveVerificationPolicy(options, request.policy), minimum = checkedMinimumRevision(request.minimumRevision);
  const licence = result.licence;
  if (licence.status !== 'active' || licence.licenceKey !== parseLicenceKey(request.licenceKey)?.key ||
    !Number.isSafeInteger(licence.revision) || licence.revision < minimum || typeof licence.marketplaceId !== 'string' ||
    typeof licence.transactionId !== 'string' ||
    [licence.productRef,licence.assetId,licence.buyerOrganizationId,licence.licenceHolderId].some(v=>v!==null && typeof v!=='string')) return false;
  for (const field of ['marketplaceId','productRef','assetId','buyerOrganizationId','licenceHolderId'] as const) {
    const expected = request.expect[field];
    if (expected !== undefined ? licence[field] !== expected : policy.requireExpectedIdentityFields) return false;
  }
  const timestamp = (d: unknown) => d instanceof Date && Number.isFinite(d.getTime());
  if (!timestamp(licence.checkedAt) ||
    [licence.validFrom, licence.validUntil].some(d => d !== null && !timestamp(d)) ||
    (policy.requireValidityDates && (!licence.validFrom || !licence.validUntil))) return false;
  const age = now.getTime() - licence.checkedAt.getTime();
  return age >= -policy.maxFutureSkewSeconds * 1000 && age <= policy.maxResponseAgeSeconds * 1000 &&
    (!licence.validFrom || licence.validFrom.getTime() <= now.getTime()) &&
    (!licence.validUntil || licence.validUntil.getTime() > now.getTime());
}

export async function currentRevision(result: VerifyResult, request: VerifyRequest, config: ResolvedConfig): Promise<boolean> {
  if (result.outcome !== 'allowed') return false;
  try {
    if (!currentLicenceEvidence(result, request, config.now(), config.verificationPolicy)) return false;
    const guard = config.revisionProtection;
    if (guard) {
      const reference = await licenceReference(guard.referenceSecret, guard.environment, request.tenant!, request.licenceKey);
      if (await guard.store.check(reference, result.licence.revision, request.minimumRevision) !== true) return false;
    }
    return currentLicenceEvidence(result, request, config.now(), config.verificationPolicy);
  } catch { return false; }
}

/** Canonical SDK evidence only: custom verifier fields are not forwarded to Seller authorization callbacks. */
export function canonicalLicenceEvidence(result: VerifyResult, request: VerifyRequest, now: Date, options?: VerificationPolicy): Extract<VerifyResult,{outcome:'allowed'}> | undefined {
  try {
    if (result.outcome !== 'allowed' || result.reason !== 'active' || !result.licence) return undefined;
    const source = result.licence;
    const date = (d: Date) => new Date(Date.prototype.getTime.call(d));
    const licence: VerifiedLicence = {
      licenceKey: source.licenceKey, status: source.status, marketplaceId: source.marketplaceId, productRef: source.productRef,
      assetId: source.assetId, transactionId: source.transactionId, buyerOrganizationId: source.buyerOrganizationId,
      licenceHolderId: source.licenceHolderId, validFrom: source.validFrom === null ? null : date(source.validFrom),
      validUntil: source.validUntil === null ? null : date(source.validUntil), revision: source.revision, checkedAt: date(source.checkedAt),
    };
    const canonical = { outcome:'allowed', reason:'active', licence } as const;
    return currentLicenceEvidence(canonical, request, now, options) ? canonical : undefined;
  } catch { return undefined; }
}

const canonicalLicenceFields = [
  'licenceKey','status','marketplaceId','productRef','assetId','transactionId','buyerOrganizationId','licenceHolderId',
  'validFrom','validUntil','revision','checkedAt',
] as const;

/** A returned receipt is valid only for the exact original object and unchanged canonical evidence, not a mutable replacement. */
export function matchesLicenceReceipt(result: VerifyResult, evidence: Omit<VerifiedLicence,'licenceKey'>, licenceKey: string, fromCache?: boolean): boolean {
  function exactKeys(v: object, keys: readonly string[]): boolean {
    const actual = Reflect.ownKeys(v);
    return actual.length === keys.length && keys.every(k=>Object.hasOwn(v,k));
  }
  try {
    if (result.outcome !== 'allowed' || result.reason !== 'active' || !result.licence ||
        !exactKeys(result, fromCache === undefined ? ['outcome','reason','licence'] : ['outcome','reason','licence','fromCache']) ||
        (fromCache !== undefined && (result as VerifyResult & {fromCache:boolean}).fromCache !== fromCache) ||
        !exactKeys(result.licence,canonicalLicenceFields) || result.licence.licenceKey !== licenceKey) return false;
    return canonicalLicenceFields.every(field=>{
      if (field==='licenceKey') return true;
      const actual=result.licence[field], stored=evidence[field];
      if (stored instanceof Date) return actual instanceof Date && Reflect.ownKeys(actual).length===0 && Date.prototype.getTime.call(actual)===stored.getTime();
      return actual===stored;
    });
  } catch { return false; }
}
