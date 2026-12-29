import { LicenChainConfigError } from './config.ts';
import { parseLicenceKey } from './licence-key.ts';
import { authenticatedObservationMatches, canonicalLicenceEvidence, checkExpectation, checkedMinimumRevision, currentLicenceEvidence, matchesLicenceReceipt, revisionObservation, verificationTiming, type LicenceVerifier, type VerifiedLicence, type VerifyRequest, type VerifyResult } from './verify.ts';
import { resolveVerificationPolicy, type VerificationPolicy } from './verification-policy.ts';
import { checkedReferenceSecret, licenceReference, resolvedRevisionProtection, type ReferenceSecret, type RevisionProtection } from './verification-controls.ts';
import { registerVerifierContext, verifierContext } from './verifier-context.ts';

export const MAX_POSITIVE_TTL_SECONDS = 60;
export const MAX_NEGATIVE_TTL_SECONDS = 10;

export interface VerifyCacheOptions {
  environment: string;
  positiveTtlSeconds?: number;
  negativeTtlSeconds?: number;
  maxEntries?: number;
  now?: () => Date;
  /** Optional keyed reference for entries, otherwise a random per-instance key (never persisted). */
  referenceSecret?: ReferenceSecret;
  verificationPolicy?: VerificationPolicy;
  revisionProtection?: RevisionProtection;
  /** Trusted epoch of the Seller credential, not the credential itself. Change this or invalidate on rotation. */
  credentialVersion?: string;
}

export interface CachedVerifyRequest extends VerifyRequest { tenant: string }
export type CachedVerifyResult = VerifyResult & { fromCache: boolean };
export interface CachedVerifier extends LicenceVerifier {
  verifyLicence(request: CachedVerifyRequest): Promise<CachedVerifyResult>;
  clear(): void;
  invalidate(): void;
}

type CompatibleVerifier = LicenceVerifier | { verifyLicence(request: VerifyRequest): Promise<VerifyResult> };
type StoredResult = Exclude<VerifyResult, { outcome: 'allowed' }> |
  { outcome: 'allowed'; reason: 'active'; licence: Omit<VerifiedLicence, 'licenceKey'> };
const inRange = (value: number, min: number, max: number) => Number.isFinite(value) && value >= min && value <= max;

const safeDenials = new Set(['invalid_licence_key','licence_not_found','not_issued','not_valid','status_unknown','suspended','revoked',
  'expired','not_yet_valid','unverified','marketplace_mismatch','product_mismatch','asset_mismatch','buyer_organization_mismatch','licence_holder_mismatch','evidence_missing','revision_rejected']);
const safeUnavailable = new Set(['unauthorized','verification_disabled','invalid_request','payload_too_large','rate_limited','verification_unavailable',
  'http_error','redirect','response_too_large','timeout','aborted','network_error','credential_unavailable','malformed_response',
  'schema_version_unsupported','response_mismatch','stale_response','clock_invalid','revision_store_unavailable','invalidated','rate_limiter_unavailable']);
const safeFields = new Set(['marketplaceId','productRef','assetId','buyerOrganizationId','licenceHolderId','revision','validFrom','validUntil']);
function storeResult(result: VerifyResult): StoredResult {
  if (result.outcome === 'denied') return { outcome: 'denied', reason: safeDenials.has(result.reason) ? result.reason : 'not_valid', ...(result.field && safeFields.has(result.field) ? {field:result.field} : {}) };
  if (result.outcome === 'unavailable') return { outcome: 'unavailable',
    reason: safeUnavailable.has(result.reason) ? result.reason : 'verification_unavailable',
    ...(typeof result.httpStatus === 'number' && Number.isInteger(result.httpStatus) && result.httpStatus>=100 && result.httpStatus<=599 ? {httpStatus:result.httpStatus}:{}),
    ...(typeof result.retryAfterSeconds === 'number' && Number.isInteger(result.retryAfterSeconds) && result.retryAfterSeconds>=0 && result.retryAfterSeconds<=3600 ? {retryAfterSeconds:result.retryAfterSeconds}:{}) };
  if (result.outcome !== 'allowed' || result.reason !== 'active') return {outcome:'unavailable',reason:'malformed_response'};
  const l = result.licence;
  return { outcome: 'allowed', reason: 'active', licence: { status:'active', marketplaceId:l.marketplaceId, productRef:l.productRef,
    assetId:l.assetId, transactionId:l.transactionId, buyerOrganizationId:l.buyerOrganizationId, licenceHolderId:l.licenceHolderId,
    validFrom:structuredClone(l.validFrom), validUntil:structuredClone(l.validUntil), revision:l.revision, checkedAt:structuredClone(l.checkedAt) } };
}
function materialize(result: StoredResult, licenceKey: string): VerifyResult {
  return result.outcome === 'allowed'
    ? { outcome: 'allowed', reason: 'active', licence: { ...structuredClone(result.licence), licenceKey } }
    : structuredClone(result);
}
const invalidated: CachedVerifyResult = { outcome: 'unavailable', reason: 'invalidated', fromCache: false };
const stateUnavailable: CachedVerifyResult = { outcome: 'unavailable', reason: 'revision_store_unavailable', fromCache: false };

/** Opt-in bounded LRU: never shares a decision across environments, tenants, policies, credential versions or expectations.
 * Freshness starts at the authoritative checkedAt, not insertion. Cache hit checks the persistent guard again where configured.
 * A clear/invalidate during any asynchronous verification makes that call fail closed, not merely avoid caching.
 */
export function createCachedVerifier(client: CompatibleVerifier, options: VerifyCacheOptions): CachedVerifier {
  const positive = options?.positiveTtlSeconds ?? 30, negative = options?.negativeTtlSeconds ?? 5;
  const maxEntries = options?.maxEntries ?? 1000;
  if ((!client || (!('verify' in client && typeof client.verify === 'function') && !('verifyLicence' in client && typeof client.verifyLicence === 'function'))) ||
    typeof options?.environment !== 'string' || !options.environment || !inRange(positive, 1, MAX_POSITIVE_TTL_SECONDS)
    || !inRange(negative, 0, MAX_NEGATIVE_TTL_SECONDS) || !Number.isInteger(maxEntries) || !inRange(maxEntries, 1, 100_000)) {
    throw new LicenChainConfigError('invalid cached verifier configuration');
  }
  const context = verifierContext(client), explicitGuard = resolvedRevisionProtection(options.revisionProtection);
  const guard = context?.revisionProtection ?? explicitGuard;
  if ((guard && guard.environment !== options.environment) || (context?.revisionProtection && explicitGuard)) {
    throw new LicenChainConfigError('cache must use the existing client revision protection and its environment');
  }
  const environment = options.environment;
  const referenceSecret = checkedReferenceSecret(options.referenceSecret ?? crypto.getRandomValues(new Uint8Array(32)));
  const basePolicy = resolveVerificationPolicy(context?.policy, options.verificationPolicy);
  const credentialVersion = options.credentialVersion;
  if (credentialVersion !== undefined && (typeof credentialVersion !== 'string' || !credentialVersion)) throw new LicenChainConfigError('invalid credentialVersion');
  const now = options.now ?? (() => new Date());
  const monotonic = () => performance.now();
  function wallTime(): number { try { const value=now(); return value instanceof Date ? Date.prototype.getTime.call(value) : Number.NaN; } catch { return Number.NaN; } }
  const entries = new Map<string, { result: StoredResult; insertedAt: number; expiresAt: number; insertedMono: number; maxAgeMs: number; scopeRef: string }>();
  let generation = 0;
  let callSequence = 0;
  // Changing the credential epoch while a check is active invalidates old outstanding approvals. Customers
  // with independent credential sets use independent cache instances; clear() is also explicit rotation control.
  const scopes = new Map<string, {version: string | null; sequence: number}>();
  const receipts = new WeakMap<VerifyResult, { generation: number; key: string; scopeRef: string; result: StoredResult; guardRef?: string; hitExpiry?: number; hitMonoExpiry?: number; viewFromCache?:boolean }>();
  const cacheKey = (ref: string, request: VerifyRequest, policy: VerificationPolicy, version: string | null, minimum: number) => JSON.stringify([ref,
    request.expect.marketplaceId, request.expect.productRef ?? null, request.expect.assetId ?? null, request.expect.buyerOrganizationId ?? null,
    request.expect.licenceHolderId ?? null, policy, version, minimum]);
  const normalized = 'verify' in client && typeof client.verify === 'function';
  const verify = normalized ? (client as LicenceVerifier).verify.bind(client) :
    (client as {verifyLicence: (request: VerifyRequest) => Promise<VerifyResult>}).verifyLicence.bind(client);

  const cache: CachedVerifier = {
    async verifyLicence(request) {
      if (typeof request?.tenant !== 'string' || !request.tenant) throw new LicenChainConfigError('tenant must identify your own tenant');
      checkExpectation(request.expect);
      const tenant = request.tenant, licenceKey = parseLicenceKey(request.licenceKey)?.key;
      if (!licenceKey) return { outcome: 'denied', reason: 'invalid_licence_key', fromCache: false };
      const expect = { marketplaceId:request.expect.marketplaceId, productRef:request.expect.productRef, assetId:request.expect.assetId, buyerOrganizationId:request.expect.buyerOrganizationId, licenceHolderId:request.expect.licenceHolderId };
      const policy = resolveVerificationPolicy(basePolicy, request.policy);
      const version = request.credentialVersion ?? credentialVersion ?? null;
      if (version !== null && (typeof version !== 'string' || !version)) throw new LicenChainConfigError('invalid credentialVersion');
      const minimumRevision = checkedMinimumRevision(request.minimumRevision), signal = request.signal;
      if (!normalized && (JSON.stringify(policy)!==JSON.stringify(resolveVerificationPolicy()) || minimumRevision!==1)) {
        // The compatibility-only method may ignore strict raw response policy/minimum-revision guarantees.
        return {outcome:'unavailable',reason:'verification_unavailable',fromCache:false};
      }
      let started = generation;
      const sequence = ++callSequence;
      const stale = () => started !== generation || signal?.aborted === true;
      if (stale()) return invalidated;
      let key: string, ref: string, guardRef: string | undefined;
      try {
        ref = await licenceReference(referenceSecret, environment, tenant, licenceKey);
        guardRef = guard ? await licenceReference(guard.referenceSecret, environment, tenant, licenceKey) : undefined;
        key = cacheKey(ref, { licenceKey, expect }, policy, version, minimumRevision);
      } catch { return stateUnavailable; }
      if (stale()) return invalidated;
      const previous = scopes.get(ref);
      if (previous && previous.version !== version) {
        if (previous.sequence > sequence) return invalidated;
        generation++;
        started = generation;
        for (const [k, entry] of entries) if (entry.scopeRef === ref) entries.delete(k);
      }
      // Only track active/recent cache scopes; evicting an epoch invalidates outstanding receipts, not permissions.
      scopes.delete(ref);
      scopes.set(ref, {version, sequence: Math.max(previous?.sequence ?? 0, sequence)});
      if (scopes.size > maxEntries) {
        scopes.delete(scopes.keys().next().value as string);
        generation++;
        started = generation;
      }
      const deliver = (stored: StoredResult, fromCache: boolean): CachedVerifyResult => {
        const response = { ...materialize(stored, licenceKey), fromCache };
        if (response.outcome === 'allowed') receipts.set(response, { generation:started, key, scopeRef:ref, result:stored, guardRef, viewFromCache:fromCache, hitExpiry:fromCache ? entries.get(key)?.expiresAt : undefined, hitMonoExpiry:fromCache ? (entries.get(key)?.insertedMono ?? 0)+(entries.get(key)?.maxAgeMs ?? 0) : undefined });
        return response;
      };
      const hit = entries.get(key), wall = wallTime();
      if (!Number.isFinite(wall)) return {outcome:'unavailable',reason:'clock_invalid',fromCache:false};
      if (hit && wall >= hit.insertedAt && wall < hit.expiresAt && monotonic() - hit.insertedMono <= hit.maxAgeMs) {
        if (hit.result.outcome === 'allowed' && guard && guardRef) {
          try {
            if (await guard.store.check(guardRef, hit.result.licence.revision, minimumRevision) !== true) {
              entries.delete(key);
              return { outcome: 'denied', reason: 'revision_rejected', fromCache: false };
            }
          } catch { return stateUnavailable; }
        }
        // Reconfirm both generation and entry identity after any asynchronous store read.
        const finalWall = wallTime();
        if (stale() || entries.get(key) !== hit || !(finalWall >= hit.insertedAt && finalWall < hit.expiresAt) || monotonic() - hit.insertedMono > hit.maxAgeMs) return invalidated;
        entries.delete(key);
        entries.set(key, hit);
        return deliver(hit.result,true);
      }
      entries.delete(key);
      if (stale()) return invalidated;
      let result: VerifyResult;
      try { result = await verify({ licenceKey, expect, tenant, minimumRevision, policy, credentialVersion: version ?? undefined, signal }); }
      catch { return { outcome: 'unavailable', reason: 'verification_unavailable', fromCache: false }; }
      if (stale()) return invalidated;
      try {
        if (!result || typeof result!=='object' || !['allowed','denied','unavailable'].includes(result.outcome) || typeof result.reason!=='string') {
          return {outcome:'unavailable',reason:'malformed_response',fromCache:false};
        }
        const original=result, observation=revisionObservation(original), timing=verificationTiming(original);
        if (result.outcome==='allowed') {
          const sampled=wallTime();
          if(!Number.isFinite(sampled))return {outcome:'unavailable',reason:'clock_invalid',fromCache:false};
          const canonical=canonicalLicenceEvidence(result,{licenceKey,expect,tenant,minimumRevision,policy,signal},new Date(sampled),policy);
          if(!canonical)return {outcome:'unavailable',reason:'response_mismatch',fromCache:false};
          result=canonical;
        } else result=storeResult(result) as VerifyResult;
        if(observation && !(await authenticatedObservationMatches(original,licenceKey,result))) {
          return {outcome:'unavailable',reason:'response_mismatch',fromCache:false};
        }
        if(stale())return invalidated;
        // A cache without a durable guard still cannot retain other warm approvals or older in-flight results
        // after this matching fresh revocation. Durable high-water protection is an explicit opt-in.
        if (observation?.withdrawn) {
          generation++;
          for (const [k, entry] of entries) if (entry.scopeRef === ref) entries.delete(k);
          // Current response is already a denial; other outstanding calls fail closed.
          started = generation;
        }
        if (guard && guardRef) {
          try {
            // Existing standard client already atomically observed the evidence; check it again on the way out.
            if (!context?.revisionProtection) {
              if (observation) {
                const accepted = await guard.store.observe(guardRef, observation.revision, observation.withdrawn, minimumRevision);
                if (result.outcome === 'allowed' && accepted !== true) return { outcome: 'denied', reason: 'revision_rejected', fromCache: false };
              } else if (result.outcome === 'allowed' && await guard.store.observe(guardRef, result.licence.revision, false, minimumRevision) !== true) {
                return { outcome: 'denied', reason: 'revision_rejected', fromCache: false };
              }
            }
            if (result.outcome === 'allowed' && await guard.store.check(guardRef, result.licence.revision, minimumRevision) !== true) {
              return { outcome: 'denied', reason: 'revision_rejected', fromCache: false };
            }
          } catch { return stateUnavailable; }
        }
        if (stale()) return invalidated;
        const at = wallTime();
        let expiresAt = Number.NaN, maxAgeMs = 0;
        if (result.outcome === 'allowed') {
          if (!Number.isFinite(at)) return { outcome: 'unavailable', reason: 'clock_invalid', fromCache: false };
          const licence = result.licence;
          if (result.licence.licenceKey !== licenceKey || result.licence.status !== 'active' || !Number.isSafeInteger(result.licence.revision) || result.licence.revision < minimumRevision ||
            (Object.entries(expect) as [keyof typeof expect,string|undefined][]).some(([field, value]) => value !== undefined && licence[field] !== value) ||
            (policy.requireExpectedIdentityFields && Object.values(expect).some(value => value === undefined))) {
            return { outcome: 'denied', reason: 'revision_rejected', fromCache: false };
          }
          const checkedAt = result.licence.checkedAt instanceof Date ? result.licence.checkedAt.getTime() : Number.NaN, age = at - checkedAt;
          if (!Number.isFinite(checkedAt) || age < -policy.maxFutureSkewSeconds * 1000 || age > policy.maxResponseAgeSeconds * 1000 ||
            (policy.requireValidityDates && (!result.licence.validFrom || !result.licence.validUntil)) ||
            [result.licence.validFrom, result.licence.validUntil].some(d => d !== null && (!(d instanceof Date) || !Number.isFinite(d.getTime())))) {
            return { outcome: 'unavailable', reason: 'stale_response', fromCache: false };
          }
          if (result.licence.validFrom && at < result.licence.validFrom.getTime()) return { outcome: 'denied', reason: 'not_yet_valid', fromCache: false };
          if (result.licence.validUntil && at >= result.licence.validUntil.getTime()) return { outcome: 'denied', reason: 'expired', fromCache: false };
          maxAgeMs = Math.min(positive, policy.maxResponseAgeSeconds) * 1000;
          expiresAt = Math.min(at, checkedAt) + maxAgeMs;
          if (result.licence.validUntil) expiresAt = Math.min(expiresAt, result.licence.validUntil.getTime());
        } else if (result.outcome === 'denied' && result.reason !== 'revision_rejected') {
          maxAgeMs = Math.min(negative, policy.maxResponseAgeSeconds) * 1000;
          expiresAt = Math.min(at, timing?.checkedAt.getTime() ?? at) + maxAgeMs;
          if (timing?.validFrom && timing.validFrom.getTime() > at) expiresAt = Math.min(expiresAt,timing.validFrom.getTime());
        }
        if (expiresAt > at) {
          entries.set(key, { result: storeResult(result), insertedAt: at, expiresAt, insertedMono: monotonic(), maxAgeMs, scopeRef: ref });
          while (entries.size > maxEntries) entries.delete(entries.keys().next().value as string);
        }
        return deliver(storeResult(result),false);
      } catch {
        // A seller-defined verifier can return hostile getters or malformed shape; no exception details escape.
        return {outcome:'unavailable',reason:'malformed_response',fromCache:false};
      }
    },
    async verify(request) {
      const response = await cache.verifyLicence(request as CachedVerifyRequest);
      const { fromCache: _cache, ...result } = response;
      const receipt = receipts.get(response);
      if (receipt) receipts.set(result,{...receipt,viewFromCache:undefined});
      return result;
    },
    async checkCurrent(result, request) {
      const receipt = receipts.get(result);
      if (!receipt || receipt.generation !== generation || receipt.result.outcome !== 'allowed') return false;
      try {
        const policy = resolveVerificationPolicy(basePolicy, request.policy), version = request.credentialVersion ?? credentialVersion ?? null;
        const minimum = checkedMinimumRevision(request.minimumRevision);
        const tenant=request.tenant;
        const ref = await licenceReference(referenceSecret, environment, tenant!, request.licenceKey);
        const key=parseLicenceKey(request.licenceKey)?.key;
        if(!key||!matchesLicenceReceipt(result,receipt.result.licence,key,receipt.viewFromCache)) return false;
        const evidence = materialize(receipt.result,key);
        if (ref !== receipt.scopeRef || scopes.get(ref)?.version !== version ||
          cacheKey(ref,request,policy,version,minimum) !== receipt.key || receipt.generation !== generation ||
          !currentLicenceEvidence(evidence,request,now(),policy) || (receipt.hitExpiry !== undefined && wallTime() >= receipt.hitExpiry) ||
          (receipt.hitMonoExpiry !== undefined && monotonic() > receipt.hitMonoExpiry)) return false;
        if (guard && receipt.guardRef && await guard.store.check(receipt.guardRef, receipt.result.licence.revision, minimum) !== true) return false;
        return tenant===request.tenant && receipt.generation === generation && cacheKey(ref,request,resolveVerificationPolicy(basePolicy,request.policy),request.credentialVersion??credentialVersion??null,checkedMinimumRevision(request.minimumRevision))===receipt.key &&
          parseLicenceKey(request.licenceKey)?.key===key && matchesLicenceReceipt(result,receipt.result.licence,key,receipt.viewFromCache) && currentLicenceEvidence(evidence,request,now(),policy) &&
          (receipt.hitExpiry===undefined || wallTime()<receipt.hitExpiry) && (receipt.hitMonoExpiry===undefined || monotonic()<=receipt.hitMonoExpiry);
      } catch { return false; }
    },
    clear() { generation += 1; entries.clear(); scopes.clear(); },
    invalidate() { cache.clear(); },
  };
  registerVerifierContext(cache, { policy: basePolicy, revisionProtection: guard });
  return cache;
}
