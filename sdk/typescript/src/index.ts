import { resolveConfig, type ClientOptions } from './config.ts';
import {
  getLicensingRequestStatus, type LicensingRequestStatusOptions, type LicensingRequestStatusResult,
} from './request-status.ts';
import {
  createLicensingRequest, type CreateLicensingRequestOptions, type CreateLicensingRequestResult, type LicensingRequestInput,
} from './requests.ts';
import { licenceReference } from './verification-controls.ts';
import { parseLicenceKey } from './licence-key.ts';
import { resolveVerificationPolicy } from './verification-policy.ts';
import { registerVerifierContext } from './verifier-context.ts';
import { currentRevision, matchesLicenceReceipt, verifyLicence, type VerifiedLicence, type VerifyRequest, type VerifyResult } from './verify.ts';

export { LicenChainConfigError, SDK_VERSION, type ApiKeySource, type ClientOptions } from './config.ts';
export { STRICT_VERIFICATION_POLICY, resolveVerificationPolicy, type VerificationPolicy } from './verification-policy.ts';
export { licenceReference, FixedWindowRateLimiter, InMemoryRevisionStore, SQLiteRevisionStore,
  type RevisionProtection, type RevisionStore, type VerifyRateLimiter, type SQLiteDatabase, type ReferenceSecret } from './verification-controls.ts';
export { licenceFingerprint, parseLicenceKey, type LicenceKeyParts } from './licence-key.ts';
export {
  type LicensingRequestState, type LicensingRequestStatus, type LicensingRequestStatusOptions, type LicensingRequestStatusResult,
  type StatusUnavailableReason,
} from './request-status.ts';
export {
  IDEMPOTENCY_KEY_PATTERN, idempotencyKeyForOrder, LICENSING_REQUESTS_PATH, newIdempotencyKey, REQUEST_ID_PATTERN,
  validateLicensingRequest, type CreateLicensingRequestOptions, type CreateLicensingRequestResult, type CreateUnknownReason,
  type FieldError, type LicensingRequestCreated, type LicensingRequestInput,
} from './requests.ts';
export {
  createCachedVerifier, MAX_NEGATIVE_TTL_SECONDS, MAX_POSITIVE_TTL_SECONDS,
  type CachedVerifier, type CachedVerifyRequest, type CachedVerifyResult, type VerifyCacheOptions,
} from './verify-cache.ts';
export {
  CHECKED_AT_MAX_AGE_MS, CHECKED_AT_MAX_FUTURE_MS, canonicalLicenceEvidence, currentLicenceEvidence, evaluateVerifyResponse, VERIFY_PATH,
  type LicenceVerifier, type VerifiedLicence, type VerifyDenyReason, type VerifyExpectation, type VerifyRequest, type VerifyResult,
  type VerifyUnavailableReason,
} from './verify.ts';
export {
  LICENCE_ISSUED_EVENT_ID_PREFIX, LICENCE_ISSUED_EVENT_TYPE, MAX_WEBHOOK_BYTES, verifyLicenceIssuedWebhook, verifyWebhookSignature, WEBHOOK_TOLERANCE_SECONDS,
  type IssuedTerms, type LicenceIssuedEvent, type LicenceIssuedExpectation, type LicenceIssuedVerification, type VerifyLicenceIssuedOptions,
  type VerifyWebhookSignatureOptions, type WebhookSignatureError, type WebhookSignatureVerification,
} from './webhook.ts';
export {
  classifyDelivery, createLicenceIssuedHandler, licenceIssuedAck, MAX_ACK_BYTES, webhookConflict, webhookError, webhookRetryLater,
  type LicenceIssuedDecision, type LicenceIssuedHandlerOptions, type StoredDelivery,
} from './webhook-handler.ts';

export interface LicenChainClient {
  /** Verifies a licence for the Seller's trusted expectations. Resolves `allowed`, `denied` or `unavailable`. */
  verifyLicence(request: VerifyRequest): Promise<VerifyResult>;
  /**
   * Creates a Licensing Request once per order. Never retries implicitly: on `unknown`, retry later with the same
   * idempotency key and identical input (or reconcile via Request Status); never issue a new key for the same order.
   */
  createLicensingRequest(input: LicensingRequestInput, options: CreateLicensingRequestOptions): Promise<CreateLicensingRequestResult>;
  /** Reads a Licensing Request's status (for polling with backoff and for reconciling `unknown` creations). */
  getLicensingRequestStatus(requestId: string, options?: LicensingRequestStatusOptions): Promise<LicensingRequestStatusResult>;
}

/** Server-side LicenChain client. Validates configuration eagerly; never logs credentials or licence keys. */
export function createLicenChainClient(options: ClientOptions): LicenChainClient & import('./verify.ts').LicenceVerifier {
  const config = resolveConfig(options);
  const receipts = new WeakMap<VerifyResult, { evidence: Omit<VerifiedLicence,'licenceKey'>; binding: string; reference: string }>();
  let receiptSecret:Uint8Array;
  const receiptReference = (key:string) => licenceReference(receiptSecret ??= crypto.getRandomValues(new Uint8Array(32)),config.origin,'receipt',key);
  const binding = (request: VerifyRequest) => JSON.stringify([request.tenant,request.credentialVersion,request.minimumRevision??1,
    resolveVerificationPolicy(config.verificationPolicy,request.policy),request.expect.marketplaceId,request.expect.productRef,
    request.expect.assetId,request.expect.buyerOrganizationId,request.expect.licenceHolderId]);
  const check = async (request: VerifyRequest) => {
    let initial: string;
    try { initial=binding(request); } catch { return verifyLicence(config,request); }
    const result = await verifyLicence(config, request);
    if (result.outcome === 'allowed') {
      try {
        const {licenceKey,...evidence}=result.licence;
        receipts.set(result,{evidence:structuredClone(evidence),binding:initial,reference:await receiptReference(licenceKey)});
      } catch { /* the original verified decision remains valid; a receipt cannot be reused without its reference */ }
    }
    return result;
  };
  const client: LicenChainClient & import('./verify.ts').LicenceVerifier = {
    verify: check,
    verifyLicence: check,
    checkCurrent: async (result, request) => {
      const receipt = receipts.get(result);
      try {
        const key=parseLicenceKey(request.licenceKey)?.key;
        if (!receipt || !key || receipt.binding!==binding(request) || receipt.reference!==await receiptReference(key) ||
            !matchesLicenceReceipt(result,receipt.evidence,key)) return false;
        const evidence:VerifyResult={outcome:'allowed',reason:'active',licence:{...structuredClone(receipt.evidence),licenceKey:key}};
        const current=await currentRevision(evidence,request,config);
        return current && receipt.binding===binding(request) && matchesLicenceReceipt(result,receipt.evidence,key);
      } catch {return false;}
    },
    createLicensingRequest: (input, options) => createLicensingRequest(config, input, options),
    getLicensingRequestStatus: (requestId, options) => getLicensingRequestStatus(config, requestId, options),
  };
  registerVerifierContext(client, {policy: config.verificationPolicy, revisionProtection: config.revisionProtection});
  return client;
}
