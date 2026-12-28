import { resolveConfig, type ClientOptions } from './config.ts';
import {
  getLicensingRequestStatus, type LicensingRequestStatusOptions, type LicensingRequestStatusResult,
} from './request-status.ts';
import {
  createLicensingRequest, type CreateLicensingRequestOptions, type CreateLicensingRequestResult, type LicensingRequestInput,
} from './requests.ts';
import { verifyLicence, type VerifyRequest, type VerifyResult } from './verify.ts';

export { LicenChainConfigError, SDK_VERSION, type ApiKeySource, type ClientOptions } from './config.ts';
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
  CHECKED_AT_MAX_AGE_MS, CHECKED_AT_MAX_FUTURE_MS, evaluateVerifyResponse, VERIFY_PATH,
  type VerifiedLicence, type VerifyDenyReason, type VerifyExpectation, type VerifyRequest, type VerifyResult,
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
export function createLicenChainClient(options: ClientOptions): LicenChainClient {
  const config = resolveConfig(options);
  return {
    verifyLicence: (request) => verifyLicence(config, request),
    createLicensingRequest: (input, options) => createLicensingRequest(config, input, options),
    getLicensingRequestStatus: (requestId, options) => getLicensingRequestStatus(config, requestId, options),
  };
}
