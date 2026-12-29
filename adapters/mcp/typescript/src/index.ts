/**
 * MCP server middleware for `@licenchain/sdk`: licence-protected tools for the official TypeScript MCP SDK
 * (`McpServer.registerTool` / `tool` callbacks). Structural types only, so it works with any SDK version that passes a
 * `RequestHandlerExtra` as the callback's last argument; no runtime dependency on the MCP SDK.
 *
 * Every call: your IAM (the `authInfo` your transport verified for THIS request) identifies the caller, your records
 * supply the licence and expectation, LicenChain verifies, and your `authorize` policy decides per tool. Failures are
 * tool results with `isError: true` and a short code; the tool body never runs.
 */
import { canonicalLicenceEvidence, LicenChainConfigError, currentLicenceEvidence, resolveVerificationPolicy, type LicenceVerifier, type VerifyResult, type VerifyRequest, type VerifiedLicence, type VerifyExpectation, type VerificationPolicy } from '@licenchain/sdk';

/** The `authInfo` the MCP SDK attaches to a request after your bearer-token verification (structural). */
export interface AuthInfoLike { token: string; clientId: string; scopes: string[]; expiresAt?: number; extra?: Record<string, unknown> }
/** The handler's last argument (`RequestHandlerExtra` in the MCP SDK), structurally. */
export interface ToolExtraLike { authInfo?: AuthInfoLike; signal?: AbortSignal; [key: string]: unknown }
// A type alias (not an interface) so it is assignable to the SDK's open `CallToolResult` type.
export type ToolErrorResult = { content: { type: 'text'; text: string }[]; isError: true };

/** What your IAM resolved: the licence and the trusted expectation from YOUR records (never from tool arguments). */
export interface LicenceSubject {
  licenceKey: string;
  expect: VerifyExpectation;
  tenant?: string;
  minimumRevision?: number;
  credentialVersion?: string;
  policy?: VerificationPolicy;
  /** Optional non-secret, seller-controlled identity/binding version used when revalidating IAM. */
  binding?: string;
}

export interface ProtectToolOptions {
  /** Legacy SDK client; use verifier for the normalized protocol (including CachedVerifier). */
  client?: { verifyLicence(request: VerifyRequest): Promise<VerifyResult>; verify?(request:VerifyRequest):Promise<VerifyResult>; checkCurrent?(result:VerifyResult,request:VerifyRequest): boolean|Promise<boolean> };
  verifier?: LicenceVerifier;
  toolName: string;
  resolve: (extra: ToolExtraLike) => Promise<LicenceSubject | null> | LicenceSubject | null;
  /** Your per-tool policy (roles, seats, tool permissions). Only `true` lets the tool run. */
  preAuthorize?: (subject: Readonly<LicenceSubject>, toolName: string, extra: ToolExtraLike) => Promise<boolean> | boolean;
  postAuthorize?: (subject: Readonly<LicenceSubject>, licence: VerifiedLicence, toolName: string, extra: ToolExtraLike) => Promise<boolean> | boolean;
  errorPolicy?: 'codes' | 'generic';
  authorize?: (licence: VerifiedLicence, toolName: string, extra: ToolExtraLike) => Promise<boolean> | boolean;
}

/** A `resolve` mapping the request's verified `authInfo` (per HTTP request in the MCP SDK) to the licence in your records. */
export function authInfoResolver(lookup: (authInfo: AuthInfoLike) => Promise<LicenceSubject | null> | LicenceSubject | null): ProtectToolOptions['resolve'] {
  if (typeof lookup !== 'function') throw new LicenChainConfigError('lookup(authInfo) must be a function');
  return (extra) => (extra?.authInfo && typeof extra.authInfo.token === 'string' ? lookup(extra.authInfo) : null);
}

const refusal = (code: string): ToolErrorResult => ({ content: [{ type: 'text', text: code }], isError: true });
const safeDenials = new Set(['invalid_licence_key','licence_not_found','not_issued','not_valid','status_unknown',
  'suspended','revoked','expired','not_yet_valid','unverified','marketplace_mismatch','product_mismatch','asset_mismatch',
  'buyer_organization_mismatch','licence_holder_mismatch','evidence_missing','revision_rejected']);
function snapshot(subject: LicenceSubject): Readonly<LicenceSubject> {
  if (!subject || typeof subject.licenceKey!=='string' || !subject.licenceKey ||
      [subject.tenant,subject.credentialVersion,subject.binding].some(v=>v!==undefined&&(typeof v!=='string'||!v)) ||
      (subject.minimumRevision!==undefined&&(!Number.isSafeInteger(subject.minimumRevision)||subject.minimumRevision<1))) {
    throw new LicenChainConfigError('invalid trusted licence binding');
  }
  const expect = Object.freeze({marketplaceId: subject.expect.marketplaceId,productRef:subject.expect.productRef,
    assetId:subject.expect.assetId,buyerOrganizationId:subject.expect.buyerOrganizationId,licenceHolderId:subject.expect.licenceHolderId});
  const policy = subject.policy === undefined ? undefined : Object.freeze(resolveVerificationPolicy(subject.policy));
  return Object.freeze({ licenceKey: subject.licenceKey, expect, tenant: subject.tenant, minimumRevision: subject.minimumRevision,
    credentialVersion: subject.credentialVersion, policy, binding: subject.binding });
}
function sameBinding(a: Readonly<LicenceSubject>, b: Readonly<LicenceSubject>): boolean {
  const key = (s: Readonly<LicenceSubject>) => JSON.stringify([s.licenceKey, s.tenant, s.minimumRevision, s.credentialVersion,
    s.expect.marketplaceId, s.expect.productRef, s.expect.assetId, s.expect.buyerOrganizationId, s.expect.licenceHolderId,
    s.policy, s.binding]);
  return key(a) === key(b);
}

/**
 * Wraps a tool callback (`(args, extra)` or `(extra)`); the extra is its last argument. The callback runs only for an
 * `allowed` licence that `authorize` accepts; otherwise the result is an error with `unauthenticated`,
 * `licence_denied: <reason>`, `not_authorized` or `licence_check_unavailable` (also for any resolver/config error).
 */
export function protectTool<Args extends unknown[], R>(
  options: ProtectToolOptions,
  handler: (...args: Args) => R | Promise<R>,
): (...args: Args) => Promise<R | ToolErrorResult> {
  if (!options || (options.client === undefined) === (options.verifier === undefined) ||
    (options.client !== undefined && typeof options.client?.verifyLicence !== 'function') ||
    (options.verifier !== undefined && typeof options.verifier?.verify !== 'function') ||
    typeof options.resolve !== 'function' || typeof options.toolName !== 'string' || !options.toolName ||
    [options.authorize, options.preAuthorize, options.postAuthorize].some((hook) => hook !== undefined && typeof hook !== 'function') ||
    (options.errorPolicy !== undefined && options.errorPolicy !== 'codes' && options.errorPolicy !== 'generic') || typeof handler !== 'function') {
    throw new LicenChainConfigError('protectTool needs a client or verifier, toolName, resolve(extra), optional policy hooks and a tool callback');
  }
  // Copied now: later changes to the options object cannot alter this tool's policy.
  const { client, verifier, toolName, resolve, authorize, preAuthorize, postAuthorize, errorPolicy } = options;
  const verify = verifier ? verifier.verify.bind(verifier) : client!.verifyLicence.bind(client);
  const normalized = verifier ? verifier.verify.bind(verifier) : typeof client?.verify==='function' ? client.verify.bind(client) : undefined;
  const checker = verifier ?? client!;
  const checkCurrent = checker.checkCurrent?.bind(checker);
  const refuse = (code: string) => refusal(errorPolicy === 'generic' ? 'access_denied' : code);
  const configuredEnhancement = !!(verifier || preAuthorize || postAuthorize);
  return async (...args) => {
    const last = args[args.length - 1];
    const extra: ToolExtraLike = typeof last === 'object' && last !== null ? last as ToolExtraLike : {};
    const aborted = () => extra.signal?.aborted === true;
    try {
      if (aborted()) return refuse('not_authorized');
      const resolved = await resolve(extra);
      if (!resolved) return refuse('unauthenticated');
      const subject = snapshot(resolved);
      const enhanced = configuredEnhancement || [subject.tenant,subject.minimumRevision,subject.credentialVersion,subject.policy,subject.binding].some(v=>v!==undefined);
      if (preAuthorize && (await preAuthorize(subject, toolName, extra)) !== true) return refuse('not_authorized');
      if (aborted()) return refuse('not_authorized');
      const request: VerifyRequest = Object.freeze({ licenceKey: subject.licenceKey, expect: subject.expect,
        ...(enhanced ? {tenant:subject.tenant,minimumRevision:subject.minimumRevision,credentialVersion:subject.credentialVersion,policy:subject.policy}:{}),
        ...(extra.signal ? {signal:extra.signal}:{}) });
      if (enhanced && !normalized) return refuse('licence_check_unavailable');
      const result = await (enhanced ? normalized! : verify)(request);
      if (result.outcome === 'denied') return refuse(safeDenials.has(result.reason) ? `licence_denied: ${result.reason}` : 'licence_denied: not_valid');
      if (result.outcome !== 'allowed' || !result.licence) return refuse('licence_check_unavailable');
      // Validate and capture allowlisted commercial evidence before invoking any asynchronous Seller IAM callback.
      const evidence = enhanced ? canonicalLicenceEvidence(result,request,new Date()) : result;
      if (!evidence || evidence.outcome !== 'allowed') return refuse('licence_check_unavailable');
      if (enhanced) {
        const updated = await resolve(extra);
        if (!updated || !sameBinding(subject, snapshot(updated))) return refuse('not_authorized');
      }
      if (preAuthorize && !postAuthorize && (await preAuthorize(subject, toolName, extra)) !== true) return refuse('not_authorized');
      if (postAuthorize && (await postAuthorize(subject, structuredClone(evidence.licence), toolName, extra)) !== true) return refuse('not_authorized');
      if (authorize && (await authorize(structuredClone(evidence.licence), toolName, extra)) !== true) return refuse('not_authorized');
      if (enhanced) {
        const updated = await resolve(extra);
        if (!updated || !sameBinding(subject, snapshot(updated))) return refuse('not_authorized');
      }
      if (enhanced) {
        if (checkCurrent && (await checkCurrent(result,request)) !== true) return refuse('licence_check_unavailable');
        // A custom hook is a supplementary check, never an escape hatch from the SDK's own commercial policy.
        const final = canonicalLicenceEvidence(result,request,new Date());
        if (!currentLicenceEvidence(evidence,request,new Date()) || !final ||
            JSON.stringify(final.licence)!==JSON.stringify(evidence.licence)) return refuse('licence_check_unavailable');
      }
      if (aborted()) return refuse('not_authorized');
    } catch {
      return refuse('licence_check_unavailable'); // IAM down, bad record or config: never details
    }
    return handler(...args);
  };
}
