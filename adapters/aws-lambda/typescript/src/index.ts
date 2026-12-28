/**
 * AWS Lambda adapter for `@licenchain/sdk` (API Gateway HTTP API v2 and Function URL events). Thin glue only: HTTP,
 * verification and signatures live in the SDK. Your IAM (e.g. a JWT authorizer) authenticates the caller, your records
 * supply the licence and expectation, and your policy hook (seats, roles) makes the final decision.
 */
import {
  createLicenceIssuedHandler, LicenChainConfigError, MAX_WEBHOOK_BYTES,
  type LicenceIssuedHandlerOptions, type LicenChainClient, type VerifiedLicence, type VerifyExpectation,
} from '@licenchain/sdk';

/** The parts of an API Gateway v2 / Function URL event this adapter reads. */
export interface HttpEventV2 {
  headers?: Record<string, string | undefined>;
  body?: string | null;
  isBase64Encoded?: boolean;
  requestContext?: { http?: { method?: string }; authorizer?: unknown };
  [key: string]: unknown;
}

export interface HttpResultV2 {
  statusCode: number;
  headers?: Record<string, string>;
  multiValueHeaders?: Record<string, string[]>;
  body?: string;
  isBase64Encoded?: boolean;
}

const CACHE_HEADERS = new Set(['cache-control', 'cdn-cache-control', 'cloudflare-cdn-cache-control', 'surrogate-control', 'expires']);
const withoutCacheHeaders = <V>(headers: Record<string, V> | undefined) =>
  Object.fromEntries(Object.entries(headers ?? {}).filter(([name]) => !CACHE_HEADERS.has(name.toLowerCase())));

/** Licence-gated responses are never cacheable by shared caches, whatever shape the handler returned. */
function privateResult(response: unknown): HttpResultV2 {
  const shaped = typeof response === 'object' && response !== null && 'statusCode' in response
    ? response as HttpResultV2
    // Payload format 2.0 inference: a non-response value becomes the 200 body.
    : { statusCode: 200, headers: { 'Content-Type': typeof response === 'string' ? 'text/plain' : 'application/json' },
      body: typeof response === 'string' ? response : JSON.stringify(response) };
  const out: HttpResultV2 = { ...shaped, headers: { ...withoutCacheHeaders(shaped.headers), 'Cache-Control': 'private, no-store' } };
  if (shaped.multiValueHeaders) out.multiValueHeaders = { ...withoutCacheHeaders(shaped.multiValueHeaders), 'Cache-Control': ['private, no-store'] };
  return out;
}

/** What your IAM resolved: the licence and the trusted expectation from YOUR records. */
export interface LicenceSubject { licenceKey: string; expect: VerifyExpectation }

export interface ProtectOptions<E extends HttpEventV2> {
  client: LicenChainClient;
  resolve: (event: E) => Promise<LicenceSubject | null> | LicenceSubject | null;
  /** Your policy (local seat checks, roles, tool permissions). Only `true` lets the handler run. */
  authorize?: (licence: VerifiedLicence, event: E) => Promise<boolean> | boolean;
}

const PRIVATE = { 'Content-Type': 'application/json', 'Cache-Control': 'private, no-store' };
const result = (statusCode: number, body: unknown, headers: Record<string, string> = {}): HttpResultV2 =>
  ({ statusCode, headers: { ...PRIVATE, ...headers }, body: JSON.stringify(body) });

/**
 * Wraps a handler `(event, context, licence)`: it runs only for an `allowed` licence that your `authorize` accepts.
 * 401 without a subject, 403 on denial or policy refusal, 503 on unavailability or any resolver/config error.
 */
export function withLicence<E extends HttpEventV2, C>(
  options: ProtectOptions<E>,
  handler: (event: E, context: C, licence: VerifiedLicence) => Promise<HttpResultV2 | unknown> | HttpResultV2 | unknown,
): (event: E, context: C) => Promise<HttpResultV2> {
  if (typeof options?.resolve !== 'function' || typeof options.client?.verifyLicence !== 'function'
    || (options.authorize !== undefined && typeof options.authorize !== 'function')) {
    throw new LicenChainConfigError('withLicence needs client, resolve(event) and an optional authorize(licence, event)');
  }
  return async (event, context) => {
    let licence: VerifiedLicence;
    try {
      const subject = await options.resolve(event);
      if (!subject) return result(401, { error: 'unauthenticated' }, { 'WWW-Authenticate': 'Bearer' });
      const verified = await options.client.verifyLicence({ licenceKey: subject.licenceKey, expect: subject.expect });
      if (verified.outcome === 'denied') return result(403, { error: 'licence_denied', reason: verified.reason });
      if (verified.outcome !== 'allowed') {
        return result(503, { error: 'licence_check_unavailable' }, verified.retryAfterSeconds ? { 'Retry-After': String(verified.retryAfterSeconds) } : {});
      }
      if (options.authorize && (await options.authorize(verified.licence, event)) !== true) return result(403, { error: 'not_authorized' });
      licence = verified.licence;
    } catch {
      return result(503, { error: 'licence_check_unavailable' }); // IAM down, bad record or config: never access
    }
    return privateResult(await handler(event, context, licence));
  };
}

/**
 * A cached secret provider (e.g. Secrets Manager). Wire `invalidateOnUnauthorized` to the SDK's 401 hook, not
 * manual `invalidate`: the first 401 allows one next-request refresh and subsequent 401s cannot invalidate
 * again during the per-provider cooldown (default 60 seconds). A current fetch is shared, even during invalidation.
 * TTL and failure backoff are independent of this cooldown. Failed or timed-out fetches never serve a stale key.
 */
export function cachedSecret(
  fetchSecret: () => Promise<string>, ttlMs = 300_000, failureBackoffMs = 5_000, fetchTimeoutMs = 5_000,
  unauthorizedRefreshMs = 60_000,
): (() => Promise<string>) & { invalidate(): void; invalidateOnUnauthorized(): void } {
  if (typeof fetchSecret !== 'function' || !(ttlMs > 0 && ttlMs <= 3_600_000) || !(failureBackoffMs >= 0 && failureBackoffMs <= 300_000)
    || !(fetchTimeoutMs > 0 && fetchTimeoutMs <= 60_000) || !(unauthorizedRefreshMs >= 1_000 && unauthorizedRefreshMs <= 3_600_000)) {
    throw new LicenChainConfigError('fetchSecret must be a function; ttlMs (0, 3600000], failureBackoffMs [0, 300000], fetchTimeoutMs (0, 60000], unauthorizedRefreshMs [1000, 3600000]');
  }
  let cached: string | undefined;
  let inFlight: Promise<string> | undefined;
  let expires = 0;
  let failedUntil = 0;
  let nextUnauthorizedRefresh = -Infinity;
  let unauthorizedRefreshPending = false;
  const provider = () => {
    if (inFlight) return inFlight;
    const now = performance.now(); // wall-clock adjustments must never bypass the cooldown or backoff
    if (cached !== undefined && now < expires) return Promise.resolve(cached);
    if (now < failedUntil) return Promise.reject(new Error('secret store recently failed'));
    if (unauthorizedRefreshPending) { // start the cooldown on the actual read, not an idle interval before it
      unauthorizedRefreshPending = false; nextUnauthorizedRefresh = now + unauthorizedRefreshMs;
    }
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error('secret fetch timed out')), fetchTimeoutMs); });
    // Promise.resolve().then: a synchronous throw is a rejection too, never a reason to keep a stale value.
    const pending = Promise.race([Promise.resolve().then(fetchSecret), timeout]).finally(() => clearTimeout(timer));
    inFlight = pending;
    pending.then((secret) => {
      cached = secret; expires = performance.now() + ttlMs; failedUntil = 0; inFlight = undefined;
    }, () => {
      cached = undefined; failedUntil = performance.now() + failureBackoffMs; inFlight = undefined;
    });
    return pending;
  };
  const invalidate = () => { cached = undefined; }; // an explicit operator action, not the SDK callback
  const invalidateOnUnauthorized = () => {
    const now = performance.now();
    if (unauthorizedRefreshPending || now < nextUnauthorizedRefresh) return;
    if (inFlight) { nextUnauthorizedRefresh = now + unauthorizedRefreshMs; return; } // share the fresh read
    unauthorizedRefreshPending = true;
    invalidate();
  };
  return Object.assign(provider, { invalidate, invalidateOnUnauthorized });
}

function rawBody(event: HttpEventV2): Uint8Array<ArrayBuffer> | null | undefined {
  if (event.body === undefined || event.body === null) return new Uint8Array();
  if (typeof event.body !== 'string') return undefined;
  if (!event.isBase64Encoded) return new TextEncoder().encode(event.body);
  if (event.body.length > Math.ceil(MAX_WEBHOOK_BYTES / 3) * 4) return null;
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(event.body) || event.body.length % 4 !== 0) return undefined;
  return Uint8Array.from(atob(event.body), (c) => c.charCodeAt(0));
}

/** Lambda handler for signed `licence.issued` webhooks on the SDK's durable-accept handler (exact body, base64 aware). */
export function licenceIssuedLambda(options: LicenceIssuedHandlerOptions): (event: HttpEventV2) => Promise<HttpResultV2> {
  const handle = createLicenceIssuedHandler(options);
  return async (event) => {
    try {
      const method = event.requestContext?.http?.method ?? (typeof event.httpMethod === 'string' ? event.httpMethod : 'GET');
      if (method !== 'POST') return result(405, { error: 'method_not_allowed' }, { Allow: 'POST' });
      const raw = rawBody(event);
      if (raw === null) return result(413, { error: 'payload_too_large' });
      if (raw === undefined) return result(503, { error: 'temporarily_unavailable', retryable: true });
      const headers = new Headers();
      for (const [name, value] of Object.entries(event.headers ?? {})) if (typeof value === 'string') headers.set(name, value);
      const response = await handle(new Request('https://lambda.invalid/', { method: 'POST', headers, body: raw }));
      return { statusCode: response.status, headers: Object.fromEntries(response.headers), body: await response.text() };
    } catch {
      return result(503, { error: 'temporarily_unavailable', retryable: true }); // LicenChain retries
    }
  };
}
