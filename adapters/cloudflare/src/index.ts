/**
 * Cloudflare Workers / Pages adapter for `@licenchain/sdk`. Thin glue only: all HTTP, verification and signature logic
 * lives in the SDK. Your IAM resolves the caller and the trusted licence mapping; this adapter never does.
 */
import {
  createLicenceIssuedHandler, createLicenChainClient, LicenChainConfigError,
  type ClientOptions, type LicenceIssuedDecision, type LicenceIssuedEvent, type LicenceIssuedExpectation,
  type LicenChainClient, type VerifiedLicence, type VerifyExpectation, type VerifyResult,
} from '@licenchain/sdk';

/** Bindings read by the helpers below. Keep secrets in Worker secrets (`wrangler secret put`), never in vars. */
export interface LicenChainEnv {
  LICENCHAIN_API_KEY?: string;
  LICENCHAIN_BASE_URL?: string;
  LICENCHAIN_WEBHOOK_SECRET?: string;
  /** Optional second secret during rotation. */
  LICENCHAIN_WEBHOOK_SECRET_PREVIOUS?: string;
}

export interface ExecutionContextLike { waitUntil(promise: Promise<unknown>): void }

const PRIVATE = 'private, no-store';
const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': PRIVATE, ...headers } });

/** A client from Worker bindings. Throws LicenChainConfigError when a binding is missing or invalid (fail closed). */
export function licenChainClientFromEnv(env: LicenChainEnv, options: Omit<ClientOptions, 'baseUrl' | 'apiKey'> = {}): LicenChainClient {
  if (!env?.LICENCHAIN_BASE_URL || !env.LICENCHAIN_API_KEY) throw new LicenChainConfigError('LICENCHAIN_BASE_URL and LICENCHAIN_API_KEY bindings are required');
  return createLicenChainClient({ ...options, baseUrl: env.LICENCHAIN_BASE_URL, apiKey: env.LICENCHAIN_API_KEY });
}

/** What your IAM resolved for this request: the licence and the trusted expectation from YOUR records. */
export interface LicenceSubject { licenceKey: string; expect: VerifyExpectation }

export interface ProtectOptions<Env extends LicenChainEnv> {
  /** Authenticate the caller with your IAM and look up their licence; return null to answer 401. Never trust client input as the expectation. */
  resolve: (request: Request, env: Env) => Promise<LicenceSubject | null> | LicenceSubject | null;
  client?: (env: Env) => LicenChainClient;
  /** Business denial (revoked, expired, mismatch ...). Default: 403 with the reason code. */
  onDenied?: (result: Extract<VerifyResult, { outcome: 'denied' }>, request: Request) => Response;
  /** Technical unavailability (timeout, LicenChain 5xx, bad credentials ...). Default: 503, never allowed. */
  onUnavailable?: (result: Extract<VerifyResult, { outcome: 'unavailable' }>, request: Request) => Response;
}

const CDN_CACHE_HEADERS = ['CDN-Cache-Control', 'Cloudflare-CDN-Cache-Control', 'Surrogate-Control'];

/**
 * Shared caches must never store licence-gated responses (content or denial pages). Keeps the handler's own
 * `Cache-Control` only when it is plainly `private` (not `private="field"`) and never `public`/`s-maxage`; always
 * drops CDN-targeted cache headers and varies on the caller's credentials so a browser cache is per user.
 */
function privateResponse(response: Response): Response {
  const copy = new Response(response.body, response);
  const cacheControl = copy.headers.get('cache-control') ?? '';
  const plainlyPrivate = /(^|,)\s*private\s*(,|$)/i.test(cacheControl) && !/\b(public|s-maxage)\b/i.test(cacheControl);
  if (!plainlyPrivate) copy.headers.set('Cache-Control', PRIVATE);
  for (const name of CDN_CACHE_HEADERS) copy.headers.delete(name);
  copy.headers.append('Vary', 'Authorization, Cookie');
  return copy;
}

async function decide<Env extends LicenChainEnv>(options: ProtectOptions<Env>, request: Request, env: Env): Promise<Response | VerifiedLicence> {
  try {
    const outcome = await check(options, request, env);
    return outcome instanceof Response ? privateResponse(outcome) : outcome;
  } catch {
    // IAM down, invalid record or expectation: never an uncaught exception (which could fall through to an origin
    // with passThroughOnException) and never access.
    return json(503, { error: 'licence_check_unavailable' });
  }
}

async function check<Env extends LicenChainEnv>(options: ProtectOptions<Env>, request: Request, env: Env): Promise<Response | VerifiedLicence> {
  const subject = await options.resolve(request, env);
  if (!subject) return json(401, { error: 'unauthenticated' }, { 'WWW-Authenticate': 'Bearer' });
  let client: LicenChainClient;
  try {
    client = options.client ? options.client(env) : licenChainClientFromEnv(env);
  } catch {
    return json(503, { error: 'licence_check_unavailable' }); // misconfigured bindings never grant access
  }
  const result = await client.verifyLicence({ licenceKey: subject.licenceKey, expect: subject.expect, signal: request.signal });
  if (result.outcome === 'allowed') return result.licence;
  if (result.outcome === 'denied') return options.onDenied ? options.onDenied(result, request) : json(403, { error: 'licence_denied', reason: result.reason });
  if (options.onUnavailable) return options.onUnavailable(result, request);
  const retry: Record<string, string> = result.retryAfterSeconds ? { 'Retry-After': String(result.retryAfterSeconds) } : {};
  return json(503, { error: 'licence_check_unavailable' }, retry);
}

/** Wraps a Worker `fetch` handler: the handler runs only for an `allowed` licence; denial and unavailability fail closed. */
export function withLicence<Env extends LicenChainEnv>(
  options: ProtectOptions<Env>,
  handler: (request: Request, env: Env, ctx: ExecutionContextLike, licence: VerifiedLicence) => Promise<Response> | Response,
): (request: Request, env: Env, ctx: ExecutionContextLike) => Promise<Response> {
  if (typeof options?.resolve !== 'function') throw new LicenChainConfigError('resolve(request, env) must authenticate the caller');
  return async (request, env, ctx) => {
    const outcome = await decide(options, request, env);
    return outcome instanceof Response ? outcome : privateResponse(await handler(request, env, ctx, outcome));
  };
}

/** Minimal Pages Functions context (see `PagesFunction` in @cloudflare/workers-types). */
export interface PagesContextLike<Env> { request: Request; env: Env; next(): Promise<Response>; data: Record<string, unknown> }

/** Pages Functions middleware (`functions/_middleware.ts`): continues only for an `allowed` licence, exposed as `data.licence`. */
export function licencePagesMiddleware<Env extends LicenChainEnv>(options: ProtectOptions<Env>): (context: PagesContextLike<Env>) => Promise<Response> {
  if (typeof options?.resolve !== 'function') throw new LicenChainConfigError('resolve(request, env) must authenticate the caller');
  return async (context) => {
    const outcome = await decide(options, context.request, context.env);
    if (outcome instanceof Response) return outcome;
    context.data.licence = outcome;
    return privateResponse(await context.next());
  };
}

export interface WebhookOptions<Env extends LicenChainEnv> {
  /** From your configuration, not from the event. */
  expect: LicenceIssuedExpectation | ((env: Env) => LicenceIssuedExpectation);
  /** Store the event durably (e.g. D1 with UNIQUE eventId), then decide. Only then is LicenChain acknowledged. */
  accept: (event: LicenceIssuedEvent, env: Env, ctx: ExecutionContextLike) => Promise<LicenceIssuedDecision>;
  onError?: (code: 'accept_failed') => void;
}

/** A `licence.issued` receiver using `LICENCHAIN_WEBHOOK_SECRET` (and `_PREVIOUS` during rotation). */
export function licenceIssuedWebhook<Env extends LicenChainEnv>(options: WebhookOptions<Env>): (request: Request, env: Env, ctx: ExecutionContextLike) => Promise<Response> {
  if (typeof options?.accept !== 'function') throw new LicenChainConfigError('accept(event, env, ctx) must durably store the event');
  return async (request, env, ctx) => {
    // A leftover, unusable previous secret must not stop deliveries signed with the current one.
    const previous = env?.LICENCHAIN_WEBHOOK_SECRET_PREVIOUS;
    const secrets = [env?.LICENCHAIN_WEBHOOK_SECRET, typeof previous === 'string' && previous.length >= 16 ? previous : undefined]
      .filter((s): s is string => typeof s === 'string' && s.length > 0);
    let handle: (request: Request) => Promise<Response>;
    try {
      handle = createLicenceIssuedHandler({
        secrets, expect: typeof options.expect === 'function' ? options.expect(env) : options.expect,
        accept: (event) => options.accept(event, env, ctx), ...(options.onError ? { onError: options.onError } : {}),
      });
    } catch {
      // Missing or invalid secret binding is our configuration problem: answer 503 so LicenChain retries until fixed.
      return json(503, { error: 'temporarily_unavailable', retryable: true });
    }
    return handle(request);
  };
}
