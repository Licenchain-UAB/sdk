/**
 * Node.js adapter for `@licenchain/sdk`: Connect/Express-style middleware for licence-protected routes and a
 * `node:http` receiver for signed `licence.issued` webhooks. Thin glue only; all HTTP, verification and signature
 * logic lives in the SDK. Your IAM resolves the caller and the trusted licence mapping; this adapter never does.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  createLicenceIssuedHandler, LicenChainConfigError, MAX_WEBHOOK_BYTES,
  type LicenceIssuedHandlerOptions, type LicenChainClient, type VerifiedLicence, type VerifyExpectation, type VerifyResult,
} from '@licenchain/sdk';

/** What your IAM resolved for this request: the licence and the trusted expectation from YOUR records. */
export interface LicenceSubject { licenceKey: string; expect: VerifyExpectation }

export interface LicenceGuardOptions<Req extends IncomingMessage> {
  client: LicenChainClient;
  /** Authenticate with your IAM (e.g. after your auth middleware) and look up the licence; null answers 401. */
  resolve: (req: Req) => Promise<LicenceSubject | null> | LicenceSubject | null;
  onDenied?: (result: Extract<VerifyResult, { outcome: 'denied' }>, req: Req, res: ServerResponse) => void | Promise<void>;
  onUnavailable?: (result: Extract<VerifyResult, { outcome: 'unavailable' }>, req: Req, res: ServerResponse) => void | Promise<void>;
  /** Told why a request answered 503 without a LicenChain verdict (`config_error`: a bad record or expectation). */
  onError?: (code: 'config_error' | 'guard_failed') => void;
}

type Next = (error?: unknown) => void;

function sendJson(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  if (res.headersSent) return;
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'private, no-store', ...headers });
  res.end(JSON.stringify(body));
}

/**
 * Middleware `(req, res, next)`: calls `next()` only for an `allowed` licence, with `req.licence` set and the response
 * marked `private, no-store`; denial answers 403, unavailability 503 and a missing subject 401. Never calls `next()`
 * on failure, so a forgotten error handler cannot grant access.
 */
export function licenceGuard<Req extends IncomingMessage & { licence?: VerifiedLicence }>(options: LicenceGuardOptions<Req>) {
  if (typeof options?.resolve !== 'function' || typeof options.client?.verifyLicence !== 'function') {
    throw new LicenChainConfigError('licenceGuard needs client and resolve(req)');
  }
  return async (req: Req, res: ServerResponse, next: Next): Promise<void> => {
    let allowed = false;
    try {
      const subject = await options.resolve(req);
      if (!subject) return sendJson(res, 401, { error: 'unauthenticated' }, { 'WWW-Authenticate': 'Bearer' });
      const result = await options.client.verifyLicence({ licenceKey: subject.licenceKey, expect: subject.expect });
      if (result.outcome === 'allowed') {
        if (res.headersSent) { res.destroy(); return; } // cannot mark the response private: never serve it
        req.licence = result.licence;
        res.setHeader('Cache-Control', 'private, no-store');
        allowed = true;
      } else if (result.outcome === 'denied') {
        return options.onDenied ? await options.onDenied(result, req, res) : sendJson(res, 403, { error: 'licence_denied', reason: result.reason });
      } else {
        if (options.onUnavailable) return await options.onUnavailable(result, req, res);
        return sendJson(res, 503, { error: 'licence_check_unavailable' }, result.retryAfterSeconds ? { 'Retry-After': String(result.retryAfterSeconds) } : {});
      }
    } catch (error) {
      // A failing resolver or configuration error never grants access and never leaks details.
      try { options.onError?.(error instanceof LicenChainConfigError ? 'config_error' : 'guard_failed'); } catch { /* ignored */ }
      if (!res.headersSent) return sendJson(res, 503, { error: 'licence_check_unavailable' });
      res.destroy(); // never leave the request hanging
      return;
    }
    if (allowed) next(); // outside the try: downstream errors are not licence-check failures
  };
}

/** Reads the raw body with a hard limit; null when too large, undefined when unavailable (already consumed, aborted). */
async function readRaw(req: IncomingMessage): Promise<Uint8Array<ArrayBuffer> | null | undefined> {
  if (req.readableEnded || (req as { body?: unknown }).body !== undefined) return undefined; // a body parser ran first
  const declared = Number(req.headers['content-length']);
  if (Number.isFinite(declared) && declared > MAX_WEBHOOK_BYTES) return null;
  const chunks: Buffer[] = [];
  let total = 0;
  try {
    for await (const chunk of req) {
      total += (chunk as Buffer).byteLength;
      if (total > MAX_WEBHOOK_BYTES) { req.resume(); return null; }
      chunks.push(chunk as Buffer);
    }
  } catch {
    return undefined;
  }
  return new Uint8Array(Buffer.concat(chunks));
}

/**
 * `(req, res) => Promise<void>` receiver for signed `licence.issued` webhooks using the SDK's durable-accept handler.
 * Mount it BEFORE any JSON body parser: the signature covers the exact raw bytes.
 */
export function licenceIssuedNodeHandler(options: LicenceIssuedHandlerOptions): (req: IncomingMessage, res: ServerResponse) => Promise<void> {
  const handle = createLicenceIssuedHandler(options);
  return async (req, res) => {
    try {
      // Any other method (including TRACE, which fetch's Request rejects) is answered here.
      if (req.method !== 'POST') return sendJson(res, 405, { error: 'method_not_allowed' }, { Allow: 'POST' });
      const raw = await readRaw(req);
      if (raw === null) return sendJson(res, 413, { error: 'payload_too_large' });
      if (raw === undefined) return sendJson(res, 503, { error: 'temporarily_unavailable', retryable: true });
      const headers = new Headers();
      for (const [name, value] of Object.entries(req.headers)) {
        if (typeof value === 'string') headers.set(name, value);
        else if (Array.isArray(value)) for (const v of value) headers.append(name, v);
      }
      const response = await handle(new Request('http://localhost/', { method: 'POST', headers, body: raw }));
      const out: Record<string, string | string[]> = Object.fromEntries(response.headers);
      const cookies = response.headers.getSetCookie();
      if (cookies.length) out['set-cookie'] = cookies;
      res.writeHead(response.status, out);
      res.end(Buffer.from(await response.arrayBuffer()));
    } catch {
      // Never an unhandled rejection (which would crash a plain node:http server); LicenChain retries a 503.
      if (!res.headersSent) sendJson(res, 503, { error: 'temporarily_unavailable', retryable: true });
      else res.destroy();
    }
  };
}
