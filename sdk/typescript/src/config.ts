import { resolveVerificationPolicy, type VerificationPolicy } from './verification-policy.ts';
import { resolvedRevisionProtection, type RevisionProtection, type VerifyRateLimiter } from './verification-controls.ts';

/** Configuration errors are programmer errors: they throw at construction, never at request time. */
export class LicenChainConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'LicenChainConfigError';
  }
}

/** A Seller API key, or a provider that reads it from a secret store (called per request; cache it yourself). */
export type ApiKeySource = string | (() => string | Promise<string>);

export interface ClientOptions {
  /** Base URL LicenChain issued to you, e.g. `https://sandbox.licenchain.io`. HTTPS only, no path or credentials. */
  baseUrl: string;
  /** Seller API key (Bearer). Server-side only: never expose it to browsers, AI prompts or agents. */
  apiKey: ApiKeySource;
  /** `fetch` implementation; defaults to the platform's global `fetch` (Node.js 20+, Workers, Lambda). */
  fetch?: typeof fetch;
  /** Per-request timeout in milliseconds (default 5000, 1..30000). */
  timeoutMs?: number;
  /** Largest accepted response body in bytes (default 16384, max 1048576). */
  maxResponseBytes?: number;
  /** Called after a 401 so a secret provider can re-read a rotated key. Never receives the key. */
  onUnauthorized?: () => void;
  /** Allows plain `http://` only for `localhost`/`127.0.0.1`/`[::1]` (local stubs and tests). Default false. */
  allowInsecureLoopback?: boolean;
  /** Clock used for freshness and validity checks (tests). */
  now?: () => Date;
  verificationPolicy?: VerificationPolicy;
  revisionProtection?: RevisionProtection;
  rateLimiter?: VerifyRateLimiter;
}

export interface ResolvedConfig {
  origin: string;
  apiKey: ApiKeySource;
  fetch: typeof fetch;
  timeoutMs: number;
  maxResponseBytes: number;
  onUnauthorized: (() => void) | undefined;
  now: () => Date;
  verificationPolicy: Required<VerificationPolicy>;
  revisionProtection?: RevisionProtection;
  rateLimiter?: VerifyRateLimiter;
}

export const SDK_VERSION = '1.0.1';
const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);

function bounded(value: number | undefined, fallback: number, min: number, max: number, name: string): number {
  if (value === undefined) return fallback;
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new LicenChainConfigError(`${name} must be an integer between ${min} and ${max}`);
  }
  return value;
}

export function resolveConfig(options: ClientOptions): ResolvedConfig {
  if (!options || typeof options !== 'object') throw new LicenChainConfigError('options are required');
  let url: URL;
  try {
    url = new URL(options.baseUrl);
  } catch {
    throw new LicenChainConfigError('baseUrl must be an absolute URL');
  }
  const loopback = url.protocol === 'http:' && options.allowInsecureLoopback === true && LOOPBACK.has(url.hostname);
  if (url.protocol !== 'https:' && !loopback) throw new LicenChainConfigError('baseUrl must use https');
  if (url.username || url.password) throw new LicenChainConfigError('baseUrl must not contain credentials');
  if ((url.pathname !== '/' && url.pathname !== '') || url.search || url.hash) {
    throw new LicenChainConfigError('baseUrl must be an origin without path, query or fragment');
  }
  if (typeof options.apiKey === 'string') checkApiKey(options.apiKey);
  else if (typeof options.apiKey !== 'function') throw new LicenChainConfigError('apiKey must be a string or a provider function');
  const fetchImpl = options.fetch ?? globalThis.fetch;
  if (typeof fetchImpl !== 'function') throw new LicenChainConfigError('no fetch implementation available');
  if (options.rateLimiter !== undefined && typeof options.rateLimiter?.reserve !== 'function') throw new LicenChainConfigError('invalid Verify rate limiter');
  return {
    verificationPolicy: resolveVerificationPolicy(options.verificationPolicy),
    revisionProtection: resolvedRevisionProtection(options.revisionProtection),
    rateLimiter: options.rateLimiter,
    origin: url.origin,
    apiKey: options.apiKey,
    // Never call the platform fetch as a method of this object: workerd throws "Illegal invocation".
    fetch: ((input: RequestInfo | URL, init?: RequestInit) => fetchImpl(input, init)) as typeof fetch,
    timeoutMs: bounded(options.timeoutMs, 5000, 1, 30000, 'timeoutMs'),
    maxResponseBytes: bounded(options.maxResponseBytes, 16384, 1024, 1048576, 'maxResponseBytes'),
    onUnauthorized: options.onUnauthorized,
    now: options.now ?? (() => new Date()),
  };
}

/** Rejects empty, whitespace-containing or implausibly short/long keys (never echoes the value). */
export function checkApiKey(key: unknown): string {
  if (typeof key !== 'string' || !/^[\x21-\x7E]{16,512}$/.test(key)) {
    throw new LicenChainConfigError('apiKey must be 16-512 printable ASCII characters without spaces');
  }
  return key;
}
