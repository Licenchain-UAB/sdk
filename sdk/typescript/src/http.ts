import { checkApiKey, SDK_VERSION, type ResolvedConfig } from './config.ts';

/** Transport outcome of one HTTPS exchange. Bodies are bounded; redirects are never followed. */
export type HttpResult =
  | { kind: 'response'; status: number; headers: Headers; text: string }
  | { kind: 'redirect'; status: number }
  | { kind: 'too_large'; status: number }
  | { kind: 'timeout' }
  | { kind: 'aborted' }
  | { kind: 'network' }
  | { kind: 'credential' }
  | { kind: 'rate_limited' }
  | { kind: 'rate_limiter_unavailable' };

export interface SendOptions {
  body?: unknown;
  headers?: Record<string, string>;
  signal?: AbortSignal;
  reserveAttempt?: () => boolean | Promise<boolean>;
  strictUtf8?: boolean;
}

const SDK_HEADERS = new Set(['authorization', 'accept', 'user-agent', 'content-type']);

async function resolveKey(config: ResolvedConfig): Promise<string | null> {
  try {
    return checkApiKey(typeof config.apiKey === 'function' ? await config.apiKey() : config.apiKey);
  } catch {
    return null; // provider failure or unusable secret: never call LicenChain without a real credential
  }
}

function discardResponse(response: Response): void {
  // A custom transport/body may ignore cancellation or never settle. Never await cleanup on the denial path.
  try { void response.body?.cancel().catch(() => undefined); } catch { /* already locked/closed */ }
}

async function readBounded(response: Response, limit: number, signal: AbortSignal, strictUtf8?: boolean): Promise<string | null> {
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > limit) { discardResponse(response); return null; }
  const reader = response.body?.getReader();
  if (!reader) return '';
  const cancel = () => { try { void reader.cancel().catch(() => undefined); } catch { /* already closed */ } };
  signal.addEventListener('abort', cancel, { once: true });
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    if (signal.aborted) { cancel(); return null; }
    for (;;) {
      const { done, value } = await reader.read();
      if (signal.aborted) return null;
      if (done) break;
      total += value.byteLength;
      if (total > limit) { cancel(); return null; }
      chunks.push(value);
    }
    const all = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) { all.set(chunk, offset); offset += chunk.byteLength; }
    try { return new TextDecoder('utf-8', { fatal: strictUtf8 }).decode(all); } catch { return ''; }
  } finally { signal.removeEventListener('abort', cancel); }
}

export async function send(config: ResolvedConfig, method: 'GET' | 'POST', path: string, options: SendOptions = {}): Promise<HttpResult> {
  if (options.signal?.aborted) return { kind: 'aborted' };
  // One deadline and one abort path cover the credential provider, the request and the body read.
  const controller = new AbortController();
  let timedOut = false;
  const deadline = performance.now() + config.timeoutMs;
  const expire = () => { timedOut = true; controller.abort(); };
  const timer = setTimeout(expire, config.timeoutMs);
  const onAbort = () => controller.abort();
  options.signal?.addEventListener('abort', onAbort, { once: true });
  const stopped = new Promise<null>((resolve) => controller.signal.addEventListener('abort', () => resolve(null), { once: true }));
  const terminated = () => {
    // A non-compliant synchronous transport can block the event loop so the timer itself runs late.
    if (!controller.signal.aborted && performance.now() >= deadline) expire();
    return controller.signal.aborted;
  };
  const failure = (): HttpResult => (timedOut ? { kind: 'timeout' } : options.signal?.aborted ? { kind: 'aborted' } : { kind: 'network' });
  try {
    const key = await Promise.race([resolveKey(config), stopped]);
    if (terminated()) return failure();
    if (key === null) return { kind: 'credential' };
    const headers: Record<string, string> = {};
    for (const [name, value] of Object.entries(options.headers ?? {})) {
      if (!SDK_HEADERS.has(name.toLowerCase())) headers[name] = value; // the SDK's own headers always win
    }
    Object.assign(headers, { Accept: 'application/json', Authorization: `Bearer ${key}`, 'User-Agent': `licenchain-sdk-typescript/${SDK_VERSION}` });
    if (options.body !== undefined) headers['Content-Type'] = 'application/json';
    if (options.reserveAttempt) {
      let reserved: boolean | null;
      try { reserved = await Promise.race([Promise.resolve(options.reserveAttempt()), stopped]); } catch { return terminated() ? failure() : { kind: 'rate_limiter_unavailable' }; }
      if (terminated()) return failure();
      if (reserved !== true) return { kind: 'rate_limited' };
    }
    const responsePending = config.fetch(config.origin + path, {
      method,
      headers,
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      redirect: 'manual',
      signal: controller.signal,
    });
    // Race even explicitly supplied fetch implementations; not all honor AbortSignal.
    void responsePending.then((late) => { if (controller.signal.aborted) discardResponse(late); }, () => undefined);
    const response = await Promise.race([responsePending, stopped]);
    if (terminated() || response === null) { if (response) discardResponse(response); return failure(); }
    if (response.type === 'opaqueredirect' || response.redirected || (response.status >= 300 && response.status < 400)) {
      discardResponse(response);
      return { kind: 'redirect', status: response.status };
    }
    const text = await Promise.race([readBounded(response, config.maxResponseBytes, controller.signal, options.strictUtf8), stopped]);
    if (terminated()) return failure();
    if (text === null) return { kind: 'too_large', status: response.status };
    return { kind: 'response', status: response.status, headers: response.headers, text };
  } catch {
    // Never surface the error: messages can contain the URL or request details.
    terminated();
    return failure();
  } finally {
    clearTimeout(timer);
    options.signal?.removeEventListener('abort', onAbort);
  }
}

/** Parses a JSON body; returns undefined for empty or invalid JSON. */
export function parseJson(text: string): unknown {
  if (!text) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** `Retry-After` as whole seconds (delta-seconds or HTTP-date), capped at one hour; undefined if absent/invalid. */
export function retryAfterSeconds(headers: Headers, now: Date): number | undefined {
  const raw = headers.get('retry-after');
  if (!raw) return undefined;
  if (/^\d{1,10}$/.test(raw.trim())) return Math.min(3600, Number(raw.trim()));
  const at = Date.parse(raw);
  if (Number.isNaN(at) || Number.isNaN(now.getTime())) return undefined;
  return Math.min(3600, Math.max(0, Math.ceil((at - now.getTime()) / 1000)));
}
