import { checkApiKey, SDK_VERSION, type ResolvedConfig } from './config.ts';

/** Transport outcome of one HTTPS exchange. Bodies are bounded; redirects are never followed. */
export type HttpResult =
  | { kind: 'response'; status: number; headers: Headers; text: string }
  | { kind: 'redirect'; status: number }
  | { kind: 'too_large'; status: number }
  | { kind: 'timeout' }
  | { kind: 'aborted' }
  | { kind: 'network' }
  | { kind: 'credential' };

export interface SendOptions {
  body?: unknown;
  headers?: Record<string, string>;
  signal?: AbortSignal;
}

const SDK_HEADERS = new Set(['authorization', 'accept', 'user-agent', 'content-type']);

async function resolveKey(config: ResolvedConfig): Promise<string | null> {
  try {
    return checkApiKey(typeof config.apiKey === 'function' ? await config.apiKey() : config.apiKey);
  } catch {
    return null; // provider failure or unusable secret: never call LicenChain without a real credential
  }
}

async function readBounded(response: Response, limit: number): Promise<string | null> {
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > limit) {
    await response.body?.cancel().catch(() => undefined);
    return null;
  }
  const reader = response.body?.getReader();
  if (!reader) return '';
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  const all = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    all.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(all);
}

export async function send(config: ResolvedConfig, method: 'GET' | 'POST', path: string, options: SendOptions = {}): Promise<HttpResult> {
  if (options.signal?.aborted) return { kind: 'aborted' };
  // One deadline and one abort path cover the credential provider, the request and the body read.
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => { timedOut = true; controller.abort(); }, config.timeoutMs);
  const onAbort = () => controller.abort();
  options.signal?.addEventListener('abort', onAbort, { once: true });
  const stopped = new Promise<null>((resolve) => controller.signal.addEventListener('abort', () => resolve(null), { once: true }));
  const failure = (): HttpResult => (timedOut ? { kind: 'timeout' } : options.signal?.aborted ? { kind: 'aborted' } : { kind: 'network' });
  try {
    const key = await Promise.race([resolveKey(config), stopped]);
    if (controller.signal.aborted) return failure();
    if (key === null) return { kind: 'credential' };
    const headers: Record<string, string> = {};
    for (const [name, value] of Object.entries(options.headers ?? {})) {
      if (!SDK_HEADERS.has(name.toLowerCase())) headers[name] = value; // the SDK's own headers always win
    }
    Object.assign(headers, { Accept: 'application/json', Authorization: `Bearer ${key}`, 'User-Agent': `licenchain-sdk-typescript/${SDK_VERSION}` });
    if (options.body !== undefined) headers['Content-Type'] = 'application/json';
    const response = await config.fetch(config.origin + path, {
      method,
      headers,
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      redirect: 'manual',
      signal: controller.signal,
    });
    if (response.type === 'opaqueredirect' || response.redirected || (response.status >= 300 && response.status < 400)) {
      await response.body?.cancel().catch(() => undefined);
      return { kind: 'redirect', status: response.status };
    }
    const text = await readBounded(response, config.maxResponseBytes);
    if (text === null) return { kind: 'too_large', status: response.status };
    return { kind: 'response', status: response.status, headers: response.headers, text };
  } catch {
    // Never surface the error: messages can contain the URL or request details.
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
