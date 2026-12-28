// Builds stub transports from the shared language-neutral vectors in tests/vectors (SIMULATED transport only).
import { readFileSync } from 'node:fs';

export const vectorsDir = new URL('../../../tests/vectors/', import.meta.url);

export function loadVectors<T = any>(name: string): T {
  return JSON.parse(readFileSync(new URL(name, vectorsDir), 'utf8')) as T;
}

export interface VectorResponse {
  status?: number;
  headers?: Record<string, string>;
  json?: unknown;
  raw?: string;
  bodyPatch?: Record<string, unknown>;
  bodyRemove?: string[];
  oversize?: boolean;
}

export function patched(base: Record<string, unknown>, patch: Record<string, unknown> = {}, remove: string[] = []): Record<string, unknown> {
  const out: Record<string, unknown> = { ...base, ...patch };
  for (const key of remove) delete out[key];
  return out;
}

export interface StubCall { url: string; method: string; headers: Record<string, string>; body: string | undefined; redirect: string | undefined }

/** A fetch stub that answers once per call with the vector response, or simulates a transport failure. */
export function stubFetch(response: VectorResponse | undefined, options: { transport?: string; okBody?: Record<string, unknown>; maxBytes?: number } = {}) {
  const calls: StubCall[] = [];
  const fetchImpl = (async (input: string, init: RequestInit = {}) => {
    calls.push({ url: String(input), method: String(init.method), headers: { ...(init.headers as Record<string, string>) },
      body: init.body as string | undefined, redirect: init.redirect });
    if (options.transport === 'timeout') {
      return new Promise((_, reject) => init.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError'))));
    }
    if (options.transport === 'network') throw new TypeError('fetch failed: getaddrinfo ENOTFOUND secret-host.example');
    const r = response ?? {};
    let body: string;
    if (r.oversize) body = 'x'.repeat((options.maxBytes ?? 16384) + 1);
    else if (r.raw !== undefined) body = r.raw;
    else if (r.json !== undefined) body = JSON.stringify(r.json);
    else body = JSON.stringify(patched(options.okBody ?? {}, r.bodyPatch, r.bodyRemove));
    return new Response(body, { status: r.status ?? 200, headers: { 'content-type': 'application/json', ...r.headers } });
  }) as unknown as typeof fetch;
  return { fetch: fetchImpl, calls };
}
