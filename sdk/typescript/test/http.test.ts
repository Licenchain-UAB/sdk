import assert from 'node:assert/strict';
import { test } from 'node:test';
import { LicenChainConfigError, resolveConfig } from '../src/config.ts';
import { retryAfterSeconds, send } from '../src/http.ts';

const KEY = 'synthetic-seller-api-key-0123456789';
const BASE = 'https://sandbox.licenchain.example';

function config(fetchImpl: (url: string, init: RequestInit) => Promise<Response>, extra: Record<string, unknown> = {}) {
  return resolveConfig({ baseUrl: BASE, apiKey: KEY, fetch: fetchImpl as unknown as typeof fetch, ...extra });
}

test('configuration is validated eagerly and fails closed', () => {
  const bad = [
    { baseUrl: 'http://sandbox.licenchain.example', apiKey: KEY },
    { baseUrl: 'https://user:pass@sandbox.licenchain.example', apiKey: KEY },
    { baseUrl: 'https://sandbox.licenchain.example/api', apiKey: KEY },
    { baseUrl: 'https://sandbox.licenchain.example?x=1', apiKey: KEY },
    { baseUrl: 'not a url', apiKey: KEY },
    { baseUrl: BASE, apiKey: 'short' },
    { baseUrl: BASE, apiKey: 'has whitespace inside the key value' },
    { baseUrl: BASE, apiKey: 42 },
    { baseUrl: BASE, apiKey: KEY, timeoutMs: 0 },
    { baseUrl: BASE, apiKey: KEY, timeoutMs: 60000 },
    { baseUrl: BASE, apiKey: KEY, maxResponseBytes: 10 },
    { baseUrl: 'http://10.0.0.5', apiKey: KEY, allowInsecureLoopback: true },
  ];
  for (const options of bad) assert.throws(() => resolveConfig(options as never), LicenChainConfigError);
  assert.equal(resolveConfig({ baseUrl: 'http://127.0.0.1:8787', apiKey: KEY, allowInsecureLoopback: true }).origin, 'http://127.0.0.1:8787');
  assert.equal(resolveConfig({ baseUrl: `${BASE}/`, apiKey: KEY }).origin, BASE);
});

test('send uses the pinned origin, bearer key and no redirects', async () => {
  let seen: { url: string; init: RequestInit } | undefined;
  const result = await send(config(async (url, init) => { seen = { url, init }; return new Response('{"ok":true}', { status: 200 }); }),
    'POST', '/api/x', { body: { a: 1 } });
  assert.deepEqual(result.kind, 'response');
  assert.equal(seen?.url, `${BASE}/api/x`);
  assert.equal(seen?.init.redirect, 'manual');
  const headers = seen?.init.headers as Record<string, string>;
  assert.equal(headers.Authorization, `Bearer ${KEY}`);
  assert.equal(headers['Content-Type'], 'application/json');
  assert.match(headers['User-Agent']!, /^licenchain-sdk-typescript\//);
  assert.equal(seen?.init.body, '{"a":1}');
});

test('redirects, oversized bodies and failures never surface details', async () => {
  const redirect = await send(config(async () => new Response('', { status: 307, headers: { location: 'https://evil.example' } })), 'GET', '/x');
  assert.deepEqual(redirect, { kind: 'redirect', status: 307 });
  const declared = await send(config(async () => new Response('{}', { headers: { 'content-length': '999999' } })), 'GET', '/x');
  assert.deepEqual(declared, { kind: 'too_large', status: 200 });
  const streamed = await send(config(async () => new Response('x'.repeat(2000)), { maxResponseBytes: 1024 }), 'GET', '/x');
  assert.deepEqual(streamed, { kind: 'too_large', status: 200 });
  const network = await send(config(async () => { throw new TypeError('connect ECONNREFUSED secret.example'); }), 'GET', '/x');
  assert.deepEqual(network, { kind: 'network' });
  const hang = (_: string, init: RequestInit) => new Promise<Response>((_, reject) => {
    if (init.signal?.aborted) reject(new DOMException('aborted', 'AbortError'));
    init.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
  });
  assert.deepEqual(await send(config(hang, { timeoutMs: 10 }), 'GET', '/x'), { kind: 'timeout' });
  const before = new AbortController();
  before.abort();
  assert.deepEqual(await send(config(hang), 'GET', '/x', { signal: before.signal }), { kind: 'aborted' });
  const during = new AbortController();
  const pending = send(config(async (url, init) => { queueMicrotask(() => during.abort()); return hang(url, init); }), 'GET', '/x', { signal: during.signal });
  assert.deepEqual(await pending, { kind: 'aborted' });
});

test('credential providers are resolved per request and failures never call LicenChain', async () => {
  let calls = 0;
  const fetchImpl = async () => { calls += 1; return new Response('{}'); };
  const throwing = resolveConfig({ baseUrl: BASE, apiKey: () => { throw new Error('vault down'); }, fetch: fetchImpl as never });
  assert.deepEqual(await send(throwing, 'GET', '/x'), { kind: 'credential' });
  const empty = resolveConfig({ baseUrl: BASE, apiKey: async () => '', fetch: fetchImpl as never });
  assert.deepEqual(await send(empty, 'GET', '/x'), { kind: 'credential' });
  assert.equal(calls, 0);
  const rotated = resolveConfig({ baseUrl: BASE, apiKey: async () => KEY, fetch: fetchImpl as never });
  assert.equal((await send(rotated, 'GET', '/x')).kind, 'response');
  assert.equal(calls, 1);
});

test('Retry-After accepts seconds or an HTTP date and is capped', () => {
  const now = new Date('2027-03-01T12:00:00Z');
  assert.equal(retryAfterSeconds(new Headers({ 'retry-after': '17' }), now), 17);
  assert.equal(retryAfterSeconds(new Headers({ 'retry-after': '999999' }), now), 3600);
  assert.equal(retryAfterSeconds(new Headers({ 'retry-after': 'Mon, 01 Mar 2027 12:00:30 GMT' }), now), 30);
  assert.equal(retryAfterSeconds(new Headers({ 'retry-after': 'soon' }), now), undefined);
  assert.equal(retryAfterSeconds(new Headers(), now), undefined);
});

test('the default global fetch is never called as a method of the config (workerd)', async () => {
  const original = globalThis.fetch;
  globalThis.fetch = (function (this: unknown) {
    if (this !== undefined && this !== globalThis) throw new TypeError('Illegal invocation');
    return Promise.resolve(new Response('{}'));
  }) as typeof fetch;
  try {
    const result = await send(resolveConfig({ baseUrl: BASE, apiKey: KEY }), 'GET', '/x');
    assert.equal(result.kind, 'response');
  } finally {
    globalThis.fetch = original;
  }
});

test('a hanging credential provider is bounded by the timeout and the caller signal', async () => {
  let calls = 0;
  const fetchImpl = (async () => { calls += 1; return new Response('{}'); }) as never;
  const hanging = () => new Promise<string>(() => {});
  const slow = resolveConfig({ baseUrl: BASE, apiKey: hanging, fetch: fetchImpl, timeoutMs: 20 });
  assert.deepEqual(await send(slow, 'GET', '/x'), { kind: 'timeout' });
  const caller = new AbortController();
  setTimeout(() => caller.abort(), 10);
  assert.deepEqual(await send(resolveConfig({ baseUrl: BASE, apiKey: hanging, fetch: fetchImpl }), 'GET', '/x', { signal: caller.signal }), { kind: 'aborted' });
  assert.equal(calls, 0);
});

test('followed redirects are refused and caller headers cannot replace the credential', async () => {
  const followed = Object.defineProperty(new Response('{}'), 'redirected', { value: true });
  assert.equal((await send(config(async () => followed), 'GET', '/x')).kind, 'redirect');
  let seen: Headers | undefined;
  await send(config(async (_, init) => { seen = new Headers(init.headers); return new Response('{}'); }),
    'GET', '/x', { headers: { authorization: 'Bearer stolen', accept: 'text/html', 'X-Trace': 't1' } });
  assert.equal(seen?.get('authorization'), `Bearer ${KEY}`);
  assert.equal(seen?.get('accept'), 'application/json');
  assert.equal(seen?.get('x-trace'), 't1');
  assert.throws(() => resolveConfig({ baseUrl: BASE, apiKey: 'synthetic-key-with-\u00e9-non-ascii' }), LicenChainConfigError);
});

test('custom fetch ignoring signal is bounded by the deadline; late 200 is discarded and reservation stays exactly once', async () => {
  let finish!: (response: Response) => void, calls = 0, reserved = 0, cancelled = false;
  const late = new Promise<Response>((resolve) => { finish = resolve; });
  const result = await send(config(async () => { calls++; return late; }, {timeoutMs:20}),
    'POST','/x',{reserveAttempt:()=>{reserved++;return true;}});
  assert.deepEqual(result,{kind:'timeout'});
  assert.deepEqual({calls,reserved},{calls:1,reserved:1});
  finish(new Response(new ReadableStream({cancel(){cancelled=true;}}),{status:200}));
  await new Promise<void>((r)=>setTimeout(r,0));
  assert.equal(cancelled,true);
});

test('custom response body ignoring signal cannot deliver an approval past timeout; abort also cancels body', async () => {
  let cancelled=0, calls=0, reserved=0;
  const fetchImpl=async()=>{calls++;return new Response(new ReadableStream<Uint8Array>({
    start(controller){controller.enqueue(new TextEncoder().encode('{"valid":true}'));},
    cancel(){cancelled++;},
  }));};
  const result=await send(config(fetchImpl,{timeoutMs:20}),'GET','/x',{reserveAttempt:()=>{reserved++;return true;}});
  assert.deepEqual(result,{kind:'timeout'});
  const caller=new AbortController();
  const pending=send(config(fetchImpl),'GET','/x',{signal:caller.signal});
  setTimeout(()=>caller.abort(),10);
  assert.deepEqual(await pending,{kind:'aborted'});
  assert.deepEqual({calls,reserved,cancelled},{calls:2,reserved:1,cancelled:2});
});
