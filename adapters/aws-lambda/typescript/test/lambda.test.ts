// Local tests: real SDK with real fetch to a loopback node:http LicenChain stand-in (SIMULATED responses, synthetic data).
// The Lambda runtime is SIMULATED by invoking the handler with API Gateway v2 shaped events; no AWS calls.
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, test } from 'node:test';
import { classifyDelivery, createLicenChainClient, LicenChainConfigError, type LicenceIssuedDecision, type LicenChainClient } from '@licenchain/sdk';
import { cachedSecret, licenceIssuedLambda, withLicence, type HttpEventV2 } from '../src/index.ts';

const API_KEY = 'synthetic-seller-api-key-0123456789';
const SECRET = 'whsec_synthetic_sandbox_signing_01';
const MARKETPLACE = '698ad784db903867111a8a87';
const KEY = (token: number) => `11155111:0x0c4022c08f664516cb7892b097763ddbb92ed1cf:${token}`;
const USERS: Record<string, number> = { alice: 36, bob: 37, carol: 38 };
const calls: string[] = [];

const licenchain = createServer(async (req, res) => {
  let body = '';
  for await (const chunk of req) body += chunk;
  const { licenceKey } = JSON.parse(body) as { licenceKey: string };
  calls.push(licenceKey);
  if (licenceKey.endsWith(':38')) { res.writeHead(429, { 'Retry-After': '30' }).end('{"error":"rate_limited"}'); return; }
  const revoked = licenceKey.endsWith(':37');
  res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({
    schemaVersion: '1.0', licenceKey, issued: true, valid: !revoked, status: revoked ? 'revoked' : 'active', reason: null,
    assetId: 'example-workspace-pro', transactionId: '6afad2b2dea727b4a2002a76', marketplaceId: MARKETPLACE,
    checkedAt: new Date().toISOString(), validFrom: '2026-01-01T00:00:00.000Z', validUntil: '2099-01-01T00:00:00.000Z', revision: 3,
    productRef: 'example-workspace-pro', buyerOrganizationId: null, licenceHolderId: null,
  }));
});
let client: LicenChainClient;
before(async () => {
  await new Promise<void>((resolve) => licenchain.listen(0, '127.0.0.1', resolve));
  client = createLicenChainClient({ baseUrl: `http://127.0.0.1:${(licenchain.address() as AddressInfo).port}`, apiKey: API_KEY, allowInsecureLoopback: true });
});
after(() => licenchain.close());

type Claims = { sub: string; seatsUsed: number };
const event = (claims?: Claims): HttpEventV2 => ({ requestContext: { http: { method: 'GET' }, authorizer: claims ? { jwt: { claims } } : undefined } });
const claimsOf = (e: HttpEventV2) => (e.requestContext?.authorizer as { jwt?: { claims?: Claims } } | undefined)?.jwt?.claims;

test('withLicence: allowed, denied, unavailable, seat policy, anonymous and IAM failure', async () => {
  const handler = withLicence({
    client,
    // Stand-in for an API Gateway JWT authorizer result; the licence comes from our own records.
    resolve: (e: HttpEventV2) => {
      const claims = claimsOf(e);
      if (claims?.sub === 'mallory') throw new Error('IAM down');
      return claims && USERS[claims.sub] ? { licenceKey: KEY(USERS[claims.sub]!), expect: { marketplaceId: MARKETPLACE, productRef: 'example-workspace-pro' } } : null;
    },
    authorize: (_licence, e) => (claimsOf(e)?.seatsUsed ?? 0) <= 5,
  }, (_e, _c, licence) => ({ statusCode: 200, headers: { 'Cache-Control': 'public, max-age=600' }, body: licence.licenceKey }));
  calls.length = 0;
  const ok = await handler(event({ sub: 'alice', seatsUsed: 1 }), {});
  assert.deepEqual([ok.statusCode, ok.body, ok.headers?.['Cache-Control']], [200, KEY(36), 'private, no-store']);
  assert.deepEqual(JSON.parse((await handler(event({ sub: 'bob', seatsUsed: 1 }), {})).body!), { error: 'licence_denied', reason: 'revoked' });
  const limited = await handler(event({ sub: 'carol', seatsUsed: 1 }), {});
  assert.deepEqual([limited.statusCode, limited.headers?.['Retry-After']], [503, '30']);
  assert.equal((await handler(event({ sub: 'alice', seatsUsed: 6 }), {})).statusCode, 403);
  assert.equal((await handler(event(), {})).statusCode, 401);
  assert.equal((await handler(event({ sub: 'mallory', seatsUsed: 1 }), {})).statusCode, 503);
  assert.deepEqual(calls, [KEY(36), KEY(37), KEY(38), KEY(36)], 'no LicenChain call without an IAM subject');
  assert.throws(() => withLicence({ client } as never, () => ({ statusCode: 200 })), LicenChainConfigError);
});

test('gated responses are never shared-cacheable, whatever the handler returned', async () => {
  const returns: unknown[] = [
    { statusCode: 200, headers: { 'cache-control': 'public, max-age=600', 'CDN-Cache-Control': 'max-age=600', 'Surrogate-Control': 'max-age=600', Expires: 'Thu, 01 Jan 2099 00:00:00 GMT' } },
    { statusCode: 200, multiValueHeaders: { 'Cache-Control': ['public, max-age=600'] } },
    { secret: 'content' },
    'plain text body',
  ];
  for (const returned of returns) {
    const handler = withLicence({ client, resolve: () => ({ licenceKey: KEY(36), expect: { marketplaceId: MARKETPLACE, productRef: 'example-workspace-pro' } }) }, () => returned);
    const response = await handler(event({ sub: 'alice', seatsUsed: 1 }), {});
    assert.equal(response.statusCode, 200);
    const names = Object.keys(response.headers ?? {}).map((n) => n.toLowerCase());
    assert.deepEqual(names.filter((n) => ['cache-control', 'cdn-cache-control', 'surrogate-control', 'expires'].includes(n)), ['cache-control']);
    assert.equal(response.headers?.['Cache-Control'], 'private, no-store');
    if (response.multiValueHeaders) assert.deepEqual(response.multiValueHeaders, { 'Cache-Control': ['private, no-store'] });
  }
});

function signed(occurredAt = '2027-03-02T08:59:58.123Z', base64 = false): HttpEventV2 {
  const tx = '6afad2b2dea727b4a2002a76';
  const raw = JSON.stringify({
    schemaVersion: '1.0', eventId: `evt_lc_licence_issued_${tx}`, type: 'licence.issued', occurredAt, environment: 'sandbox',
    marketplaceId: MARKETPLACE, externalOrderId: 'order-2027-0001',
    data: { transactionId: tx, assetId: 'example-workspace-pro', licenceKey: KEY(36), chainId: 11155111,
      contractAddress: '0x0c4022c08f664516cb7892b097763ddbb92ed1cf', tokenId: '36', mintTransactionHash: `0x${'ab'.repeat(32)}` },
  });
  const ts = String(Math.floor(Date.now() / 1000));
  return {
    requestContext: { http: { method: 'POST' } }, isBase64Encoded: base64, body: base64 ? Buffer.from(raw).toString('base64') : raw,
    headers: { 'lc-timestamp': ts, 'lc-event-id': `evt_lc_licence_issued_${tx}`, 'lc-signature': `v1=${createHmac('sha256', SECRET).update(`${ts}.${raw}`).digest('hex')}` },
  };
}

test('licenceIssuedLambda: ACK after durable accept; duplicate, conflict, forgery, bad base64, oversize, GET', async () => {
  const rows = new Map<string, { eventId: string; payloadDigest: string }>(); // test stand-in, NOT durable
  const handler = licenceIssuedLambda({
    secrets: SECRET, expect: { environment: 'sandbox', marketplaceId: MARKETPLACE },
    accept: async (e): Promise<LicenceIssuedDecision> => {
      const kind = classifyDelivery(rows.get(e.eventId) ?? null, e);
      if (kind !== 'new') return kind === 'duplicate' ? { result: 'duplicate' } : { result: 'conflict', code: 'event_conflict' };
      rows.set(e.eventId, { eventId: e.eventId, payloadDigest: e.payloadDigest });
      return { result: 'accepted' };
    },
  });
  const first = await handler(signed());
  assert.deepEqual([first.statusCode, JSON.parse(first.body!).duplicate], [200, false]);
  assert.equal(JSON.parse((await handler(signed(undefined, true))).body!).duplicate, true);
  assert.equal((await handler(signed('2027-03-02T08:59:59.000Z'))).statusCode, 409);
  const forged = signed();
  forged.headers!['lc-signature'] = `v1=${'0'.repeat(64)}`;
  assert.equal((await handler(forged)).statusCode, 401);
  assert.equal((await handler({ ...signed(), isBase64Encoded: true, body: '!!not base64!!' })).statusCode, 503);
  assert.equal((await handler({ ...signed(), isBase64Encoded: true, body: 'A'.repeat(30_000) })).statusCode, 413);
  assert.equal((await handler({ ...signed(), requestContext: { http: { method: 'TRACE' } } })).statusCode, 405);
});

test('cachedSecret caches, never caches failures, and invalidates', async () => {
  let fetches = 0;
  let fail = true;
  const secret = cachedSecret(async () => { fetches += 1; if (fail) throw new Error('secrets manager down'); return API_KEY; }, 60_000, 0);
  await assert.rejects(secret());
  fail = false;
  assert.equal(await secret(), API_KEY);
  assert.equal(await secret(), API_KEY);
  assert.equal(fetches, 2);
  secret.invalidate();
  assert.equal(await secret(), API_KEY);
  assert.equal(fetches, 3);
  assert.throws(() => cachedSecret(async () => API_KEY, 0), LicenChainConfigError);
  let attempts = 0;
  const flaky = cachedSecret(async () => { attempts += 1; throw new Error('throttled'); }, 60_000, 60_000);
  for (let i = 0; i < 3; i += 1) await assert.rejects(flaky());
  assert.equal(attempts, 1, 'failures back off instead of hammering the secret store');
  let hung = 0;
  const stuck = cachedSecret(() => { hung += 1; return new Promise<string>(() => undefined); }, 60_000, 0, 20);
  await assert.rejects(stuck(), /timed out/);
  await assert.rejects(stuck(), /timed out/);
  assert.equal(hung, 2, 'a hung fetch is not shared for the whole TTL');
  let sync = 0;
  const throwing = cachedSecret(() => { sync += 1; if (sync > 1) throw new Error('sync failure'); return Promise.resolve(API_KEY); }, 1, 0);
  assert.equal(await throwing(), API_KEY);
  await new Promise((r) => setTimeout(r, 5));
  await assert.rejects(throwing(), /sync failure/);
  await assert.rejects(throwing(), /sync failure/, 'an expired secret is never served after a synchronous failure');
});

test('401 hook permits one refresh per provider and window; rotation recovers without retrying the failed request', async (t) => {
  let now = 0, fetches = 0, requests = 0, fail = false, storeKey = API_KEY;
  const rotated = 'synthetic-rotated-key-0123456789';
  let accepted = rotated;
  t.mock.method(performance, 'now', () => now);
  const apiKey = cachedSecret(async () => { fetches++; if (fail) throw new Error('store unavailable'); return storeKey; });
  const active = createLicenChainClient({
    baseUrl: 'https://sandbox.example', apiKey, onUnauthorized: apiKey.invalidateOnUnauthorized,
    fetch: async (_url, init) => {
      requests++;
      if (new Headers(init?.headers).get('authorization') !== `Bearer ${accepted}`) {
        return new Response('{"error":"unauthorized"}', { status: 401 });
      }
      return Response.json({ schemaVersion: '1.0', licenceKey: KEY(36), issued: true, valid: true, status: 'active', reason: null,
        assetId: 'example-workspace-pro', transactionId: '6afad2b2dea727b4a2002a76', marketplaceId: MARKETPLACE,
        checkedAt: new Date().toISOString(), validFrom: '2026-01-01T00:00:00.000Z', validUntil: '2099-01-01T00:00:00.000Z',
        revision: 3, productRef: 'example-workspace-pro', buyerOrganizationId: null, licenceHolderId: null });
    },
  });
  const verify = () => active.verifyLicence({ licenceKey: KEY(36), expect: { marketplaceId: MARKETPLACE, productRef: 'example-workspace-pro' } });
  for (let i = 0; i < 10; i++) assert.equal((await verify()).outcome, 'unavailable');
  assert.equal(fetches, 2); assert.equal(requests, 10, '401 never retries the same request');
  storeKey = rotated;
  now = 59_999;
  assert.equal((await verify()).outcome, 'unavailable'); assert.equal(fetches, 2);
  now = 60_000;
  assert.equal((await verify()).outcome, 'unavailable'); assert.equal(fetches, 2, '401 only permits a later refresh');
  assert.equal((await verify()).outcome, 'allowed'); assert.equal(fetches, 3);
  accepted = 'synthetic-next-rotation-0123456789'; now = 120_000; fail = true;
  assert.equal((await verify()).outcome, 'unavailable');
  const before = requests;
  for (let i = 0; i < 3; i++) {
    const result = await verify(); assert.equal(result.outcome === 'unavailable' && result.reason, 'credential_unavailable');
  }
  assert.equal(fetches, 4); assert.equal(requests, before, 'failed refresh never serves the stale Bearer');
  fail = false; storeKey = accepted; now += 5_000;
  assert.equal((await verify()).outcome, 'allowed'); assert.equal(fetches, 5);
  apiKey.invalidate(); assert.equal(await apiKey(), accepted); assert.equal(fetches, 6, 'manual invalidation remains explicit');
  assert.throws(() => cachedSecret(async () => API_KEY, 300_000, 5_000, 5_000, 0), LicenChainConfigError);
});

test('one in-flight fetch is shared even if TTL elapses or concurrent 401s invalidate', async (t) => {
  let now = 0, reads = 0, release!: (key: string) => void;
  t.mock.method(performance, 'now', () => now);
  const gate = new Promise<string>((resolve) => { release = resolve; });
  const secret = cachedSecret(() => { reads++; return gate; }, 1);
  const first = secret(); await Promise.resolve();
  now = 100;
  const peers = Array.from({ length: 20 }, () => { secret.invalidateOnUnauthorized(); return secret(); });
  assert.ok(peers.every((pending) => pending === first));
  release(API_KEY); assert.ok((await Promise.all(peers)).every((key) => key === API_KEY));
  assert.equal(reads, 1); assert.equal(await secret(), API_KEY);
  secret.invalidateOnUnauthorized(); assert.equal(await secret(), API_KEY); assert.equal(reads, 1, 'cached value survives repeated 401s');
  secret.invalidate(); assert.equal(await secret(), API_KEY); assert.equal(reads, 2);
});

test('delayed unauthorized refresh starts its cooldown when the next read begins', async (t) => {
  let now = 0, reads = 0;
  t.mock.method(performance, 'now', () => now);
  const secret = cachedSecret(async () => { reads++; return API_KEY; });
  await secret(); secret.invalidateOnUnauthorized();
  now = 120_000; await secret(); // idle longer than the cooldown before consuming queued refresh
  secret.invalidateOnUnauthorized(); await secret(); assert.equal(reads, 2);
  now = 179_999; secret.invalidateOnUnauthorized(); await secret(); assert.equal(reads, 2);
  now = 180_000; secret.invalidateOnUnauthorized(); await secret(); assert.equal(reads, 3);
});
