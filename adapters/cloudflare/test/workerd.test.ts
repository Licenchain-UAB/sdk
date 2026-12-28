// REAL local runtime test: the adapter and SDK are bundled with esbuild and executed in workerd via Miniflare.
// LicenChain itself is SIMULATED by Miniflare's outbound service (synthetic responses; no network, no credentials).
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import * as M from 'miniflare';

const BASE = 'https://sandbox.licenchain.example';
const API_KEY = 'synthetic-seller-api-key-0123456789';
const SECRET = 'whsec_synthetic_sandbox_signing_01';
const MARKETPLACE = '698ad784db903867111a8a87';
const KEY = (token: number) => `11155111:0x0c4022c08f664516cb7892b097763ddbb92ed1cf:${token}`;
const outbound: { auth: string | null; licenceKey: string }[] = [];

function verifyResponse(licenceKey: string): Response {
  if (licenceKey.endsWith(':38')) return Response.json({ error: 'verification_unavailable' }, { status: 503 });
  const revoked = licenceKey.endsWith(':37');
  return Response.json({
    schemaVersion: '1.0', licenceKey, issued: true, valid: !revoked, status: revoked ? 'revoked' : 'active', reason: revoked ? 'revoked' : null,
    assetId: 'example-workspace-pro', transactionId: '6afad2b2dea727b4a2002a76', marketplaceId: MARKETPLACE,
    checkedAt: new Date().toISOString(), validFrom: '2026-01-01T00:00:00.000Z', validUntil: '2099-01-01T00:00:00.000Z', revision: 3,
    productRef: 'example-workspace-pro', buyerOrganizationId: null, licenceHolderId: null,
  });
}

let mf: M.Miniflare;

async function worker(env: Record<string, string>): Promise<M.Miniflare> { // eslint-disable-line
  const bundle = await build({
    entryPoints: [fileURLToPath(new URL('./fixtures/worker.ts', import.meta.url))],
    bundle: true, format: 'esm', platform: 'neutral', write: false, logLevel: 'silent',
    alias: { '@licenchain/sdk': fileURLToPath(new URL('../../../sdk/typescript/src/index.ts', import.meta.url)) },
  });
  const options = {
    modules: true, compatibilityDate: '2026-10-01', script: bundle.outputFiles[0]!.text, bindings: env,
    outboundService: async (request: Request) => {
      const body = await request.json() as { licenceKey: string };
      outbound.push({ auth: request.headers.get('authorization'), licenceKey: body.licenceKey });
      return new URL(request.url).origin === BASE ? verifyResponse(body.licenceKey) : new Response('blocked', { status: 599 });
    },
  };
  // Miniflare 5 takes the v4 option shape through its converter; Miniflare 4 takes it directly.
  const convert = (M as unknown as { convertV4MiniflareOptions?: (o: unknown) => unknown }).convertV4MiniflareOptions;
  return new M.Miniflare((convert ? convert(options) : options) as never);
}

before(async () => {
  mf = await worker({ LICENCHAIN_BASE_URL: BASE, LICENCHAIN_API_KEY: API_KEY, LICENCHAIN_WEBHOOK_SECRET: SECRET });
});
after(async () => { await mf?.dispose(); });

const get = (path: string, token?: string) => mf.dispatchFetch(`http://worker${path}`, { headers: token ? { Authorization: `Bearer ${token}` } : {} });

test('allowed licence reaches the handler; content is never publicly cacheable', async () => {
  outbound.length = 0;
  const response = await get('/content', 'token-allowed');
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { content: 'premium', licence: KEY(36) });
  assert.equal(response.headers.get('cache-control'), 'private, no-store');
  assert.deepEqual(outbound, [{ auth: `Bearer ${API_KEY}`, licenceKey: KEY(36) }]);
  const chosen = await get('/content?cache=private,max-age=30', 'token-allowed');
  assert.equal(chosen.headers.get('cache-control'), 'private,max-age=30');
  const pub = await get('/content?cache=public,max-age=600', 'token-allowed');
  assert.equal(pub.headers.get('cache-control'), 'private, no-store');
  const field = await get(`/content?cache=${encodeURIComponent('private="Set-Cookie", max-age=600')}`, 'token-allowed');
  assert.equal(field.headers.get('cache-control'), 'private, no-store', 'private="field" still lets shared caches store the body');
  const cdn = await get('/content?cache=private,max-age=30&cdn=1', 'token-allowed');
  assert.deepEqual(['cdn-cache-control', 'cloudflare-cdn-cache-control', 'surrogate-control'].map((h) => cdn.headers.get(h)), [null, null, null]);
  assert.match(cdn.headers.get('vary') ?? '', /Authorization, Cookie/);
  const upsell = await get('/upsell', 'token-revoked');
  assert.deepEqual([upsell.status, upsell.headers.get('cache-control')], [403, 'private, no-store']);
});

test('IAM failures and invalid records answer 503, never an exception or access', async () => {
  for (const token of ['token-iam-down', 'token-bad-record']) {
    const response = await get('/content', token);
    assert.deepEqual([response.status, await response.json(), response.headers.get('cache-control')],
      [503, { error: 'licence_check_unavailable' }, 'private, no-store']);
  }
});

test('business denial, technical unavailability and missing identity all fail closed', async () => {
  outbound.length = 0;
  const denied = await get('/content', 'token-revoked');
  assert.deepEqual([denied.status, await denied.json()], [403, { error: 'licence_denied', reason: 'revoked' }]);
  const unavailable = await get('/content', 'token-unavailable');
  assert.deepEqual([unavailable.status, await unavailable.json()], [503, { error: 'licence_check_unavailable' }]);
  const anonymous = await get('/content');
  assert.equal(anonymous.status, 401);
  assert.equal(outbound.length, 2, 'no LicenChain call without an authenticated subject');
  for (const r of [denied, unavailable, anonymous]) assert.equal(r.headers.get('cache-control'), 'private, no-store');
});

test('Pages middleware continues only for an allowed licence', async () => {
  const page = await get('/pages', 'token-allowed');
  assert.deepEqual([page.status, await page.text(), page.headers.get('cache-control')], [200, `page for ${KEY(36)}`, 'private, no-store']);
  assert.equal((await get('/pages', 'token-revoked')).status, 403);
});

function signedDelivery(occurredAt = '2027-03-02T08:59:58.123Z') {
  const tx = '6afad2b2dea727b4a2002a76';
  const event = {
    schemaVersion: '1.0', eventId: `evt_lc_licence_issued_${tx}`, type: 'licence.issued', occurredAt, environment: 'sandbox',
    marketplaceId: MARKETPLACE, externalOrderId: 'order-2027-0001',
    data: { transactionId: tx, assetId: 'example-workspace-pro', licenceKey: KEY(36), chainId: 11155111,
      contractAddress: '0x0c4022c08f664516cb7892b097763ddbb92ed1cf', tokenId: '36', mintTransactionHash: `0x${'ab'.repeat(32)}` },
  };
  const raw = JSON.stringify(event);
  const ts = String(Math.floor(Date.now() / 1000));
  return {
    method: 'POST', body: raw,
    headers: { 'Content-Type': 'application/json', 'LC-Timestamp': ts, 'LC-Event-Id': event.eventId,
      'LC-Signature': `v1=${createHmac('sha256', SECRET).update(`${ts}.${raw}`).digest('hex')}` },
  };
}

test('licence.issued: verified, durably accepted, acknowledged; duplicates and conflicts handled in workerd', async () => {
  const first = await mf.dispatchFetch('http://worker/webhook', signedDelivery());
  assert.equal(first.status, 200);
  assert.deepEqual(await first.json(), { received: true, duplicate: false, eventId: 'evt_lc_licence_issued_6afad2b2dea727b4a2002a76', orderId: 'order-2027-0001', licenceKey: KEY(36) });
  assert.equal(((await (await mf.dispatchFetch('http://worker/webhook', signedDelivery())).json()) as { duplicate: boolean }).duplicate, true);
  assert.equal((await mf.dispatchFetch('http://worker/webhook', signedDelivery('2027-03-02T08:59:59.000Z'))).status, 409);
  const forged = signedDelivery();
  forged.headers['LC-Signature'] = `v1=${'0'.repeat(64)}`;
  assert.equal((await mf.dispatchFetch('http://worker/webhook', forged)).status, 401);
});

test('missing bindings never grant access and keep webhooks retryable', async () => {
  const rotated = await worker({ LICENCHAIN_WEBHOOK_SECRET: SECRET, LICENCHAIN_WEBHOOK_SECRET_PREVIOUS: 'short' });
  try {
    assert.equal((await rotated.dispatchFetch('http://worker/webhook', signedDelivery())).status, 200, 'a leftover short secret is ignored');
  } finally {
    await rotated.dispose();
  }
  const bare = await worker({});
  try {
    const content = await bare.dispatchFetch('http://worker/content', { headers: { Authorization: 'Bearer token-allowed' } });
    assert.equal(content.status, 503);
    const hook = await bare.dispatchFetch('http://worker/webhook', signedDelivery());
    assert.deepEqual([hook.status, await hook.json()], [503, { error: 'temporarily_unavailable', retryable: true }]);
  } finally {
    await bare.dispose();
  }
});
