// REAL local HTTP: the app and a LicenChain stand-in are node:http servers on loopback; the SDK uses real fetch.
// LicenChain responses are SIMULATED with synthetic data; no network, no credentials.
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { connect, type AddressInfo } from 'node:net';
import { after, before, test } from 'node:test';
import { classifyDelivery, createLicenChainClient, type LicenceIssuedDecision, type VerifiedLicence } from '@licenchain/sdk';
import { licenceGuard, licenceIssuedNodeHandler } from '../src/index.ts';

const API_KEY = 'synthetic-seller-api-key-0123456789';
const SECRET = 'whsec_synthetic_sandbox_signing_01';
const MARKETPLACE = '698ad784db903867111a8a87';
const KEY = (token: number) => `11155111:0x0c4022c08f664516cb7892b097763ddbb92ed1cf:${token}`;
const USERS: Record<string, number> = { alice: 36, bob: 37, carol: 38 };
let calls = 0;

const listen = (server: Server) => new Promise<string>((resolve) => server.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${(server.address() as AddressInfo).port}`)));

const licenchain = createServer(async (req, res) => {
  calls += 1;
  let body = '';
  for await (const chunk of req) body += chunk;
  const { licenceKey } = JSON.parse(body) as { licenceKey: string };
  if (req.headers.authorization !== `Bearer ${API_KEY}`) { res.writeHead(401).end('{"error":"unauthorized"}'); return; }
  if (licenceKey.endsWith(':38')) { res.writeHead(429, { 'Retry-After': '30' }).end('{"error":"rate_limited"}'); return; }
  const revoked = licenceKey.endsWith(':37');
  res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({
    schemaVersion: '1.0', licenceKey, issued: true, valid: !revoked, status: revoked ? 'revoked' : 'active', reason: null,
    assetId: 'example-workspace-pro', transactionId: '6afad2b2dea727b4a2002a76', marketplaceId: MARKETPLACE,
    checkedAt: new Date().toISOString(), validFrom: '2026-01-01T00:00:00.000Z', validUntil: '2099-01-01T00:00:00.000Z', revision: 3,
    productRef: 'example-workspace-pro', buyerOrganizationId: null, licenceHolderId: null,
  }));
});

const stored = new Map<string, { eventId: string; payloadDigest: string }>(); // test stand-in, NOT durable
let app: Server;
let appUrl = '';

before(async () => {
  const client = createLicenChainClient({ baseUrl: await listen(licenchain), apiKey: API_KEY, allowInsecureLoopback: true });
  type Req = IncomingMessage & { user?: string; licence?: VerifiedLicence };
  // Stand-in for the Seller's IAM: the bearer token is the user; the licence comes from our own records.
  const guard = licenceGuard<Req>({ client, resolve: (req) => {
    const user = req.user;
    return user && USERS[user] ? { licenceKey: KEY(USERS[user]!), expect: { marketplaceId: MARKETPLACE, productRef: 'example-workspace-pro' } } : null;
  } });
  const webhook = licenceIssuedNodeHandler({
    secrets: SECRET, expect: { environment: 'sandbox', marketplaceId: MARKETPLACE },
    accept: async (event): Promise<LicenceIssuedDecision> => {
      const kind = classifyDelivery(stored.get(event.eventId) ?? null, event);
      if (kind !== 'new') return kind === 'duplicate' ? { result: 'duplicate' } : { result: 'conflict', code: 'event_conflict' };
      stored.set(event.eventId, { eventId: event.eventId, payloadDigest: event.payloadDigest });
      return { result: 'accepted' };
    },
  });
  app = createServer((req: Req, res: ServerResponse) => {
    if (req.url === '/webhook') { void webhook(req, res); return; }
    req.user = req.headers.authorization?.replace(/^Bearer /, '');
    void guard(req, res, () => res.writeHead(200, { 'Content-Type': 'text/plain' }).end(`report for ${req.licence?.licenceKey}`));
  });
  appUrl = await listen(app);
});
after(() => { app?.close(); licenchain.close(); });

const get = (user?: string) => fetch(`${appUrl}/report`, { headers: user ? { Authorization: `Bearer ${user}` } : {} });

test('middleware: allowed, denied, unavailable and anonymous over real HTTP', async () => {
  calls = 0;
  const ok = await get('alice');
  assert.deepEqual([ok.status, await ok.text(), ok.headers.get('cache-control')], [200, `report for ${KEY(36)}`, 'private, no-store']);
  const denied = await get('bob');
  assert.deepEqual([denied.status, await denied.json()], [403, { error: 'licence_denied', reason: 'revoked' }]);
  const down = await get('carol');
  assert.deepEqual([down.status, down.headers.get('retry-after'), await down.json()], [503, '30', { error: 'licence_check_unavailable' }]);
  const anonymous = await get();
  assert.equal(anonymous.status, 401);
  assert.equal(calls, 3, 'no LicenChain call without an authenticated subject');
});

function delivery(occurredAt = '2027-03-02T08:59:58.123Z', secret = SECRET): RequestInit {
  const tx = '6afad2b2dea727b4a2002a76';
  const raw = JSON.stringify({
    schemaVersion: '1.0', eventId: `evt_lc_licence_issued_${tx}`, type: 'licence.issued', occurredAt, environment: 'sandbox',
    marketplaceId: MARKETPLACE, externalOrderId: 'order-2027-0001',
    data: { transactionId: tx, assetId: 'example-workspace-pro', licenceKey: KEY(36), chainId: 11155111,
      contractAddress: '0x0c4022c08f664516cb7892b097763ddbb92ed1cf', tokenId: '36', mintTransactionHash: `0x${'ab'.repeat(32)}` },
  });
  const ts = String(Math.floor(Date.now() / 1000));
  return { method: 'POST', body: raw, headers: { 'Content-Type': 'application/json', 'LC-Timestamp': ts, 'LC-Event-Id': `evt_lc_licence_issued_${tx}`,
    'LC-Signature': `v1=${createHmac('sha256', secret).update(`${ts}.${raw}`).digest('hex')}` } };
}

test('webhook: raw-body signature, durable accept, ACK, duplicate, conflict, forgery, oversize', async () => {
  const first = await fetch(`${appUrl}/webhook`, delivery());
  assert.deepEqual([first.status, await first.json()], [200, { received: true, duplicate: false, eventId: 'evt_lc_licence_issued_6afad2b2dea727b4a2002a76', orderId: 'order-2027-0001', licenceKey: KEY(36) }]);
  assert.equal(((await (await fetch(`${appUrl}/webhook`, delivery())).json()) as { duplicate: boolean }).duplicate, true);
  assert.equal((await fetch(`${appUrl}/webhook`, delivery('2027-03-02T08:59:59.000Z'))).status, 409);
  assert.equal((await fetch(`${appUrl}/webhook`, delivery(undefined, 'whsec_synthetic_attacker_secret_0001'))).status, 401);
  const big = await fetch(`${appUrl}/webhook`, { method: 'POST', body: 'x'.repeat(17 * 1024) });
  assert.equal(big.status, 413);
  assert.equal((await fetch(`${appUrl}/webhook`)).status, 405);
  const trace = await new Promise<string>((resolve, reject) => {
    const socket = connect(Number(new URL(appUrl).port), '127.0.0.1', () => socket.write('TRACE /webhook HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n'));
    let data = '';
    socket.on('data', (chunk) => { data += chunk; }).on('end', () => resolve(data)).on('error', reject);
  });
  assert.match(trace, /^HTTP\/1\.1 405/, 'TRACE is answered, never an unhandled rejection');
});

test('guard: rejecting custom handlers and invalid records never crash or grant access', async () => {
  const errors: string[] = [];
  const client = createLicenChainClient({ baseUrl: 'https://sandbox.licenchain.example', apiKey: API_KEY });
  const guard = licenceGuard({ client, resolve: () => ({ licenceKey: 'not-a-key', expect: { marketplaceId: MARKETPLACE, productRef: null as never } }), onError: (c) => errors.push(c) });
  const server = createServer((req, res) => { void guard(req, res, () => res.end('granted')); });
  const url = await listen(server);
  try {
    const response = await fetch(url);
    assert.deepEqual([response.status, await response.json()], [503, { error: 'licence_check_unavailable' }]);
    assert.deepEqual(errors, ['config_error']);
  } finally {
    server.close();
  }
});
