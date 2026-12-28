// Local synthetic LicenChain stand-in for the examples. NOT LicenChain: it mimics the pinned contract's Verify, create and
// status shapes, and the published licence.issued webhook format (not part of the OpenAPI contract), so examples can show
// allowed / denied / unavailable and the commerce flow without network access or credentials.
//   node examples/stub/licenchain-stub.mjs            -> listens on 127.0.0.1:8787 (PORT to change)
// Licence keys ending in :36 are active, :39 active with no end date, :37 revoked, :38 make Verify unavailable (503).
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';

export const STUB_API_KEY = 'synthetic-seller-api-key-0123456789';
export const STUB_WEBHOOK_SECRET = 'whsec_synthetic_example_secret_01';
export const STUB_MARKETPLACE = '698ad784db903867111a8a87';
export const STUB_PRODUCT = 'example-workspace-pro';
export const stubKey = (token) => `11155111:0x0c4022c08f664516cb7892b097763ddbb92ed1cf:${token}`;

const requests = new Map(); // requestId -> { body, idempotencyKey, createdAt }
const byKey = new Map(); // idempotencyKey -> { requestId, bodyHash }

function json(res, status, body, headers = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers });
  res.end(JSON.stringify(body));
}
const problem = (res, status, code, extra = {}, headers = {}) => json(res, status, {
  type: `https://docs.licenchain.io/problems/${code}`, title: code, status, code, detail: 'synthetic stub', traceId: 'stub-trace', ...extra,
}, { 'Content-Type': 'application/problem+json', ...headers });

function verifyBody(licenceKey) {
  const revoked = licenceKey.endsWith(':37');
  return {
    schemaVersion: '1.0', licenceKey, issued: true, valid: !revoked, status: revoked ? 'revoked' : 'active', reason: null,
    assetId: STUB_PRODUCT, transactionId: '6afad2b2dea727b4a2002a76', marketplaceId: STUB_MARKETPLACE,
    checkedAt: new Date().toISOString(), validFrom: '2026-01-01T00:00:00.000Z',
    validUntil: licenceKey.endsWith(':39') ? null : '2099-01-01T00:00:00.000Z', revision: 3,
    productRef: STUB_PRODUCT, buyerOrganizationId: null, licenceHolderId: null,
  };
}

/** A signed licence.issued delivery for a request created through the stub (what LicenChain would POST to you). */
export function signedLicenceIssued(requestId, secret = STUB_WEBHOOK_SECRET) {
  const request = requests.get(requestId);
  if (!request) return null;
  const tx = randomBytes(12).toString('hex');
  const body = JSON.stringify({
    schemaVersion: '1.0', eventId: `evt_lc_licence_issued_${tx}`, type: 'licence.issued', occurredAt: new Date().toISOString(),
    environment: 'sandbox', marketplaceId: STUB_MARKETPLACE, externalOrderId: request.body.externalOrderId, requestId,
    data: {
      transactionId: tx, assetId: request.body.productRef, licenceKey: stubKey(36), chainId: 11155111,
      contractAddress: '0x0c4022c08f664516cb7892b097763ddbb92ed1cf', tokenId: '36', mintTransactionHash: `0x${'ab'.repeat(32)}`,
      productRef: request.body.productRef, termsVersion: 'v1', validFrom: null, validUntil: null, statusAtIssuance: 'active',
      buyerOrganizationId: null, licenceHolderId: null,
    },
  });
  const timestamp = String(Math.floor(Date.now() / 1000));
  const signature = `v1=${createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex')}`;
  return { headers: { 'Content-Type': 'application/json', 'LC-Timestamp': timestamp, 'LC-Event-Id': `evt_lc_licence_issued_${tx}`, 'LC-Signature': signature }, body };
}

export function createStub() {
  return createServer(async (req, res) => {
    let raw = '';
    for await (const chunk of req) raw += chunk;
    const url = new URL(req.url, 'http://stub');
    if (url.pathname.startsWith('/_stub/licence-issued/')) { // test helper, not part of LicenChain's API
      const delivery = signedLicenceIssued(url.pathname.split('/').pop());
      return delivery ? json(res, 200, delivery) : json(res, 404, { error: 'unknown request' });
    }
    if (req.headers.authorization !== `Bearer ${STUB_API_KEY}`) {
      return url.pathname.startsWith('/api/integrations/v1/licensing-requests')
        ? problem(res, 401, 'unauthenticated', {}, { 'WWW-Authenticate': 'Bearer' })
        : json(res, 401, { error: 'unauthorized' });
    }
    if (req.method === 'POST' && url.pathname === '/api/integrations/v1/licenses/verify') {
      const { licenceKey } = JSON.parse(raw);
      if (licenceKey.endsWith(':38')) return json(res, 503, { error: 'verification_unavailable' });
      return json(res, 200, verifyBody(licenceKey));
    }
    if (req.method === 'POST' && url.pathname === '/api/integrations/v1/licensing-requests') {
      const idempotencyKey = req.headers['idempotency-key'];
      const body = JSON.parse(raw);
      const bodyHash = createHash('sha256').update(JSON.stringify(body)).digest('hex');
      const known = byKey.get(idempotencyKey);
      if (known && known.bodyHash !== bodyHash) return problem(res, 409, 'idempotency_key_reused'); // same key, different body
      const replay = known?.requestId;
      const requestId = replay ?? `lreq_${randomBytes(8).toString('hex')}`;
      if (!replay) { requests.set(requestId, { body, createdAt: new Date().toISOString() }); byKey.set(idempotencyKey, { requestId, bodyHash }); }
      const created = requests.get(requestId);
      return json(res, replay ? 200 : 201, {
        schemaVersion: '1.0', requestId, externalOrderId: created.body.externalOrderId, productRef: created.body.productRef,
        termsVersion: 'v1', status: 'awaiting_buyer', onboarding: { url: `https://sandbox.licenchain.example/onboard/${requestId}`,
          expiresAt: new Date(Date.now() + 7 * 86_400_000).toISOString() }, createdAt: created.createdAt,
      }, replay ? { 'Idempotent-Replayed': 'true' } : {});
    }
    const status = url.pathname.match(/^\/api\/integrations\/v1\/licensing-requests\/(lreq_[A-Za-z0-9]+)$/);
    if (req.method === 'GET' && status) {
      const request = requests.get(status[1]);
      if (!request) return problem(res, 404, 'request_not_found');
      return json(res, 200, {
        requestId: status[1], status: 'issued', createdAt: request.createdAt, updatedAt: new Date().toISOString(),
        externalOrderRef: request.body.externalOrderId, licence: { licenceKey: stubKey(36), chainId: 11155111, issuedAt: new Date().toISOString() },
      });
    }
    return url.pathname.startsWith('/api/integrations/v1/licensing-requests') ? problem(res, 404, 'not_found') : json(res, 404, { error: 'not_found' });
  });
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const port = Number(process.env.PORT ?? 8787);
  createStub().listen(port, '127.0.0.1', () => console.log(`synthetic LicenChain stub on http://127.0.0.1:${port}`));
}
