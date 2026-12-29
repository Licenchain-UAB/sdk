// Two synthetic sellers, one MCP tool and SDK. REAL local MCP transport, SIMULATED LicenChain and IAM.
// Run using Node.js 22.18+ after npm install and npm run build (see examples/README.md).
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createCachedVerifier, createLicenChainClient, FixedWindowRateLimiter, InMemoryRevisionStore } from '@licenchain/sdk';
import { protectTool, type LicenceSubject } from '@licenchain/mcp';

// Synthetic records; use your own trusted server-side records and secret provider in production.
const licenceKey = '11155111:0x0c4022c08f664516cb7892b097763ddbb92ed1cf:36';
const expect = { marketplaceId: 'synthetic-marketplace', productRef: 'example-reports', assetId: 'synthetic-asset',
  buyerOrganizationId: 'synthetic-buyer', licenceHolderId: 'synthetic-holder' };
const apiKey = 'synthetic-example-api-key';
const referenceSecret = randomBytes(32); // demo-only ephemeral secret; persist securely for a durable store
const policy = { maxResponseAgeSeconds: 60, requireValidityDates: true, strictJson: true, requireExpectedIdentityFields: true };
let revision = 3, revoked = false, calls = 0, unavailable = false;
const stub = createServer(async (req, res) => {
  let body = '';
  for await (const chunk of req) body += chunk;
  if (req.method !== 'POST' || req.url !== '/api/integrations/v1/licenses/verify' || req.headers.authorization !== `Bearer ${apiKey}`) {
    res.writeHead(404).end(); return;
  }
  if (JSON.parse(body).licenceKey !== licenceKey) { res.writeHead(400).end(); return; }
  calls++;
  res.writeHead(unavailable ? 503 : 200, { 'Content-Type': 'application/json' });
  const now = Date.now();
  res.end(JSON.stringify(unavailable ? { error: 'verification_unavailable' } : {
    schemaVersion: '1.0', licenceKey, issued: true, valid: !revoked, status: revoked ? 'revoked' : 'active', reason: null,
    ...expect, transactionId: 'synthetic-transaction', checkedAt: new Date(now).toISOString(),
    validFrom: new Date(now - 86400000).toISOString(), validUntil: new Date(now + 86400000).toISOString(), revision,
  }));
});
await new Promise<void>((resolve) => stub.listen(0, '127.0.0.1', resolve));
const addr = stub.address();
assert(addr && typeof addr !== 'string');
const guard = { environment: 'sandbox', referenceSecret, store: new InMemoryRevisionStore() };
const sdk = createLicenChainClient({ baseUrl: `http://127.0.0.1:${addr.port}`, apiKey, allowInsecureLoopback: true,
  verificationPolicy: policy, revisionProtection: guard, rateLimiter: new FixedWindowRateLimiter(100, 60) });
const cache = createCachedVerifier(sdk, { environment: 'sandbox', referenceSecret });
const ran: string[] = [], checks: string[] = [];
let roleAllowed = false, seatAvailable = true, changeBinding = false, grantEpoch = 'v1';
const assignments = new Set(['read_report']);

// Same factory and protected tool, different seller IAM callbacks. In production the transport verifies the current
// request and resolve uses that identity to look up trusted records, not values supplied by the tool caller.
async function seller(tenant: string, pre: (subject: LicenceSubject, tool: string) => boolean,
  post: (subject: LicenceSubject, tool: string) => boolean, scenario: (call: () => Promise<boolean>) => Promise<void>) {
  const server = new McpServer({ name: `synthetic-${tenant}`, version: '1.0.0' });
  server.registerTool('read_report', { description: 'Read-only synthetic report' }, protectTool({
    verifier: cache, toolName: 'read_report', resolve: () => ({ licenceKey, expect, tenant, credentialVersion: 'v1', binding: tenant === 'seller-a' ? `synthetic-reader:${grantEpoch}` : 'synthetic-reader:v1' }),
    preAuthorize: (subject, tool) => pre(subject, tool), postAuthorize: (subject, _licence, tool) => post(subject, tool),
    errorPolicy: 'generic',
  }, (_extra: unknown) => { ran.push(tenant); return { content: [{ type: 'text' as const, text: 'synthetic report' }] }; }));
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'synthetic-client', version: '1.0.0' });
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  try {
    await scenario(async () => {
      const result = await client.callTool({ name: 'read_report', arguments: {} });
      if (result.isError) {
        const refusal = JSON.stringify(result.content);
        assert(!refusal.includes(licenceKey) && !refusal.includes(apiKey));
        return false;
      }
      assert(JSON.stringify(result.content).includes('synthetic report')); return true;
    });
  } finally { await client.close(); await server.close(); }
}
const aPre = (_: LicenceSubject) => { checks.push('a-pre'); return roleAllowed; };
const aPost = (_: LicenceSubject) => { checks.push('a-post'); if (changeBinding) grantEpoch = 'v2'; return seatAvailable; };
const bPre = (_: LicenceSubject, tool: string) => assignments.has(tool);
const bPost = (_: LicenceSubject, tool: string) => assignments.has(tool);
try {
  await seller('seller-a', aPre, aPost, async (call) => {
    assert.equal(await call(), false); assert.equal(calls, 0); assert.equal(ran.length, 0);
    roleAllowed = true;
    assert.equal(await call(), true); assert.equal(calls, 1);
    assert.equal(await call(), true); assert.equal(calls, 1);
    seatAvailable = false;
    assert.equal(await call(), false); assert.equal(calls, 1); assert.equal(ran.length, 2);
    assert.deepEqual(checks.slice(-2), ['a-pre', 'a-post']); seatAvailable = true;
    changeBinding = true; assert.equal(await call(), false); assert.equal(calls, 1); assert.equal(ran.length, 2);
    changeBinding = false; console.log('seller A: changed trusted IAM binding blocks execution');
  });
  console.log('seller A: pre-denial skips Verify; cache hit still revalidates IAM; post-denial blocks execution');
  await seller('seller-b', bPre, bPost, async (call) => { assert.equal(await call(), true); assert.equal(calls, 2); });
  console.log('seller B: same tool and SDK; different policy and isolated cache');
  cache.clear(); revoked = true; revision = 4;
  await seller('seller-a', aPre, aPost, async (call) => { assert.equal(await call(), false); assert.equal(calls, 3); });
  cache.clear(); revoked = false; revision = 3;
  await seller('seller-a', aPre, aPost, async (call) => { assert.equal(await call(), false); assert.equal(calls, 4); });
  console.log('older active revision cannot restore a withdrawn licence');
  cache.clear(); unavailable = true;
  await seller('seller-b', bPre, bPost, async (call) => { assert.equal(await call(), false); assert.equal(ran.length, 3); });
  console.log('unavailable: generic refusal; no protected work');
} finally { await new Promise<void>((resolve, reject) => stub.close((error) => error ? reject(error) : resolve())); }
