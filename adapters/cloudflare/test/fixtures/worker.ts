// Test Worker bundled with esbuild and run in workerd by Miniflare. Synthetic data only; the Map store is NOT durable
// and stands in for D1 (UNIQUE eventId) in tests.
import { classifyDelivery, type LicenceIssuedDecision } from '@licenchain/sdk';
import { licenceIssuedWebhook, licencePagesMiddleware, withLicence, type LicenChainEnv } from '../../src/index.ts';

const MARKETPLACE = '698ad784db903867111a8a87';
const USERS: Record<string, string> = {
  'token-allowed': '11155111:0x0c4022c08f664516cb7892b097763ddbb92ed1cf:36',
  'token-revoked': '11155111:0x0c4022c08f664516cb7892b097763ddbb92ed1cf:37',
  'token-unavailable': '11155111:0x0c4022c08f664516cb7892b097763ddbb92ed1cf:38',
  'token-bad-record': '11155111:0x0c4022c08f664516cb7892b097763ddbb92ed1cf:36',
};
const stored = new Map<string, { eventId: string; payloadDigest: string }>();

// Stand-in for the Seller's IAM: the bearer token identifies the user; the licence and expectation come from our records.
const resolve = (request: Request) => {
  const token = request.headers.get('authorization')?.replace(/^Bearer /, '') ?? '';
  if (token === 'token-iam-down') throw new Error('IAM unreachable');
  const licenceKey = USERS[token];
  const productRef = token === 'token-bad-record' ? (null as unknown as string) : 'example-workspace-pro';
  return licenceKey ? { licenceKey, expect: { marketplaceId: MARKETPLACE, productRef } } : null;
};

const content = withLicence<LicenChainEnv>({ resolve }, (request, _env, _ctx, licence) => {
  const params = new URL(request.url).searchParams;
  const headers = new Headers({ 'Content-Type': 'application/json', 'Cache-Control': params.get('cache') ?? 'max-age=60' });
  if (params.has('cdn')) {
    headers.set('CDN-Cache-Control', 'public, max-age=600');
    headers.set('Cloudflare-CDN-Cache-Control', 'max-age=600');
    headers.set('Surrogate-Control', 'max-age=600');
  }
  return new Response(JSON.stringify({ content: 'premium', licence: licence.licenceKey }), { headers });
});
const upsell = withLicence<LicenChainEnv>({
  resolve, onDenied: () => new Response('upgrade', { status: 403, headers: { 'Cache-Control': 'public, max-age=600' } }),
}, () => new Response('premium'));

const pages = licencePagesMiddleware<LicenChainEnv>({ resolve });

const webhook = licenceIssuedWebhook<LicenChainEnv>({
  expect: { environment: 'sandbox', marketplaceId: MARKETPLACE },
  accept: async (event): Promise<LicenceIssuedDecision> => {
    const kind = classifyDelivery(stored.get(event.eventId) ?? null, event);
    if (kind !== 'new') return kind === 'duplicate' ? { result: 'duplicate' } : { result: 'conflict', code: 'event_conflict' };
    stored.set(event.eventId, { eventId: event.eventId, payloadDigest: event.payloadDigest });
    return { result: 'accepted' };
  },
});

export default {
  async fetch(request: Request, env: LicenChainEnv, ctx: { waitUntil(p: Promise<unknown>): void }): Promise<Response> {
    const path = new URL(request.url).pathname;
    if (path === '/content') return content(request, env, ctx);
    if (path === '/upsell') return upsell(request, env, ctx);
    if (path === '/pages') {
      const data: Record<string, unknown> = {};
      return pages({ request, env, data, next: async () => new Response(`page for ${(data.licence as { licenceKey: string }).licenceKey}`) });
    }
    if (path === '/webhook') return webhook(request, env, ctx);
    return new Response('not found', { status: 404 });
  },
};
