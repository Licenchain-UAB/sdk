// Shared synthetic fixtures. LicenChain is a stub fetch (SIMULATED); no network, no credentials.
import { createLicenChainClient } from '@licenchain/sdk';

export const MARKETPLACE = '698ad784db903867111a8a87';
export const KEY = (token: number) => `11155111:0x0c4022c08f664516cb7892b097763ddbb92ed1cf:${token}`;
export const verified: string[] = [];

export const client = createLicenChainClient({
  baseUrl: 'https://sandbox.licenchain.example', apiKey: 'synthetic-seller-api-key-0123456789',
  fetch: (async (_input: string, init: RequestInit) => {
    const { licenceKey } = JSON.parse(String(init.body)) as { licenceKey: string };
    verified.push(licenceKey);
    if (licenceKey.endsWith(':38')) return new Response('{"error":"verification_unavailable"}', { status: 503 });
    const revoked = licenceKey.endsWith(':37');
    return Response.json({
      schemaVersion: '1.0', licenceKey, issued: true, valid: !revoked, status: revoked ? 'revoked' : 'active', reason: null,
      assetId: 'example-architecture-tools', transactionId: '6afad2b2dea727b4a2002a76', marketplaceId: MARKETPLACE,
      checkedAt: new Date().toISOString(), validFrom: '2026-01-01T00:00:00.000Z', validUntil: '2099-01-01T00:00:00.000Z', revision: 3,
      productRef: 'example-architecture-tools', buyerOrganizationId: null, licenceHolderId: null,
    });
  }) as unknown as typeof fetch,
});

