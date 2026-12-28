// Licence Verify: allowed, denied and unavailable. Run against the local stub (see examples/README.md):
//   LICENCHAIN_BASE_URL=http://127.0.0.1:8787 LICENCHAIN_API_KEY=synthetic-seller-api-key-0123456789 node examples/typescript/verify.ts
import { createLicenChainClient } from '@licenchain/sdk';

const client = createLicenChainClient({
  baseUrl: process.env.LICENCHAIN_BASE_URL!,
  apiKey: process.env.LICENCHAIN_API_KEY!, // from your secret store; never shipped to a browser or agent
  allowInsecureLoopback: process.env.LICENCHAIN_BASE_URL?.startsWith('http://127.0.0.1') ?? false, // local stub only
});

// The expectation comes from YOUR records for the signed-in customer, never from the request.
const expect = { marketplaceId: '698ad784db903867111a8a87', productRef: 'example-workspace-pro' };

for (const token of [36, 39, 37, 38]) {
  const licenceKey = `11155111:0x0c4022c08f664516cb7892b097763ddbb92ed1cf:${token}`;
  const result = await client.verifyLicence({ licenceKey, expect });
  switch (result.outcome) {
    case 'allowed': console.log(`allowed: ${result.licence.validUntil ? `valid until ${result.licence.validUntil.toISOString()}` : 'no end date'}`); break;
    case 'denied': console.log(`denied: ${result.reason}`); break; // business answer: show a licence message
    case 'unavailable': console.log(`unavailable: ${result.reason}`); break; // technical: fail closed, retry later
  }
}
