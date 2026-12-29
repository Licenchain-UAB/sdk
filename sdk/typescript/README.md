# @licenchain/sdk (TypeScript)

Portable server-side LicenChain client for Node.js 20+, Cloudflare Workers/Pages and AWS Lambda. No runtime
dependencies; uses the platform `fetch` and Web Crypto. Source version `1.1.0`.

```ts
import { createLicenChainClient } from '@licenchain/sdk';

const licenchain = createLicenChainClient({
  baseUrl: process.env.LICENCHAIN_BASE_URL!, // https only; no redirects are followed
  apiKey: () => secretStore.get('LICENCHAIN_API_KEY'), // server-side secret (string or provider)
});
```

| Function | Result |
| --- | --- |
| `verifyLicence({ licenceKey, expect })` | `allowed` (with the verified licence) / `denied` (business) / `unavailable` (technical) |
| `createCachedVerifier(client, { environment, ... })` | Opt-in cache: `allowed` ≤ 60 s (from `checkedAt`, never past `validUntil`), denials ≤ 10 s, never `unavailable`; `clear()` on revocation |
| `createLicensingRequest(input, { idempotencyKey })` | `created` / `replayed` / `invalid` / `rejected` / `conflict` / `unknown` |
| `newIdempotencyKey()`, `await idempotencyKeyForOrder(orderId)` | Keys to store with the order and reuse with an identical body |
| `getLicensingRequestStatus(requestId, { expectedExternalOrderId })` | `found` / `not_found` / `unavailable`; a licence only when `issued` |
| `verifyLicenceIssuedWebhook({ rawBody, headers, secrets, expect })` | Signature, freshness, evidence and expectation checks with the status to answer |
| `verifyWebhookSignature({ rawBody, headers, secrets })` | Signature, freshness and size only, for other LicenChain-signed event types on the same endpoint; never issuance evidence |
| `createLicenceIssuedHandler({ secrets, expect, accept })` | Fetch-style receiver: ACK only after your durable `accept`; `classifyDelivery` for duplicates |

```ts
// After YOUR IAM authorized the caller and YOUR records mapped them to this licence:
const result = await licenchain.verifyLicence({
  licenceKey: trusted.licenceKey,
  expect: { marketplaceId: trusted.marketplaceId, productRef: trusted.productRef, buyerOrganizationId: trusted.orgId },
});
if (result.outcome !== 'allowed') {
  // 'denied' = LicenChain's business answer; 'unavailable' = the verifier could not answer. Both deny new access.
}
```

For a cached credential provider, bound the 401 hook rather than invalidating unconditionally: see the
[AWS Lambda adapter](../../adapters/aws-lambda/typescript/README.md). A 401 does not retry the failed call.

Optional checkout return for `createLicensingRequest`: add `return: { url: order.returnUrl, state: order.returnState }`
from your stored order. Use the exact canonical HTTPS origin/path registered for the marketplace (no credentials,
query, fragment or wildcard), and an opaque URL-safe state of 16–256 characters stored once with the order.
Never take the destination from the browser or log the state. Preserve both fields on identical-body retries; the
backend enforces the registered allowlist. A return is UX only, not licence issuance or authorization evidence.

Only `outcome === 'allowed'` authorizes. Runnable examples: `examples/typescript/`. Responsibility boundary: the
repository README.

For reusable verification policies, revision protection, tenant-scoped caching and migration guidance, see the
[Developer Portal SDK & Integrations guides](https://developers.licenchain.io/api/docs/sdk/).
