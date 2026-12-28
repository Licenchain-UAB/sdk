# @licenchain/aws-lambda (TypeScript)

AWS Lambda adapter (API Gateway v2 / Function URL) for `@licenchain/sdk`. Release candidate `0.1.0-rc.1`.

```ts
import { createLicenChainClient } from '@licenchain/sdk';
import { cachedSecret, licenceIssuedLambda, withLicence } from '@licenchain/aws-lambda';

const apiKey = cachedSecret(() => secretsManagerGet('licenchain/api-key'), 300_000);
const client = createLicenChainClient({ baseUrl: process.env.LICENCHAIN_BASE_URL!, apiKey, onUnauthorized: apiKey.invalidateOnUnauthorized });
export const handler = withLicence({ client, resolve: subjectFromJwtClaims, authorize: seatsAvailable }, (event, ctx, licence) => respond(licence));
export const events = licenceIssuedLambda({ secrets, expect, accept });
```

The 401 hook allows one next-request refresh per provider per 60 seconds by default (monotonic; fifth argument
`unauthorizedRefreshMs` adjusts it, minimum 1000 ms). Concurrent callers share the current fetch. A 401 still fails
closed and is never retried automatically; a later 401 after the cooldown may permit another refresh. Normal TTL
and failure backoff are independent; failed reads never return stale credentials. Use `invalidate()` only for an
explicit operator action, not the SDK callback. This is per warm process, not a distributed limiter.

If given, your `authorize` policy (seats, roles) must return exactly `true`. Gated responses are never shared-cacheable, whatever the
handler returns. Webhook bodies are taken exactly as signed, including base64.
