# @licenchain/cloudflare

Cloudflare Workers and Pages Functions adapter for `@licenchain/sdk`. Release candidate `0.1.0-rc.1`.

```ts
import { licenceIssuedWebhook, licencePagesMiddleware, withLicence } from '@licenchain/cloudflare';

// Worker: protected content or API
export default { fetch: withLicence({ resolve: (request, env) => licenceForSession(request, env) }, (req, env, ctx, licence) => render(licence)) };

// Pages Functions: functions/premium/_middleware.ts (guard only the gated directory)
export const onRequest = licencePagesMiddleware({ resolve: licenceForSession });

// Pages Functions: functions/licenchain/events.ts — OUTSIDE any directory guarded by the licence middleware
// (LicenChain's delivery has no user session). licenceIssuedWebhook returns a Worker-style (request, env, ctx) handler.
const webhook = licenceIssuedWebhook({ expect, accept: (event, env) => storeInD1(env, event) });
export const onRequestPost = (context) => webhook(context.request, context.env, context);
```

- Bindings: `LICENCHAIN_BASE_URL`, `LICENCHAIN_API_KEY`, `LICENCHAIN_WEBHOOK_SECRET` (+ `_PREVIOUS` during rotation) as
  Worker secrets. `licenChainClientFromEnv(env)` builds the SDK client for licensing requests and Request Status.
- `resolve` uses YOUR session/IAM and records; null answers 401 without calling LicenChain. Denial 403, unavailability,
  resolver or binding errors 503. Gated responses are `private, no-store` unless the handler already set a plainly `private` Cache-Control (never
  `public` or `s-maxage`); CDN cache headers are removed and responses vary on credentials.
- Tested in a local `workerd` runtime through Miniflare.
