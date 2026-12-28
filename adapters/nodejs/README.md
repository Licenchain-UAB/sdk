# @licenchain/node

Node.js adapter for `@licenchain/sdk`. Release candidate `0.1.0-rc.1`.

```ts
import { licenceGuard, licenceIssuedNodeHandler } from '@licenchain/node';

app.post('/licenchain/events', licenceIssuedNodeHandler({ secrets, expect, accept })); // mount BEFORE any body parser
app.use('/reports', authenticate, licenceGuard({ client, resolve: (req) => licenceForUser(req.user), onError: log }));
```

- `licenceGuard` calls `next()` only for an `allowed` licence (`req.licence`, `private, no-store`); 401/403/503 otherwise,
  never `next()` on failure. `onError` receives `config_error` or `guard_failed`.
- The receiver reads the raw body (16 KiB limit), answers 405 for other methods and a retryable 503 for a consumed body.
