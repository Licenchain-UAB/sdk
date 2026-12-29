# Reusable verification policy and migration

The enhanced policy, revision controls and MCP hooks require coordinated SDK and adapter version 1.1.0 or later.
Use the [Developer Portal](https://developers.licenchain.io/api/docs/sdk/) for the currently published package versions.

The server-side SDK supplies a commercial licence decision. Your system authenticates the current caller, maps that
identity to trusted tenant and licence records, enforces IAM/role/seat/tool requirements and authorizes protected work.
No SDK setting grants access by itself. Existing callers need not change their code to keep the default behaviour.

## Verification policy

Default validation is unchanged: require a contract-valid active, issued, valid licence with matching key and trusted
expectations, a positive revision, and fresh evidence inside its validity window. Opt-in policy may only tighten this.

| Behaviour | Compatible default | Strict preset |
| --- | --- | --- |
| Maximum response age | 120 seconds | 60 seconds |
| Maximum future clock skew | 60 seconds | 0 seconds |
| Both validity dates required | No | Yes |
| Strict JSON (reject duplicate fields, unknown fields, invalid encoding) | No | Yes |
| Require all trusted identity expectations | No | No; separately configurable |

Configure `maxResponseAgeSeconds` / `max_response_age_seconds`, `maxFutureSkewSeconds` / `max_future_skew_seconds`,
`requireValidityDates` / `require_validity_dates`, `strictJson` / `strict_json`, and
`requireExpectedIdentityFields` / `require_expected_identity_fields`. Requiring the identity fields requires trusted
marketplace, product, asset, buyer and licence-holder identifiers. Keep those values in your own records; never accept
them from the caller as proof of identity. The strict preset is opt-in because it also rejects licences with no end date
and otherwise-compatible additive response fields. Synchronize server clocks for a zero-future-skew policy. Use a stricter
per-request policy when appropriate; it cannot relax the client's configured policy.

## Durable revision protection and rate limits

Enable `RevisionProtection` with a trusted environment, a dedicated secret of at least 32 random bytes, and a revision
store. Supply your trusted tenant for every protected verification, and `minimumRevision` / `minimum_revision` when your
records have a minimum known revision. The store rejects older revisions and keeps an observed withdrawal sticky at the
same revision. Only a higher, valid and otherwise trusted revision may restore access. An unavailable store fails closed.

`InMemoryRevisionStore` is process-local. `SQLiteRevisionStore` persists monotonic observations across restarts. On Python
it takes a SQLite file path; on TypeScript it accepts an opened SQLite connection such as Node's `DatabaseSync` (Node 22+
with SQLite support). The portable server-side SDK does not import Node's SQLite module. For distributed deployments,
implement the documented `RevisionStore` interface using a datastore with atomic operations per keyed reference; do not
use eventual consistency for a revocation floor. Do not silently drop, reset or evict the stored observations.

HMAC references are scoped by environment, tenant and canonical licence key. Keep the HMAC secret server-side, separate
from the Seller API key, stable across restarts and API credential rotations. Rotating this reference secret creates a
new namespace; retain or migrate the old durable revision state before the cutover. Rotate the API credentials and cache
credential versions without changing the HMAC reference secret. Never expose raw keys, credentials or payloads in logs or MCP results.

`FixedWindowRateLimiter(limit, windowSeconds)` (`window_seconds` in Python) reserves an attempt before outbound Verify.
Errors still consume the attempt; cached verdicts do not. This built-in limiter is process-local, not a distributed seller
quota. A custom shared limiter implements the SDK reservation interface atomically. A local or service-side exhausted
budget is unavailable, not authorization. Do not retry the same request automatically.

### Python

```python
import os
from licenchain import (
    CachedVerifier, FixedWindowRateLimiter, LicenChainClient, RevisionProtection,
    SQLiteRevisionStore, VerificationPolicy,
)

secret = bytes.fromhex(os.environ["LICENCHAIN_REFERENCE_SECRET_HEX"])
policy = VerificationPolicy(max_response_age_seconds=60, require_validity_dates=True, strict_json=True)
revision = RevisionProtection(environment="sandbox", reference_secret=secret,
                             store=SQLiteRevisionStore("/your-private-storage/revisions.db"))
client = LicenChainClient(base_url=os.environ["LICENCHAIN_API_BASE_URL"], api_key=load_api_key,
                          verification_policy=policy, revision_protection=revision,
                          rate_limiter=FixedWindowRateLimiter(limit=100, window_seconds=60))
cache = CachedVerifier(client, environment="sandbox", reference_secret=secret,
                       credential_version="v1", verification_policy=policy)
# trusted_licence_key, expect, trusted_tenant and trusted_minimum are supplied by YOUR records.
result = cache.verify(trusted_licence_key, expect, tenant=trusted_tenant,
                      credential_version="v1", minimum_revision=trusted_minimum)
if result.outcome == "allowed" and seller_policy_allows():
    run_protected_work()
```

### TypeScript

```ts
import { DatabaseSync } from 'node:sqlite'; // optional Node-only storage; use another store in edge runtimes
import { createCachedVerifier, createLicenChainClient, FixedWindowRateLimiter, SQLiteRevisionStore } from '@licenchain/sdk';

const referenceSecret = Buffer.from(process.env.LICENCHAIN_REFERENCE_SECRET_HEX!, 'hex');
const verificationPolicy = { maxResponseAgeSeconds: 60, requireValidityDates: true, strictJson: true };
const db = new DatabaseSync('/your-private-storage/revisions.db');
const revisionProtection = { environment: 'sandbox', referenceSecret, store: new SQLiteRevisionStore(db) };
const client = createLicenChainClient({ baseUrl: process.env.LICENCHAIN_API_BASE_URL!, apiKey: loadApiKey,
  verificationPolicy, revisionProtection, rateLimiter: new FixedWindowRateLimiter(100, 60) });
const cache = createCachedVerifier(client, { environment: 'sandbox', referenceSecret });
// All request values below come from YOUR trusted records, not from caller input.
const result = await cache.verify({ licenceKey, expect, tenant, credentialVersion: 'v1', minimumRevision });
if (result.outcome === 'allowed' && sellerPolicyAllows()) runProtectedWork();
```

Keep the SQLite connection open for its owning process; close it at shutdown. These snippets show where to connect the
server-side components; the `load...`, trusted records and seller authorization functions belong to your application.

## Cache and MCP authorization

The cache is opt-in and holds only licence decisions, not IAM decisions. Sticky monotonic revision protection requires
opt-in `RevisionProtection`. Without that guard, observation of a withdrawal invalidates warm approvals but the cache
does not retain the revision floor after its cached denial expires. Defaults are 30 seconds for `allowed`, 5 for business
denial; the respective upper bounds are 60 and 10 seconds, with positive results bounded by evidence freshness
and licence validity dates. Technical failures are not cached. Scope entries by environment, tenant, keyed licence
reference, trusted expectations, policy and credential version. Use the same durable protection context when checking
cached and uncached results. Use the credential version from your server-side identity/credential store and change it
when credentials rotate. When you learn of a licence change or policy invalidation, call `cache.clear()` and verify
again. Cache invalidation does not erase the durable revision floor. There is no SDK push or polling mechanism for
revocation; the cache cannot discover an unobserved remote change. The seller must choose bounded TTLs and explicitly
invalidate or perform a fresh Verify when their application learns of a relevant change.

The MCP adapter accepts a standard SDK client or a compatible pluggable `LicenceVerifier` (including the cache).
Implement `verify(request) -> Promise<VerifyResult>` in TypeScript or `verify(licence_key, expect, *, tenant,
credential_version, minimum_revision, policy) -> VerifyResult` in Python; honor the supplied policy, trusted scope and
revision floor. The cache and standard clients provide a final, non-transport check after IAM revalidation. A custom
verifier should provide `checkCurrent(result, request) -> boolean` (or a promise) in TypeScript, or
`check_current(result, licence_key, expect, **context) -> VerifyResult` in Python if it manages durable revocation state. Never perform
a second network Verify just to adapt a result. Configure a
pre-authorization callback for the current trusted identity and tool, and a post-authorization callback for revalidation.
Set the subject’s non-secret `binding` to the current principal/grant epoch or equivalent trusted IAM record version,
especially when different principals or roles share a tenant and licence. The resolver must reread that binding, not replay
a static result. The adapter compares the binding and trusted licence mapping before execution. The seller remains responsible
for atomic or transactional business authorization where asynchronous checks alone cannot eliminate a race.
An initial refusal skips Verify; both authorization checks
run on an allowed cache hit. Any refusal, error or binding change stops execution. Configure the generic error policy for
external callers; the code policy uses documented short codes. A business denial differs internally from an unavailable
verifier, even if both are presented as one external refusal.

### Migration from 1.0.1

1. Existing clients, Verify calls and MCP `authorize` hooks remain supported; they keep the previous default evaluation.
2. Add a dedicated reference secret, a revision store and a tenant from trusted records before enabling revision controls.
3. Set strict policies according to your licence model; require dates only if every licence in that model has both dates.
4. Add credential-version tracking and choose the SDK client or `CachedVerifier` using the adapter's `verifier` option.
5. Keep existing IAM logic in your application and attach explicit pre/post checks. Keep your final policy; do not move
   roles, sessions or authentication into the SDK. Ensure the resolver reads the current authenticated request every time.
6. Configure the error policy, verify refusal paths and invalidate the cache after policy/licence/credential changes.
7. Upgrade and test both allowed and denied calls, and check that the handler never runs after an IAM or licence refusal.

Run the [protected-tool examples](../examples/README.md#protected-mcp-tools-and-reusable-verification) with synthetic data.
They use real MCP SDK protocol paths but simulated LicenChain responses, not a claim of live customer acceptance.
