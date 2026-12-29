# licenchain-sdk (Python)

Integrate LicenChain licensing into server-side Python applications. Create licensing requests, track request status, verify
licenses and securely process signed license issuance webhooks. Includes configurable verification policies,
thread-safe tenant-scoped caching, revision protection and outbound Verify request limits.
Requires Python 3.10+ and has no runtime dependencies.

```python
import os
from licenchain import LicenChainClient, VerifyExpectation

licenchain = LicenChainClient(base_url=os.environ["LICENCHAIN_BASE_URL"], api_key=lambda: secret_store.get("LICENCHAIN_API_KEY"))
result = licenchain.verify_licence(trusted.licence_key, VerifyExpectation(trusted.marketplace_id, product_ref=trusted.product_ref))
if result.outcome != "allowed":
    ...  # "denied" (business) and "unavailable" (technical) both deny new access
```

| Function | Notes |
| --- | --- |
| `verify_licence`, `CachedVerifier` | Returns `allowed`, `denied` or `unavailable`; only `allowed` satisfies licensing, and the seller still checks access. The optional thread-safe cache defaults to 30 s for allowed and 5 s for denied results. Maximums are 60 s for allowed (never past freshness or license expiry) and 10 s for denied; technical failures are never cached. |
| `create_licensing_request(data, idempotency_key=...)`, `idempotency_key_for_order` | `created` or `replayed`: an existing request; `invalid` or `rejected`: fix input or definitive rejection; `conflict`: reconcile existing request; `unknown`: retry only with the same key and identical input. |
| `get_licensing_request_status(request_id, expected_external_order_id=...)` | `found`: inspect request status; `not_found`: no matching request; `unavailable`: retry later. Use an issued, correlated license only. |
| `verify_webhook_signature` | Signature, freshness and size only, for other LicenChain-signed event types on the same endpoint; never issuance evidence |
| `verify_licence_issued_webhook`, `LicenceIssuedHandler` (`handle` / `handle_async`), `classify_delivery` | Framework-neutral `WebhookResponse`; ACK only after your durable `accept` |

For a cached credential provider, bound the 401 hook rather than invalidating unconditionally: see the
[AWS Lambda adapter](../../adapters/aws-lambda/python/README.md). A 401 does not retry the failed call.

Optional checkout return for `create_licensing_request`: add `"return": {"url": order["return_url"], "state": order["return_state"]}`
from your stored order. Use the exact canonical HTTPS origin/path registered for the marketplace (no credentials,
query, fragment or wildcard), and an opaque URL-safe state of 16–256 characters stored once with the order.
Never take the destination from the browser or log the state. Preserve both fields on identical-body retries; the
backend enforces the registered allowlist. A return is UX only, not licence issuance or authorization evidence.

Runnable examples: `examples/python/`.

For reusable verification policies, revision protection, tenant-scoped caching and migration guidance, see the
[Developer Portal SDK & Integrations guides](https://developers.licenchain.io/api/docs/sdk/).
