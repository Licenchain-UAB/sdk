# licenchain-sdk (Python)

Standard-library server-side LicenChain client (Python 3.10+, no runtime dependencies) with the same functions,
outcomes and shared contract vectors as `@licenchain/sdk`. Source version `1.1.0`.

```python
from licenchain import LicenChainClient, VerifyExpectation

licenchain = LicenChainClient(base_url=os.environ["LICENCHAIN_BASE_URL"], api_key=lambda: secret_store.get("LICENCHAIN_API_KEY"))
result = licenchain.verify_licence(trusted.licence_key, VerifyExpectation(trusted.marketplace_id, product_ref=trusted.product_ref))
if result.outcome != "allowed":
    ...  # "denied" (business) and "unavailable" (technical) both deny new access
```

| Function | Notes |
| --- | --- |
| `verify_licence`, `CachedVerifier` | Same semantics and cache limits as TypeScript; thread-safe |
| `create_licensing_request(data, idempotency_key=...)`, `idempotency_key_for_order` | Outcomes `created` / `replayed` / `invalid` / `rejected` / `conflict` / `unknown` |
| `get_licensing_request_status(request_id, expected_external_order_id=...)` | `found` / `not_found` / `unavailable` |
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
