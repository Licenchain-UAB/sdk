# Examples

Minimal, copyable examples for the SDK functions, run against a **local synthetic stub** of the LicenChain API
(`stub/licenchain-stub.mjs`). The stub is not LicenChain: it mimics the pinned contract's Verify, create and status
shapes and the published `licence.issued` webhook format (which is not part of the OpenAPI contract), so the examples
can show every outcome without network access or real credentials. CI type-checks and runs all examples on every change
(`node examples/run-all.mjs`). The TypeScript examples need Node.js 22.18+ (built-in type stripping).

| Example | Shows |
| --- | --- |
| `typescript/verify.ts`, `python/verify.py` | Licence Verify: `allowed` (with and without an end date), `denied` (revoked) and `unavailable` (LicenChain 503) |
| `typescript/commerce.ts`, `python/commerce.py` | Commerce path: a licensing request built from the stored order (including optional checkout return URL/state) with an order-derived Idempotency-Key, a restarted worker's identical replay, `conflict` for a changed body, Request Status, signed `licence.issued` receipt with durable accept and duplicate ACK |

Adapter usage (Cloudflare, Node.js, AWS Lambda/FastAPI, MCP) is shown in each adapter's README and exercised by its
tests; the opt-in Verify cache is documented in the SDK READMEs. For AWS secret providers use the adapter's
bounded `invalidateOnUnauthorized` (TypeScript) or `invalidate_on_unauthorized` (Python) hook, not manual
invalidation on every 401. The result remains unavailable; access is denied and the failed request is not retried.

## Run locally

```sh
npm install && npm run build            # builds @licenchain/sdk
node examples/stub/licenchain-stub.mjs   # terminal 1: http://127.0.0.1:8787
# terminal 2
export LICENCHAIN_BASE_URL=http://127.0.0.1:8787 LICENCHAIN_API_KEY=synthetic-seller-api-key-0123456789 \
  LICENCHAIN_WEBHOOK_SECRET=whsec_synthetic_example_secret_01
node examples/typescript/verify.ts
PYTHONPATH=sdk/python/src python3 examples/python/verify.py
# or everything at once, with output checks:
node examples/run-all.mjs
```

The examples' optional checkout return uses a fictitious registered destination and an opaque state stored with the
order. The local stub does not model marketplace allowlisting or browser redirects. Real Sellers must register the
exact canonical HTTPS destination; the return is UX only, not issuance or authorization evidence.

Stub licence keys ending in `:36` are active, `:39` active with no end date, `:37` revoked and `:38` make Verify
unavailable. Reusing an Idempotency-Key with a different body returns `409 idempotency_key_reused`, as LicenChain does. Against the real
Sandbox, use your own Seller API key from a secret store and drop `allowInsecureLoopback` / `allow_insecure_loopback`
(only loopback HTTP is ever allowed, and only with that flag).
