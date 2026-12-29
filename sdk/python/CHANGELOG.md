# Changelog — licenchain-sdk (Python)

## 1.1.1

- Clarify standalone Python documentation and align coordinated package versions. No API or runtime behavior changes.

## 1.1.0

- Add configurable verification policy, tenant-scoped keyed references, atomic revision protection and SQLite persistence, and outbound Verify attempt limiting.
- Add pluggable and revalidating cache decisions, preserving compatible defaults. Reject stale, altered or malformed custom evidence without exposing identifiers.

## 1.0.1

- Clarify the package description and align the coordinated SDK release version. No API or runtime behavior changes.

## 1.0.0

- First official stable release. Public API and behavior unchanged from the release candidate; package versions and dependency pins aligned.

## 0.1.0rc1 (release candidate)

- Standard-library client configuration and fail-closed transport: HTTPS only, no redirects or proxies, bounded
  responses, one total deadline covering the credential provider, request and body read.
- Verify with `allowed`, `denied` and `unavailable` outcomes; validate trusted licence expectations, freshness and the validity window. Tested using shared contract vectors.
- Licensing Request creation: backend-equivalent local validation, required Idempotency-Key
  (`new_idempotency_key`, `idempotency_key_for_order`), outcomes `created` /
  `replayed` / `invalid` / `rejected` / `conflict` / `unknown`.
- Request Status: `found` / `not_found` / `unavailable`, correlated to the request and your order; a licence is
  surfaced only for `issued` with a canonical, chain-consistent key.
- `licence.issued` v1.0 webhook verification (`verify_licence_issued_webhook`) using shared contract vectors: raw-body HMAC-SHA256 with signature and secret rotation, 300 s tolerance, 16 KiB limit, strict evidence,
  environment and marketplace expectations, payload digest for duplicate detection.
- `verify_webhook_signature`: the same size, freshness and HMAC checks alone, so a receiver can authenticate other
  LicenChain-signed event types on its endpoint without its own HMAC code. Not issuance evidence.
- Webhook ACK helpers, `classify_delivery` and `LicenceIssuedHandler` (sync `handle` / async `handle_async`): verify,
  wait for your durable `accept` decision, only then acknowledge; framework-neutral `WebhookResponse` for adapters.
- Opt-in `CachedVerifier(client, environment=..., ...)` (thread-safe, bounded LRU): cache allowed decisions for at most 60 seconds and never past licence expiry, business denials for at most 10 seconds, and never technical failures.
