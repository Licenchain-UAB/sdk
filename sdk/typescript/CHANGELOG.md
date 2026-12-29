# Changelog — @licenchain/sdk

## 1.1.1

- Clarify standalone Python documentation and align coordinated package versions. No API or runtime behavior changes.

## 1.1.0

- Add configurable verification policy, tenant-scoped keyed references, atomic revision protection and SQLite persistence, and outbound Verify attempt limiting.
- Add pluggable and revalidating cache decisions, preserving compatible defaults. Reject stale, altered or malformed custom evidence without exposing identifiers.

## 1.0.1

- Clarify the package description and align the coordinated SDK release version. No API or runtime behavior changes.

## 1.0.0

- First official stable release. Public API and behavior unchanged from the release candidate; package versions and dependency pins aligned.

## 0.1.0-rc.1 (release candidate)

- Verify (`POST /api/integrations/v1/licenses/verify`) with fail-closed evaluation: `allowed` / `denied` /
  `unavailable`, trusted expectations, freshness and validity window. See the pinned public API contract.
- Licensing Request creation (`POST /api/integrations/v1/licensing-requests`): backend-equivalent local validation,
  required Idempotency-Key with `newIdempotencyKey` / `idempotencyKeyForOrder`, outcomes `created` / `replayed` /
  `invalid` / `rejected` / `conflict` (a request already exists) / `unknown` (retry with the same key and body; never
  reissue). SDK-owned headers cannot be overridden.
- Request Status (`GET /api/integrations/v1/licensing-requests/{requestId}`): `found` / `not_found` / `unavailable`,
  correlated to the request and your order; a licence is surfaced only for `issued` with a canonical, chain-consistent key.
- `licence.issued` v1.0 webhook verification: HMAC-SHA256 over the raw body (several `v1=` signatures and up to four
  receiver secrets for rotation), 300 s tolerance, 16 KiB limit, strict evidence (mint hash, canonical licence identity,
  complete request terms), environment and marketplace expectations; the generic Seller envelope is incomplete evidence.
- `verifyWebhookSignature`: the same size, freshness and HMAC checks alone, so a receiver can authenticate other
  LicenChain-signed event types on its endpoint without its own HMAC code. Not issuance evidence.
- Webhook acknowledgement helpers (`licenceIssuedAck`, `webhookConflict`, `webhookRetryLater`, `webhookError`),
  `classifyDelivery` for duplicate/conflict detection by eventId and payload digest, and `createLicenceIssuedHandler`:
  a fetch-style handler that verifies, waits for your durable `accept` decision and only then acknowledges.
- Opt-in `createCachedVerifier(client, { environment, positiveTtlSeconds, negativeTtlSeconds, maxEntries })`: caches
  licence verdicts only (never IAM): `allowed` ≤ 60 s and never past `validUntil`, business denials ≤ 10 s, never
  `unavailable`; keys scoped by environment, tenant, licence and expectation; bounded LRU.
